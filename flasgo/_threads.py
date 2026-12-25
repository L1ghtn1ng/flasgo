"""Run synchronous application code in worker threads so it cannot block the event loop."""

import asyncio
import inspect
import os
import queue
import threading
from collections import OrderedDict
from collections.abc import Awaitable, Callable, Generator
from concurrent.futures import Future
from contextlib import AbstractAsyncContextManager, contextmanager, suppress
from contextvars import Context, ContextVar, Token, copy_context
from functools import partial
from types import TracebackType
from typing import Any, cast, override

from ._request import Request

DEFAULT_WORKER_THREADS = 40
_SCOPE_KEY = "flasgo.request_thread"
_UNSET = object()
_IDLE_SECONDS = 10.0

type _Calls = queue.SimpleQueue[Callable[[], None] | None]


class WorkerThreads:
    """One application's worker threads, and the slots that limit how many requests run sync code at once.

    Slots limit running calls. The number of threads is not limited separately, because a paused request keeps its own.
    """

    def __init__(self, limit: int = DEFAULT_WORKER_THREADS, *, thread_name: str = "flasgo-sync") -> None:
        self._limit = limit
        self._thread_name = thread_name
        self._reset()

    def _reset(self) -> None:
        self._pid = os.getpid()
        self._lock = threading.Lock()
        self._used = 0
        self._waiting: OrderedDict[Future[None], None] = OrderedDict()
        self._idle: list[_Calls] = []

    def for_request(self) -> RequestThread:
        """Create the object that runs one request's synchronous calls."""
        self._check_fork()
        return RequestThread(self)

    async def run_abandonable(self, func: Callable[[], Any]) -> Any:
        """Run ``func`` in a thread of its own, letting the caller stop waiting before it ends.

        ``func`` keeps its slot until it really ends. A caller that stops waiting before it gets a slot never starts it.
        """
        self._check_fork()
        await self.acquire_slot(wait=True)
        work: Future[Any] = Future()

        def call() -> None:
            try:
                _execute(work, [func])
            finally:
                self.return_slot()

        try:
            calls = self.take_thread()
        except BaseException:
            self.return_slot()
            raise
        calls.put(call)
        calls.put(None)
        return await asyncio.wrap_future(work)

    def _check_fork(self) -> None:
        if self._pid != os.getpid():
            # Threads do not survive a fork, but the record of idle ones does.
            self._reset()

    def take_thread(self) -> _Calls:
        """Return the call queue of an idle or new thread. Putting ``None`` on the queue returns the thread."""
        with self._lock:
            if self._idle:
                return self._idle.pop()
        calls: _Calls = queue.SimpleQueue()
        # A daemon thread cannot stop the process from exiting if its request was abandoned.
        threading.Thread(target=_serve, args=(calls, self._idle, self._lock), name=self._thread_name, daemon=True).start()
        return calls

    def take_slot(self, *, wait: bool) -> Future[None] | None:
        """Take a slot and return ``None``, or return a future that completes once a slot has been taken."""
        with self._lock:
            if not wait or self._used < self._limit:
                self._used += 1
                return None
            waiter: Future[None] = Future()
            self._waiting[waiter] = None
            return waiter

    async def acquire_slot(self, *, wait: bool) -> None:
        """Take a slot, waiting for a free one if ``wait`` is true."""
        waiter = self.take_slot(wait=wait)
        if waiter is None:
            return
        try:
            await wait_for_future(waiter, cancellable=True)
        except asyncio.CancelledError:
            if not waiter.cancelled():
                self.return_slot()
            else:
                with self._lock:
                    self._waiting.pop(waiter, None)
            raise

    def return_slot(self) -> None:
        """Return a slot, passing it to the longest-waiting request."""
        granted: Future[None] | None = None
        with self._lock:
            self._used -= 1
            while granted is None and self._waiting and self._used < self._limit:
                waiter, _ = self._waiting.popitem(last=False)
                if waiter.set_running_or_notify_cancel():
                    self._used += 1
                    granted = waiter
        if granted is not None:
            granted.set_result(None)


class RequestThread:
    """Runs all of one request's synchronous code on one thread and in one context.

    Objects tied to a thread (``threading.local`` data, sqlite3 connections) and context-variable tokens therefore work
    across hooks, dependencies, the handler, and teardown.

    The request holds a slot while its sync calls follow each other directly, and gives it up whenever it waits for
    something else, such as a request body or an async handler. Slow clients and async handlers therefore use no slots.
    A request with an open generator dependency never waits to get its slot back: it may hold a resource, such as a
    pooled connection, that the requests using every slot are waiting for.
    """

    def __init__(self, threads: WorkerThreads) -> None:
        self._threads = threads
        self._calls: _Calls | None = None
        self._open_generators = 0
        self._has_slot = False
        self._pause: asyncio.Handle | None = None
        self._turn = asyncio.Lock()
        # Starting empty means every variable is added by ``set``, which returns a token that can remove it again.
        self._context = Context()
        self._context_tokens: dict[ContextVar[Any], Token[Any]] = {}
        self._caller_tokens: dict[ContextVar[Any], Token[Any]] = {}

    async def call(self, func: Callable[..., Any], /, *args: Any, **kwargs: Any) -> Any:
        """Call sync or async application code and return its final result."""
        result = await self.invoke(func, *args, **kwargs)
        return await cast(Awaitable[Any], result) if inspect.isawaitable(result) else result

    async def invoke(self, func: Callable[..., Any], /, *args: Any, **kwargs: Any) -> Any:
        """Call ``func`` without awaiting or iterating what it returns.

        Calling an async or generator function only creates an object, so that happens on the event loop. Everything
        else runs in the request's worker thread.
        """
        if call_returns_immediately(func):
            return func(*args, **kwargs)
        return await self._run(partial(func, *args, **kwargs))

    async def call_error_handler(self, handler: Callable[..., Any], request: Request, exc: Exception) -> Any:
        """Call an error handler with ``exc`` as the active exception, as it is in the caller's ``except`` block."""
        if call_returns_immediately(handler):
            return await self.call(handler, request, exc)
        return await self.call(_call_while_handling, exc, partial(handler, request, exc))

    def generator_context(self, generator: Generator[Any]) -> AbstractAsyncContextManager[Any]:
        """Return a context manager that runs a sync generator provider's setup and teardown."""
        return _GeneratorContext(self, generator)

    def release(self) -> None:
        """Return the thread and slot unless an open generator dependency still needs them."""
        if not self._open_generators:
            self.close()

    def close(self) -> None:
        """Return the thread and slot."""
        self._cancel_pause()
        self._return_slot()
        if self._calls is not None:
            self._calls.put(None)
            self._calls = None

    async def _run(self, func: Callable[[], Any], *, cancellable: bool = True) -> Any:
        async with self._turn:
            await self._take_slot()
            snapshots: list[Context] = []
            work: Future[Any] = Future()
            try:
                if self._calls is None:
                    self._calls = self._threads.take_thread()
                caller = copy_context()
                calls: list[Callable[[], Any]] = [partial(self._context.run, lambda: self._run_in_context(func, caller, snapshots))]
                self._calls.put(partial(_execute, work, calls))
                return await wait_for_future(work, cancellable=cancellable)
            finally:
                del work  # If the call failed, the traceback of its exception refers to this frame.
                if snapshots:
                    self._update_caller(*snapshots)
                # Runs only if the request really waits for the event loop before its next sync call.
                self._pause = asyncio.get_running_loop().call_soon(self._return_slot)

    async def _take_slot(self) -> None:
        self._cancel_pause()
        if self._has_slot:
            return
        await self._threads.acquire_slot(wait=not self._open_generators)
        self._has_slot = True

    def _return_slot(self) -> None:
        if self._has_slot:
            self._has_slot = False
            self._threads.return_slot()

    def _cancel_pause(self) -> None:
        if self._pause is not None:
            self._pause.cancel()
            self._pause = None

    def _run_in_context(self, func: Callable[[], Any], caller: Context, snapshots: list[Context]) -> Any:
        """Inside the request's sync context, copy the caller's variables in and record what ``func`` changes."""
        for variable, value in caller.items():
            if variable.get(_UNSET) is not value:
                token = variable.set(value)
                if token.old_value is Token.MISSING:
                    self._context_tokens[variable] = token
        for variable in copy_context():
            if variable not in caller and (token := self._context_tokens.pop(variable, None)) is not None:
                variable.reset(token)
        before = copy_context()
        try:
            return func()
        finally:
            snapshots[:] = before, copy_context()

    def _update_caller(self, before: Context, after: Context) -> None:
        """Apply the variables a sync call set or removed to the caller's context."""
        for variable, value in after.items():
            if before.get(variable, _UNSET) is not value:
                token = variable.set(value)
                if token.old_value is Token.MISSING:
                    self._caller_tokens[variable] = token
        for variable in before:
            if variable not in after and (token := self._caller_tokens.pop(variable, None)) is not None:
                # The token belongs to another context if application code made the earlier call from its own task.
                with suppress(ValueError):
                    variable.reset(token)


class _GeneratorContext(AbstractAsyncContextManager[Any]):
    def __init__(self, thread: RequestThread, generator: Generator[Any]) -> None:
        self._thread = thread
        self._manager = contextmanager(lambda: generator)()
        self._entered = False

    @override
    async def __aenter__(self) -> Any:
        try:
            return await self._thread._run(self._enter)
        except asyncio.CancelledError as exc:
            # Setup finished in its thread, but the caller never learns that it has something to close.
            if self._entered:
                await self.__aexit__(type(exc), exc, exc.__traceback__)
            raise

    def _enter(self) -> Any:
        value = self._manager.__enter__()
        self._entered = True
        self._thread._open_generators += 1
        return value

    @override
    async def __aexit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        traceback: TracebackType | None,
    ) -> bool | None:
        try:
            # Skipping teardown would leak whatever setup opened, so not even a queued call may be cancelled.
            return await self._thread._run(partial(self._manager.__exit__, exc_type, exc, traceback), cancellable=False)
        finally:
            self._thread._open_generators -= 1


def bind_request_thread(request: Request, thread: RequestThread) -> None:
    """Attach the object that runs a request's synchronous code to the request."""
    request.scope[_SCOPE_KEY] = thread


def request_thread(request: Request) -> RequestThread:
    """Return the object that runs the request's synchronous code."""
    return request.scope[_SCOPE_KEY]


async def call_for_request(request: Request, func: Callable[..., Any], /, *args: Any) -> Any:
    """Call application code for a request, which may have been built outside an application."""
    if _SCOPE_KEY in request.scope:
        return await request_thread(request).call(func, *args)
    thread = _standalone.for_request()
    try:
        return await thread.call(func, *args)
    finally:
        thread.close()


async def wait_for_future[T](work: Future[T], *, cancellable: bool) -> T:
    """Wait for ``work``, delaying cancellation until a call that already started has finished.

    A thread cannot be interrupted. Returning early would tear down dependencies the call is still using.
    """
    loop = asyncio.get_running_loop()
    finished = asyncio.Event()

    def notify(_work: Future[T]) -> None:
        with suppress(RuntimeError):  # The loop is already closed.
            loop.call_soon_threadsafe(finished.set)

    work.add_done_callback(notify)
    cancelled: asyncio.CancelledError | None = None
    while not finished.is_set():
        try:
            await finished.wait()
        except asyncio.CancelledError as exc:
            if cancellable and work.cancel():
                raise
            cancelled = exc
    if cancelled is not None:
        raise cancelled
    # Read the result here: ``asyncio.wrap_future`` would turn a ``concurrent.futures.CancelledError`` raised by
    # application code into a cancellation of the request.
    try:
        return work.result()
    finally:
        del work  # The traceback of an exception refers to this frame.


def _serve(calls: _Calls, idle: list[_Calls], lock: threading.Lock) -> None:
    """Run calls for one request at a time, and exit after waiting too long for the next request."""
    timeout: float | None = None
    while True:
        try:
            call = calls.get(timeout=timeout)
        except queue.Empty:
            with lock:
                if calls in idle:
                    idle.remove(calls)
                    return
            timeout = None  # A request took this thread just as the wait ended.
            continue
        if call is None:
            timeout = _IDLE_SECONDS
            with lock:
                idle.append(calls)
        else:
            timeout = None
            call()
        del call


def _execute(work: Future[Any], calls: list[Callable[[], Any]]) -> None:
    """Make the only call in ``calls`` and pass on its result.

    It is taken out of the list, so that this thread keeps neither the request nor its application once the result is there.
    """
    call = calls.pop()
    if not work.set_running_or_notify_cancel():
        return
    try:
        result = call()
    except BaseException as exc:
        del call
        work.set_exception(exc)
        del work  # The exception's traceback refers to this frame.
    else:
        del call
        work.set_result(result)


def _call_while_handling(exc: Exception, handler: Callable[[], Any]) -> Any:
    traceback = exc.__traceback__
    try:
        raise exc
    except Exception:
        # Leave this frame out of logged tracebacks. Assigning the attribute fails for a frozen dataclass.
        BaseException.with_traceback(exc, traceback)
        return handler()


def call_returns_immediately(func: Callable[..., Any]) -> bool:
    """Return whether calling ``func`` only creates a coroutine or generator without running its body."""
    if inspect.isclass(func):
        return False  # Calling a class runs its constructor, whatever the instances' ``__call__`` is.
    return any(
        inspect.iscoroutinefunction(candidate) or inspect.isasyncgenfunction(candidate) or inspect.isgeneratorfunction(candidate)
        for candidate in (func, getattr(func, "__call__", None))  # noqa: B004 - the bound method is inspected, not called
    )


_standalone = WorkerThreads()
