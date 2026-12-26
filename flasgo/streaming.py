import asyncio
import json
import logging
import math
import threading
from collections import deque
from collections.abc import AsyncGenerator, AsyncIterable, AsyncIterator, Iterator, Mapping
from concurrent.futures import Future
from contextlib import suppress
from contextvars import Context, copy_context
from dataclasses import dataclass
from functools import partial
from inspect import isasyncgen
from typing import Any, cast, override

from ._request import Request
from ._threads import wait_for_future
from .contracts import project_response, response_budget, validate_response_model
from .response import _CONTROL_RE, Response, status_allows_body
from .types import Receive, Send

# ``json.dumps`` builds an encoder per call for non-default options. The encoder holds only these options.
_COMPACT_JSON = json.JSONEncoder(separators=(",", ":"), ensure_ascii=False, allow_nan=False)
_MAX_ACTIVE_CLEANUPS = 128
_MAX_PENDING_CLEANUPS = 128
_cleanup_lock = threading.Lock()  # Guards the three collections below, which all event loops share.
_active_cleanups: set[_CleanupSlot] = set()
_cleanup_waiters: deque[Future[None]] = deque()
_pending_cleanups: deque[tuple[asyncio.AbstractEventLoop, StreamingResponse, Context]] = deque()


def _positive_timeout(value: float, name: str) -> None:
    """Validate that a timeout is finite, non-boolean, and greater than zero.

    Parameters:
        value (float): Timeout value to validate.
        name (str): Name used in the validation error message.

    Raises:
        ValueError: If the value is a boolean, non-finite, or less than or equal to zero.
    """
    if isinstance(value, bool) or not math.isfinite(value) or value <= 0:
        raise ValueError(f"{name} must be finite and greater than zero.")


class StreamingResponse(Response):
    """Send an async byte/text iterator with backpressure and bounded lifetimes."""

    def __init__(
        self,
        content: AsyncIterable[bytes | str],
        *,
        status_code: int = 200,
        headers: Mapping[str, str] | None = None,
        content_type: str = "application/octet-stream",
        max_chunk_bytes: int = 65_536,
        send_timeout: float = 10,
        idle_timeout: float = 60,
        max_duration: float = 3600,
        cleanup_timeout: float = 10,
    ) -> None:
        """
        Initialize a streaming response with chunk and lifecycle limits.

        Parameters:
                content (AsyncIterable[bytes | str]): Source of byte or text chunks.
                max_chunk_bytes (int): Maximum allowed size of each chunk.
                send_timeout (float): Maximum time allowed for sending a message.
                idle_timeout (float): Maximum time allowed while waiting for the next chunk.
                max_duration (float): Maximum total streaming duration.
                cleanup_timeout (float): Maximum time to await producer and iterator cleanup.

        Raises:
                TypeError: If `content` is not an asynchronous iterable.
                ValueError: If a chunk limit or timeout is invalid.
        """
        if not isinstance(content, AsyncIterable):
            raise TypeError("StreamingResponse content must be an async iterable.")
        if isinstance(max_chunk_bytes, bool) or not isinstance(max_chunk_bytes, int) or max_chunk_bytes <= 0:
            raise ValueError("max_chunk_bytes must be a positive integer.")
        for name, value in (
            ("send_timeout", send_timeout),
            ("idle_timeout", idle_timeout),
            ("max_duration", max_duration),
            ("cleanup_timeout", cleanup_timeout),
        ):
            _positive_timeout(value, name)
        self.iterator = aiter(content)
        self.max_chunk_bytes = max_chunk_bytes
        self.send_timeout = send_timeout
        self.idle_timeout = idle_timeout
        self.max_duration = max_duration
        self.cleanup_timeout = cleanup_timeout
        self.receive: Receive | None = None
        self._request: Request | None = None
        self._used = False
        self._closed = False
        self._cleanup_deadline: float | None = None
        self._waits_for_cleanup = False
        self._source: AsyncIterator[Any] | _SourceDriver | None = None
        self._final_message_started = False
        self._disconnected_before_final = False
        self._metrics_outcome = "producer_failure"
        super().__init__(body=b"", status_code=status_code, headers=dict(headers or {}), content_type=content_type)

    @override
    def prepare(self) -> None:
        """Prepare the streaming response headers and validate that the status permits a response body."""
        super().prepare()
        if not status_allows_body(self.status_code):
            raise ValueError("Streaming responses require a status that permits a response body.")
        self.headers.pop("content-length", None)
        self.headers.pop("transfer-encoding", None)

    async def aclose(self) -> None:
        """Close the response's iterators once.

        Accepted cleanup runs once, immediately or from a bounded pending queue.
        Queue overflow raises explicitly and leaves the response retryable.
        """
        if self._waits_for_cleanup:
            await self._close_when_admitted()
        else:
            await self._close_now()

    async def _close_now(self) -> None:
        if self._closed:
            return
        try:
            slot = _admit_cleanup(self)
        except _CleanupCapacityError:
            self._metrics_outcome = "cleanup_capacity"
            raise
        await self._run_cleanup(slot)

    async def _run_cleanup(self, slot: _CleanupSlot | None) -> None:
        """Clean up in an admitted slot. Without one, the cleanup is queued and runs later."""
        if slot is None:
            self._closed = True
            self._metrics_outcome = "cleanup_timeout"
            return
        await self._await_cleanup(self._start_cleanup(slot))

    async def _aclose_after_response(self) -> None:
        """Call :meth:`aclose`, which a subclass may extend, but let it wait for capacity instead of failing at once."""
        self._waits_for_cleanup = True
        await self.aclose()

    async def _close_when_admitted(self) -> None:
        """Close, waiting up to ``cleanup_timeout`` for capacity.

        Many streams often end together, for example when a broadcast stops. Their cleanup is usually immediate.
        """
        if self._cleanup_deadline is None:
            self._cleanup_deadline = asyncio.get_running_loop().time() + self.cleanup_timeout
        while not self._closed:
            waiter: Future[None] = Future()
            try:
                slot = _admit_cleanup(self, waiter=waiter)
            except _CleanupCapacityError:
                try:
                    async with asyncio.timeout_at(self._cleanup_deadline):
                        await wait_for_future(waiter, cancellable=True)
                except TimeoutError:
                    await self._close_now()
                finally:
                    _forget_cleanup_waiter(waiter)
            else:
                await self._run_cleanup(slot)

    async def _close_iterators(self) -> None:
        """Finalize both owned iterators even if the first closer fails."""
        try:
            close = getattr(self.iterator, "aclose", None)
            if close is not None:
                await close()
        finally:
            source_close = getattr(self._source, "aclose", None)
            if source_close is not None:
                await source_close()

    def _start_cleanup(self, slot: _CleanupSlot, *, deferred: bool = False) -> asyncio.Task[None]:
        """Start admitted cleanup on its owning loop with a cancellation deadline."""
        coroutine = self._close_iterators()
        try:
            cleanup = asyncio.create_task(coroutine)
        except BaseException:
            coroutine.close()
            self._closed = False
            _release_cleanup_slot(slot)
            raise
        self._closed = True

        def expire() -> None:
            """Cancel deferred cleanup at its deadline while recording the timeout outcome."""
            if not cleanup.done():
                self._metrics_outcome = "cleanup_timeout"
                cleanup.cancel()

        timer = cleanup.get_loop().call_later(self.cleanup_timeout, expire) if deferred else None

        def done(task: asyncio.Future[Any]) -> None:
            """Cancel the deadline timer and transfer the completed cleanup slot."""
            if timer is not None:
                timer.cancel()
            _cleanup_slot_done(task, slot)

        cleanup.add_done_callback(done)
        return cleanup

    async def _await_cleanup(self, task: asyncio.Future[Any]) -> None:
        """Await application cleanup for a bounded interval and safely detach resistant work."""
        try:
            done, _ = await asyncio.wait({task}, timeout=self.cleanup_timeout)
        except asyncio.CancelledError:
            task.cancel()
            task.add_done_callback(_consume_detached_cleanup_task)
            raise
        if task in done:
            await task
            return
        self._metrics_outcome = "cleanup_timeout"
        task.cancel()
        task.add_done_callback(_consume_detached_cleanup_task)

    async def _send_message(self, send: Send, message: dict[str, Any]) -> None:
        """Send an ASGI message within the configured send timeout."""
        timeout = asyncio.timeout(self.send_timeout)
        try:
            async with timeout:
                await send(message)
        except TimeoutError:
            self._metrics_outcome = "send_timeout" if timeout.expired() else "send_failure"
            raise
        except OSError:
            self._metrics_outcome = "client_disconnect"
            raise
        except Exception:
            self._metrics_outcome = "send_failure"
            raise

    async def _pump(self, send: Send, head_only: bool) -> None:
        """Send the streaming response through ASGI.

        Args:
            send: ASGI callable used to transmit response messages.
            head_only: Whether to send headers and the terminating body without content chunks.

        Raises:
            TypeError: If a stream chunk is neither bytes nor str.
            ValueError: If a stream chunk exceeds the configured size limit.
            TimeoutError: If retrieving a chunk exceeds the idle timeout.
        """
        try:
            self.prepare()
            headers = [(key.encode("latin-1"), value.encode("latin-1")) for key, value in self.headers.items()]
            headers.extend((b"set-cookie", value.encode("latin-1")) for value in self.cookies)
            await self._send_message(send, {"type": "http.response.start", "status": self.status_code, "headers": headers})
            if not head_only:
                while True:
                    try:
                        timeout = asyncio.timeout(self.idle_timeout)
                        try:
                            async with timeout:
                                chunk = await anext(self.iterator)
                        except TimeoutError:
                            if timeout.expired():
                                self._metrics_outcome = "idle_timeout"
                            raise
                    except StopAsyncIteration:
                        break
                    if not isinstance(chunk, bytes | str):
                        raise TypeError("Stream chunks must be bytes or str.")
                    if isinstance(chunk, str) and len(chunk) > self.max_chunk_bytes:
                        # Cheap early reject before encoding: UTF-8 is never shorter than the character count.
                        raise ValueError("Stream chunk exceeds max_chunk_bytes.")
                    payload = chunk.encode("utf-8") if isinstance(chunk, str) else chunk
                    if len(payload) > self.max_chunk_bytes:
                        raise ValueError("Stream chunk exceeds max_chunk_bytes.")
                    await self._send_message(send, {"type": "http.response.body", "body": payload, "more_body": True})
            # Servers may report ``http.disconnect`` as soon as the final message completes the response (uvicorn
            # does), and ASGI middleware can still be awaiting after forwarding it, so once the final message is in
            # flight the pump's own result decides between completion and failure. ASGI cannot tell that from a
            # client leaving during that send, and a returned send() never proved delivery anyway.
            self._final_message_started = True
            await self._send_message(send, {"type": "http.response.body", "body": b"", "more_body": False})
        finally:
            await self._aclose_after_response()

    async def _disconnect(self) -> None:
        """Wait for the client to disconnect.

        Raises:
                RuntimeError: If an unexpected ASGI event is received.
        """
        if self.receive is None:
            await asyncio.Event().wait()
            return
        while True:
            message = await self.receive()
            if message["type"] == "http.disconnect":
                # A producer that never suspends can finish the whole stream in the same loop step as a real
                # disconnect, so record which came first while it is still known.
                self._disconnected_before_final = not self._final_message_started
                return
            raise RuntimeError("Unexpected ASGI event after the request body was consumed.")

    @override
    async def send(self, send: Send, *, head_only: bool = False) -> None:
        """
        Send the streaming response through ASGI and monitor the client connection.

        Parameters:
                head_only (bool): Whether to send headers without response body data.

        Raises:
                RuntimeError: If the response has already been sent.
                ConnectionError: If the client disconnects before streaming completes.
        """
        if self._used:
            self._metrics_outcome = "producer_failure"
            raise RuntimeError("A streaming response can only be sent once.")
        self._used = True
        pump = asyncio.create_task(self._pump(send, head_only))
        disconnect = asyncio.create_task(self._disconnect())
        timeout = asyncio.timeout(self.max_duration)
        try:
            async with timeout:
                done, _ = await asyncio.wait({pump, disconnect}, return_when=asyncio.FIRST_COMPLETED)
                if disconnect in done and disconnect.exception() is not None:
                    await disconnect  # the connection monitor failed: never report that as completion
                client_left_first = disconnect in done and self._disconnected_before_final
                if not client_left_first and (pump in done or self._final_message_started):
                    await pump
                    if self._metrics_outcome != "cleanup_timeout":
                        self._metrics_outcome = "completed"
                else:
                    await disconnect
                    self._metrics_outcome = "client_disconnect"
                    raise ConnectionError("Streaming client disconnected.")
        except TimeoutError:
            if timeout.expired():
                self._metrics_outcome = "max_duration"
            raise
        except asyncio.CancelledError:
            self._metrics_outcome = "cancelled"
            raise
        finally:
            pump.cancel()
            disconnect.cancel()
            await self._await_cleanup(asyncio.gather(pump, disconnect, return_exceptions=True))


def _consume_detached_cleanup_task(task: asyncio.Future[Any]) -> None:
    """Consume the result when cancellation-resistant cleanup eventually finishes."""
    if not task.cancelled():
        task.exception()


class _CleanupCapacityError(RuntimeError):
    pass


@dataclass(slots=True, eq=False)
class _CleanupSlot:
    """Capacity for one running cleanup."""

    loop: asyncio.AbstractEventLoop


def _admit_cleanup(response: StreamingResponse, *, waiter: Future[None] | None = None) -> _CleanupSlot | None:
    """Return a slot for cleanup, or ``None`` if it was queued. With neither possible, record ``waiter`` and raise."""
    loop = asyncio.get_running_loop()
    with _cleanup_lock:
        if len(_active_cleanups) >= _MAX_ACTIVE_CLEANUPS:
            # An event loop that was closed too early never finishes its cleanups.
            for slot in [item for item in _active_cleanups if item.loop.is_closed()]:
                _active_cleanups.remove(slot)
        if len(_active_cleanups) < _MAX_ACTIVE_CLEANUPS:
            slot = _CleanupSlot(loop)
            _active_cleanups.add(slot)
            return slot
        if len(_pending_cleanups) < _MAX_PENDING_CLEANUPS:
            _pending_cleanups.append((loop, response, copy_context()))
            return None
        if waiter is not None:
            _cleanup_waiters.append(waiter)
    raise _CleanupCapacityError("Streaming cleanup capacity exhausted; retry aclose() after capacity is available.")


def _forget_cleanup_waiter(waiter: Future[None]) -> None:
    """Remove a waiter. If it was already woken, wake the next one, because this one may not use the capacity."""
    with _cleanup_lock, suppress(ValueError):
        _cleanup_waiters.remove(waiter)
        return
    _use_cleanup_capacity()


def _release_cleanup_slot(slot: _CleanupSlot) -> None:
    with _cleanup_lock:
        _active_cleanups.discard(slot)
    _use_cleanup_capacity()


def _use_cleanup_capacity() -> None:
    """Start queued cleanups on their own event loops while there is capacity, then wake one waiting response."""
    while True:
        waiter: Future[None] | None = None
        with _cleanup_lock:
            free = len(_active_cleanups) < _MAX_ACTIVE_CLEANUPS
            if not free or not _pending_cleanups:
                if free or len(_pending_cleanups) < _MAX_PENDING_CLEANUPS:
                    while _cleanup_waiters and waiter is None:
                        waiter = _cleanup_waiters.popleft()
                        if not waiter.set_running_or_notify_cancel():
                            waiter = None
                break
            loop, response, context = _pending_cleanups.popleft()
            slot = _CleanupSlot(loop)
            _active_cleanups.add(slot)
        try:
            loop.call_soon_threadsafe(partial(response._start_cleanup, slot, deferred=True), context=context)
        except RuntimeError:
            response._closed = False
            logging.getLogger(__name__).error("Pending streaming cleanup cannot run: its event loop is closed.")
            with _cleanup_lock:
                _active_cleanups.discard(slot)
    if waiter is not None:
        waiter.set_result(None)


def _cleanup_slot_done(task: asyncio.Future[Any], slot: _CleanupSlot) -> None:
    """Observe detached failures and automatically drain pending cleanup."""
    try:
        _consume_detached_cleanup_task(task)
    finally:
        _release_cleanup_slot(slot)


@dataclass(frozen=True, slots=True)
class ServerSentEvent:
    data: Any
    event: str | None = None
    id: str | None = None
    retry: int | None = None

    def __post_init__(self) -> None:
        """
        Validate optional SSE event metadata and retry values.

        Raises:
            ValueError: If event metadata contains invalid characters or exceeds 1024
                characters, or if retry is not an integer from 0 through 2,147,483,647.
        """
        for value in (self.event, self.id):
            if value is not None and (not isinstance(value, str) or len(value) > 1024 or _CONTROL_RE.search(value)):
                raise ValueError("SSE event/id must be bounded strings without control characters.")
        if self.retry is not None and (
            isinstance(self.retry, bool) or not isinstance(self.retry, int) or not 0 <= self.retry <= 2_147_483_647
        ):
            raise ValueError("SSE retry must be an integer between 0 and 2147483647.")


def _json_payload(value: object, model: object, request: Request | None) -> str:
    """
    Serialize a value as compact JSON after applying the specified response model.

    Parameters:
        value (object): The value to project and serialize.
        model (object): The response model used to project the value.
        request (Request | None): The request whose limits apply.

    Returns:
        str: The projected value serialized as UTF-8-compatible JSON.
    """
    payload = project_response(model, value, response_budget(request))
    return _COMPACT_JSON.encode(payload)


def _chunks(text: str, size: int) -> Iterator[bytes]:
    """Split encoded text into chunks of at most ``size`` bytes. Readers of a stream do not see where chunks end."""
    payload = text.encode("utf-8", "replace")
    return (payload[start : start + size] for start in range(0, len(payload), size))


class _SourceDriver:
    """Step an async iterator from one task, so that waiting for its next item can time out without cancelling it.

    A task per step would break anything in the source that spans a ``yield``: ``asyncio.timeout``, task groups, and context
    variables. The source runs only while an item is wanted. It is closed in that task too. If the
    response is being ``sent``, that waits for :meth:`aclose`, which the response calls as part of its cleanup: that limits how
    long it takes and how many run at once. Otherwise someone reads the iterator directly and may never close anything, so the
    task must not wait for it.
    """

    def __init__(self, source: AsyncIterator[Any], *, sent: bool) -> None:
        self._source = source
        self._sent = sent
        self._wanted = asyncio.Event()
        self._item: asyncio.Future[Any] = asyncio.get_running_loop().create_future()
        self._task: asyncio.Task[None] | None = None
        self._closing = asyncio.Event()
        self._ended = False

    def next(self) -> asyncio.Future[Any]:
        """Return a future for the next item, or for the exception that ended the source."""
        if self._task is None:
            self._task = asyncio.create_task(self._run())
        elif self._item.done() and not self._ended:
            self._item = asyncio.get_running_loop().create_future()
        self._wanted.set()
        return self._item

    async def aclose(self) -> None:
        """Stop the source and wait for its cleanup."""
        self._closing.set()
        if self._task is None:
            await _close_source(self._source)
            return
        current = asyncio.current_task()
        cancelling = current.cancelling() if current is not None else 0
        if not self._ended:  # Otherwise it only closes the source now.
            self._task.cancel()
        try:
            await self._task
        except asyncio.CancelledError:
            # Cancelling the caller cancels the awaited task too. That must not look like a finished cleanup.
            if not self._task.cancelled() or (current is not None and current.cancelling() > cancelling):
                raise
        finally:
            if self._item.done() and not self._item.cancelled():
                self._item.exception()

    async def _run(self) -> None:
        try:
            await self._forward_items()
        except BaseException as exc:
            if self._closing.is_set():
                if not isinstance(exc, asyncio.CancelledError):
                    raise
            else:
                if self._item.done():
                    self._item = asyncio.get_running_loop().create_future()
                self._ended = True
                if isinstance(exc, asyncio.CancelledError):
                    # Passing this on would look as if the request itself had been cancelled.
                    failure = RuntimeError("The event source was cancelled from within.")
                    failure.__cause__ = exc
                    exc = failure
                self._item.set_exception(exc)
                if not self._wanted.is_set():
                    self._item.exception()  # Nobody waits for it, so do not log that nobody retrieved it.
                if self._sent and not isasyncgen(self._source):  # Nothing is left to close in a generator that ended.
                    await self._closing.wait()
        finally:
            await _close_source(self._source)

    async def _forward_items(self) -> None:
        while True:
            cancelled: asyncio.CancelledError | None = None
            while not self._wanted.is_set():
                try:
                    await self._wanted.wait()
                except asyncio.CancelledError as exc:
                    if self._closing.is_set() or not hasattr(self._source, "athrow") or self._is_abandoned():
                        raise
                    # A timeout or task group inside the source cancelled this task while the source was suspended at a
                    # ``yield``. Deliver that where it belongs once the source runs again.
                    cancelled = exc
            step = anext(self._source) if cancelled is None else cast(AsyncGenerator[Any], self._source).athrow(cancelled)
            item = await step
            if self._closing.is_set():
                return  # The source caught the cancellation and went on. Nobody waits for the item.
            self._wanted.clear()
            self._item.set_result(item)

    def _is_abandoned(self) -> bool:
        """Tell whether the event loop is shutting down, as ``asyncio.run()`` does: it cancels all tasks and waits for them.

        A response that is being sent closes its source itself then, and looking at all tasks for each one would be slow.
        """
        return not self._sent and all(task.cancelling() for task in asyncio.all_tasks())


async def _close_source(source: object) -> None:
    close = getattr(source, "aclose", None)
    if close is not None:
        await close()


class EventSourceResponse(StreamingResponse):
    """JSON SSE events with heartbeats; replay storage remains application-owned."""

    def __init__(
        self,
        events: AsyncIterable[ServerSentEvent],
        *,
        item_model: object = Any,
        heartbeat: float = 15,
        headers: Mapping[str, str] | None = None,
        send_timeout: float = 10,
        idle_timeout: float = 60,
        max_duration: float = 3600,
        cleanup_timeout: float = 10,
        max_chunk_bytes: int = 65_536,
    ) -> None:
        """
        Initialize a server-sent events response.

        Parameters:
            events (AsyncIterable[ServerSentEvent]): Source of events to encode and stream.
            item_model (object): Model used to validate and serialize event data.
            heartbeat (float): Interval in seconds between heartbeat comments when no event is available.
            headers (Mapping[str, str] | None): Additional response headers.
            send_timeout (float): Maximum time allowed for sending each ASGI message.
            idle_timeout (float): Maximum time allowed while waiting for streamed data.
            max_duration (float): Maximum response lifetime in seconds.
            cleanup_timeout (float): Maximum time to await producer cleanup.
            max_chunk_bytes (int): Maximum size of each streamed chunk in bytes. Longer items are sent in several chunks.
        """
        _positive_timeout(heartbeat, "heartbeat")
        if heartbeat >= idle_timeout:
            # Heartbeats are the only output of a quiet stream, so the idle timeout would close it before the first ping.
            raise ValueError("SSE heartbeat must be shorter than idle_timeout.")
        validate_response_model(item_model)
        source = aiter(events)

        async def encoded() -> AsyncIterator[bytes]:
            """Encode source events as UTF-8 server-sent event frames, yielding heartbeat comments while awaiting events."""
            pending: asyncio.Future[ServerSentEvent] | None = None
            self._source = driver = _SourceDriver(source, sent=self._used)
            try:
                while True:
                    if pending is None:
                        pending = driver.next()
                    done, _ = await asyncio.wait({pending}, timeout=heartbeat)
                    if not done:
                        yield b": ping\n\n"
                        continue
                    try:
                        event = pending.result()
                    except StopAsyncIteration:
                        return
                    pending = None
                    if not isinstance(event, ServerSentEvent):
                        raise TypeError("SSE sources must yield ServerSentEvent instances.")
                    lines = [
                        f"{name}: {value}"
                        for name, value in (("event", event.event), ("id", event.id), ("retry", event.retry))
                        if value is not None
                    ]
                    lines.append("data: " + _json_payload(event.data, item_model, self._request))
                    for chunk in _chunks("\n".join(lines) + "\n\n", max_chunk_bytes):
                        yield chunk
            finally:
                if not self._used:
                    # Someone reads ``iterator`` directly and may never close the response.
                    await driver.aclose()

        super().__init__(
            encoded(),
            content_type="text/event-stream; charset=utf-8",
            headers={**(headers or {}), "cache-control": "no-store", "x-accel-buffering": "no"},
            send_timeout=send_timeout,
            idle_timeout=idle_timeout,
            max_duration=max_duration,
            cleanup_timeout=cleanup_timeout,
            max_chunk_bytes=max_chunk_bytes,
        )
        self._source = source


class NDJSONResponse(StreamingResponse):
    def __init__(
        self,
        items: AsyncIterable[object],
        *,
        item_model: object = Any,
        headers: Mapping[str, str] | None = None,
        send_timeout: float = 10,
        idle_timeout: float = 60,
        max_duration: float = 3600,
        cleanup_timeout: float = 10,
        max_chunk_bytes: int = 65_536,
    ) -> None:
        """
        Initialize a newline-delimited JSON streaming response.

        Parameters:
            items (AsyncIterable[object]): Asynchronous source of items to serialize.
            item_model (object): Model used to validate and serialize each item.
            headers (Mapping[str, str] | None): Optional response headers.
            send_timeout (float): Maximum time allowed for sending each chunk.
            idle_timeout (float): Maximum time allowed between source items.
            max_duration (float): Maximum response streaming duration.
            cleanup_timeout (float): Maximum time to await producer cleanup.
            max_chunk_bytes (int): Maximum size of each streamed chunk in bytes. Longer items are sent in several chunks.
        """
        validate_response_model(item_model)
        source = aiter(items)

        async def encoded() -> AsyncIterator[bytes]:
            """
            Serialize each source item as a UTF-8 encoded newline-delimited JSON record.

            Returns:
                bytes: The serialized item followed by a newline.
            """
            async for item in source:
                for chunk in _chunks(_json_payload(item, item_model, self._request) + "\n", max_chunk_bytes):
                    yield chunk

        super().__init__(
            encoded(),
            content_type="application/x-ndjson",
            headers=headers,
            send_timeout=send_timeout,
            idle_timeout=idle_timeout,
            max_duration=max_duration,
            cleanup_timeout=cleanup_timeout,
            max_chunk_bytes=max_chunk_bytes,
        )
        self._source = source
