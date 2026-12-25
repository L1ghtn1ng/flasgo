"""Synchronous application code must run in worker threads instead of blocking the event loop."""

import asyncio
import concurrent.futures
import logging
import os
import sqlite3
import subprocess
import sys
import threading
import time
from collections.abc import Callable, Iterator
from contextvars import Context, ContextVar
from dataclasses import dataclass
from typing import Annotated, Any

import pytest

from flasgo import Body, Depends, Flasgo, Request, Response, User, bearer_token_backend, current_user, request, session
from flasgo._threads import WorkerThreads
from flasgo.security import SecurityConfig, SecurityFailureThrottle

_TIMEOUT = 5


def _app(**settings: Any) -> Flasgo:
    return Flasgo(settings={"CSRF_ENABLED": False, **settings})


def _endpoint(app: Flasgo, meet: Callable[[], object]) -> None:
    @app.get("/")
    def endpoint() -> str:
        meet()
        return "ok"


def _dependency(app: Flasgo, meet: Callable[[], object]) -> None:
    def provider() -> str:
        meet()
        return "ok"

    @app.get("/")
    async def endpoint(value: Annotated[str, Depends(provider)]) -> str:
        return value


def _generator_setup(app: Flasgo, meet: Callable[[], object]) -> None:
    def provider() -> Iterator[str]:
        meet()
        yield "ok"

    @app.get("/")
    async def endpoint(value: Annotated[str, Depends(provider)]) -> str:
        return value


def _generator_teardown(app: Flasgo, meet: Callable[[], object]) -> None:
    def provider() -> Iterator[str]:
        yield "ok"
        meet()

    @app.get("/")
    async def endpoint(value: Annotated[str, Depends(provider, scope="function")]) -> str:
        return value


def _before_request(app: Flasgo, meet: Callable[[], object]) -> None:
    @app.before_request
    def before(req: Request) -> None:
        meet()

    @app.get("/")
    async def endpoint() -> str:
        return "ok"


def _after_request(app: Flasgo, meet: Callable[[], object]) -> None:
    @app.after_request
    def after(req: Request, response: Response) -> Response:
        meet()
        return response

    @app.get("/")
    async def endpoint() -> str:
        return "ok"


def _error_handler(app: Flasgo, meet: Callable[[], object]) -> None:
    @app.errorhandler(LookupError)
    def handler(req: Request, exc: Exception) -> str:
        meet()
        return "ok"

    @app.get("/")
    async def endpoint() -> str:
        raise LookupError


def _auth_backend(app: Flasgo, meet: Callable[[], object]) -> None:
    def backend(req: Request) -> User:
        meet()
        return User(id="alice", is_authenticated=True)

    app.register_auth_backend("sync", backend)

    @app.get("/")
    @app.authorize(backend="sync")
    async def endpoint() -> str:
        return "ok"


def _token_validator(app: Flasgo, meet: Callable[[], object]) -> None:
    def validate(token: str) -> User:
        meet()
        return User(id=token, is_authenticated=True)

    app.register_auth_backend("bearer", bearer_token_backend(validate))

    @app.get("/")
    @app.authorize(backend="bearer")
    async def endpoint() -> str:
        return "ok"


def _permission(app: Flasgo, meet: Callable[[], object]) -> None:
    async def backend(req: Request) -> User:
        return User(id="alice", is_authenticated=True)

    def allowed(req: Request, user: User) -> bool:
        meet()
        return True

    app.register_auth_backend("async", backend)

    @app.get("/")
    @app.authorize(allowed, backend="async")
    async def endpoint() -> str:
        return "ok"


@pytest.mark.parametrize(
    "configure",
    [
        _endpoint,
        _dependency,
        _generator_setup,
        _generator_teardown,
        _before_request,
        _after_request,
        _error_handler,
        _auth_backend,
        _token_validator,
        _permission,
    ],
)
def test_sync_code_does_not_block_other_requests(configure: Callable[[Flasgo, Callable[[], object]], None]) -> None:
    """Both requests must be inside the sync code at once; on the event loop the first would wait forever."""
    app = _app()
    barrier = threading.Barrier(2, timeout=_TIMEOUT)
    configure(app, barrier.wait)

    async def main() -> list[str]:
        client = app.test_client()
        headers = {"authorization": "Bearer alice"}
        responses = await asyncio.gather(*(client.arequest("GET", "/", headers=headers) for _ in range(2)))
        return [response.text for response in responses]

    assert asyncio.run(main()) == ["ok", "ok"]


def test_only_sync_handlers_leave_the_event_loop_thread() -> None:
    app = _app()

    @app.get("/sync")
    def sync_endpoint() -> dict[str, int]:
        return {"thread": threading.get_ident()}

    @app.get("/async")
    async def async_endpoint() -> dict[str, int]:
        return {"thread": threading.get_ident()}

    async def main() -> None:
        client = app.test_client()
        on_event_loop = {"thread": threading.get_ident()}
        assert (await client.arequest("GET", "/async")).json() == on_event_loop
        assert (await client.arequest("GET", "/sync")).json() != on_event_loop

    asyncio.run(main())


def test_request_globals_and_session_changes_work_in_sync_handlers() -> None:
    app = _app(SESSION_COOKIE_SECURE=False)
    app.register_auth_backend("bearer", bearer_token_backend(lambda token: User(id=token, is_authenticated=True)))

    @app.get("/save")
    @app.authorize(backend="bearer")
    def save() -> dict[str, object]:
        session["name"] = "alice"
        return {"path": request.path, "user": current_user.id}

    @app.get("/load")
    def load() -> dict[str, object]:
        return {"name": session.get("name")}

    client = app.test_client()
    assert client.get("/save", headers={"authorization": "Bearer bob"}).json() == {"path": "/save", "user": "bob"}
    assert client.get("/load").json() == {"name": "alice"}


def test_context_variables_set_by_sync_code_reach_the_rest_of_the_request() -> None:
    app = _app()
    tenant: ContextVar[str] = ContextVar("tenant", default="none")
    locale: ContextVar[str] = ContextVar("locale", default="none")
    seen: list[str] = []

    @app.before_request
    def set_tenant(req: Request) -> None:
        tenant.set("acme")

    def set_locale() -> Iterator[None]:
        token = locale.set("fr")
        yield
        # Raises ValueError unless teardown runs in the same context as setup.
        locale.reset(token)
        seen.append(locale.get())

    @app.get("/")
    async def endpoint(_locale: Annotated[None, Depends(set_locale)]) -> dict[str, str]:
        return {"tenant": tenant.get(), "locale": locale.get()}

    assert app.test_client().get("/").json() == {"tenant": "acme", "locale": "fr"}
    assert seen == ["none"]


def test_teardown_runs_while_every_worker_waits_for_the_resource_it_releases() -> None:
    app = _app(SYNC_WORKER_THREADS=1)
    connection = threading.Lock()

    def database() -> Iterator[None]:
        yield
        connection.release()

    @app.get("/")
    def endpoint(_database: Annotated[None, Depends(database)]) -> dict[str, bool]:
        return {"connected": connection.acquire(timeout=_TIMEOUT)}

    async def main() -> list[object]:
        client = app.test_client()
        responses = await asyncio.gather(*(client.arequest("GET", "/") for _ in range(3)))
        return [response.json() for response in responses]

    assert asyncio.run(main()) == [{"connected": True}] * 3


def test_cancelled_request_keeps_dependencies_open_until_the_sync_handler_finishes() -> None:
    app = _app()
    started, finish = threading.Event(), threading.Event()
    events: list[str] = []

    def database() -> Iterator[None]:
        try:
            yield
        finally:
            events.append("closed")

    @app.get("/")
    def endpoint(_database: Annotated[None, Depends(database)]) -> str:
        started.set()
        finish.wait(_TIMEOUT)
        events.append("handler finished")
        return "ok"

    async def main() -> None:
        task = asyncio.create_task(app.test_client().arequest("GET", "/"))
        assert await asyncio.to_thread(started.wait, _TIMEOUT)
        task.cancel()
        await asyncio.sleep(0.05)
        assert events == []
        finish.set()
        with pytest.raises(asyncio.CancelledError):
            await task

    asyncio.run(main())
    assert events == ["handler finished", "closed"]


def test_cancellation_during_generator_setup_still_runs_teardown() -> None:
    app = _app()
    started, finish = threading.Event(), threading.Event()
    events: list[str] = []

    def database() -> Iterator[None]:
        started.set()
        finish.wait(_TIMEOUT)
        events.append("opened")
        try:
            yield
        finally:
            events.append("closed")

    @app.get("/")
    async def endpoint(_database: Annotated[None, Depends(database)]) -> str:
        events.append("handler")
        return "ok"

    async def main() -> None:
        task = asyncio.create_task(app.test_client().arequest("GET", "/"))
        assert await asyncio.to_thread(started.wait, _TIMEOUT)
        task.cancel()
        await asyncio.sleep(0)
        finish.set()
        with pytest.raises(asyncio.CancelledError):
            await task

    asyncio.run(main())
    assert events == ["opened", "closed"]


def test_cancelled_request_waiting_for_a_worker_never_runs_its_handler() -> None:
    app = _app(SYNC_WORKER_THREADS=1)
    started, finish = threading.Event(), threading.Event()
    calls: list[str] = []

    @app.get("/<name>")
    def endpoint(name: str) -> str:
        calls.append(name)
        started.set()
        finish.wait(_TIMEOUT)
        return name

    async def main() -> None:
        client = app.test_client()
        running = asyncio.create_task(client.arequest("GET", "/running"))
        assert await asyncio.to_thread(started.wait, _TIMEOUT)
        queued = asyncio.create_task(client.arequest("GET", "/queued"))
        await asyncio.sleep(0.05)
        queued.cancel()
        with pytest.raises(asyncio.CancelledError):
            await queued
        finish.set()
        assert (await running).text == "running"

    asyncio.run(main())
    assert calls == ["running"]


def test_abandoned_waits_for_a_worker_are_not_kept() -> None:
    workers = WorkerThreads(1)

    async def main() -> None:
        await workers.acquire_slot(wait=True)
        leaving = [asyncio.create_task(workers.acquire_slot(wait=True)) for _ in range(20)]
        staying = asyncio.create_task(workers.acquire_slot(wait=True))
        await asyncio.sleep(0.01)
        for task in leaving:
            task.cancel()
        await asyncio.gather(*leaving, return_exceptions=True)
        assert len(workers._waiting) == 1
        workers.return_slot()
        await asyncio.wait_for(staying, _TIMEOUT)

    asyncio.run(main())
    assert not workers._waiting


def test_stop_iteration_from_a_sync_handler_is_a_server_error() -> None:
    app = _app()

    @app.get("/")
    def endpoint() -> str:
        return next(iter([]))

    assert app.test_client().get("/").status_code == 500


@pytest.mark.parametrize("value", [0, -1, True, 1.5, "4"])
def test_sync_worker_threads_must_be_a_positive_integer(value: object) -> None:
    with pytest.raises(ValueError, match="SYNC_WORKER_THREADS"):
        _app(SYNC_WORKER_THREADS=value)


def test_sync_code_in_one_request_shares_a_thread() -> None:
    """sqlite3 raises ProgrammingError when a connection is used or closed on another thread."""
    app = _app()
    threads: dict[str, set[int]] = {}
    closed: list[bool] = []

    @app.before_request
    def before(req: Request) -> None:
        threads.setdefault(req.path, set()).add(threading.get_ident())

    @app.after_request
    def after(req: Request, response: Response) -> Response:
        threads[req.path].add(threading.get_ident())
        return response

    def database() -> Iterator[sqlite3.Connection]:
        connection = sqlite3.connect(":memory:")
        yield connection
        connection.close()
        closed.append(True)

    @app.get("/<name>")
    def endpoint(name: str, connection: Annotated[sqlite3.Connection, Depends(database)]) -> str:
        time.sleep(0.002)
        return connection.execute("select ?", (name,)).fetchone()[0]

    async def main() -> list[str]:
        client = app.test_client()
        return [r.text for r in await asyncio.gather(*(client.arequest("GET", f"/{index}") for index in range(20)))]

    assert asyncio.run(main()) == [str(index) for index in range(20)]
    assert len(closed) == 20
    assert all(len(used) == 1 for used in threads.values())


@pytest.mark.parametrize("async_handler", [False, True])
def test_requests_holding_a_pooled_resource_are_not_blocked_by_requests_waiting_for_it(async_handler: bool) -> None:
    app = _app(SYNC_WORKER_THREADS=3)
    pool = threading.Semaphore(1)

    def database() -> Iterator[bool]:
        acquired = pool.acquire(timeout=_TIMEOUT)
        yield acquired
        if acquired:
            pool.release()

    def sync_endpoint(acquired: Annotated[bool, Depends(database)]) -> dict[str, bool]:
        return {"acquired": acquired}

    async def async_endpoint(acquired: Annotated[bool, Depends(database)]) -> dict[str, bool]:
        await asyncio.sleep(0.002)
        return {"acquired": acquired}

    app.add_route("/", async_endpoint if async_handler else sync_endpoint, methods={"GET"})

    async def main() -> list[object]:
        client = app.test_client()
        return [r.json() for r in await asyncio.gather(*(client.arequest("GET", "/") for _ in range(12)))]

    assert asyncio.run(main()) == [{"acquired": True}] * 12


def test_limit_applies_to_running_sync_code() -> None:
    app = _app(SYNC_WORKER_THREADS=2)
    lock = threading.Lock()
    running = 0
    peak = 0

    @app.get("/")
    def endpoint() -> str:
        nonlocal running, peak
        with lock:
            running += 1
            peak = max(peak, running)
        time.sleep(0.005)
        with lock:
            running -= 1
        return "ok"

    async def main() -> None:
        client = app.test_client()
        await asyncio.gather(*(client.arequest("GET", "/") for _ in range(12)))

    asyncio.run(main())
    assert peak == 2


@dataclass
class _Upload:
    size: int


def test_slow_uploads_do_not_use_up_the_limit() -> None:
    """A client that sends its body slowly must not stop other requests from running sync code."""
    app = _app(SYNC_WORKER_THREADS=1)

    def database() -> Iterator[None]:
        yield

    @app.post("/upload")
    def upload(_database: Annotated[None, Depends(database)], body: Annotated[_Upload, Body()]) -> dict[str, int]:
        return {"size": body.size}

    @app.get("/")
    def endpoint() -> str:
        return "ok"

    async def main() -> None:
        body_ready = asyncio.Event()
        statuses: list[int] = []

        async def receive() -> dict[str, Any]:
            await body_ready.wait()
            return {"type": "http.request", "body": b'{"size": 1}', "more_body": False}

        async def send(message: dict[str, Any]) -> None:
            if message["type"] == "http.response.start":
                statuses.append(message["status"])

        def scope() -> dict[str, Any]:
            return {
                "type": "http",
                "method": "POST",
                "scheme": "http",
                "path": "/upload",
                "query_string": b"",
                "headers": [(b"host", b"localhost"), (b"content-type", b"application/json")],
                "client": ("127.0.0.1", 1),
            }

        uploads = [asyncio.create_task(app(scope(), receive, send)) for _ in range(5)]
        await asyncio.sleep(0.05)
        response = await asyncio.wait_for(app.test_client().arequest("GET", "/"), _TIMEOUT)
        assert response.text == "ok"
        assert statuses == []
        body_ready.set()
        await asyncio.gather(*uploads)
        assert statuses == [200] * 5

    asyncio.run(main())


def test_context_variable_token_can_be_reset_by_a_later_sync_hook() -> None:
    app = _app()
    tenant: ContextVar[str] = ContextVar("tenant")

    @app.before_request
    def bind(req: Request) -> None:
        req.scope["token"] = tenant.set("acme")

    @app.after_request
    def unbind(req: Request, response: Response) -> Response:
        tenant.reset(req.scope["token"])
        return response

    @app.after_request
    async def check(req: Request, response: Response) -> Response:
        response.headers["x-tenant"] = tenant.get("unset")
        return response

    @app.get("/")
    async def endpoint() -> str:
        return tenant.get()

    response = app.test_client().get("/")
    assert (response.status_code, response.text, response.headers["x-tenant"]) == (200, "acme", "unset")


def test_generator_teardown_sees_current_context_and_session() -> None:
    app = _app()
    action: ContextVar[str] = ContextVar("action", default="none")
    seen: list[tuple[str, bool]] = []

    def audit() -> Iterator[None]:
        try:
            yield
        finally:
            seen.append((action.get(), "dirty" in session()))

    @app.get("/")
    async def endpoint(_audit: Annotated[None, Depends(audit)]) -> str:
        action.set("deleted")
        session["dirty"] = True
        raise LookupError

    assert app.test_client().get("/").status_code == 500
    # A failed request's session changes are discarded before request-scoped teardown.
    assert seen == [("deleted", False)]


@pytest.mark.parametrize("cancellations", [1, 3])
def test_cancellation_never_skips_generator_teardown(cancellations: int) -> None:
    app = _app(SYNC_WORKER_THREADS=1)
    opened = 0
    setups = 0

    def database() -> Iterator[None]:
        nonlocal opened, setups
        opened += 1
        setups += 1
        try:
            yield
        finally:
            opened -= 1

    @app.get("/")
    async def endpoint(_database: Annotated[None, Depends(database)]) -> str:
        await asyncio.sleep(0)
        return "ok"

    async def main() -> None:
        client = app.test_client()
        for steps in range(40):
            task = asyncio.create_task(client.arequest("GET", "/"))
            for _ in range(steps):
                await asyncio.sleep(0.0001)
            for _ in range(cancellations):
                task.cancel()
                await asyncio.sleep(0)
            await asyncio.wait([task])

    asyncio.run(main())
    assert setups > 0
    assert opened == 0


def test_cancelled_future_error_from_sync_code_is_a_server_error() -> None:
    app = _app()

    @app.get("/")
    def endpoint() -> str:
        raise concurrent.futures.CancelledError

    def backend(req: Request) -> User:
        raise concurrent.futures.CancelledError

    app.register_auth_backend("broken", backend)

    @app.get("/private")
    @app.authorize(backend="broken")
    async def private() -> str:
        return "secret"

    client = app.test_client()
    for path in ("/", "/private"):
        response = client.get(path)
        assert response.status_code == 500
        assert "content-security-policy" in response.headers


def test_sync_error_handler_can_log_and_reraise_the_active_exception(caplog: pytest.LogCaptureFixture) -> None:
    app = _app()
    logger = logging.getLogger("tests.sync_error_handler")

    @app.errorhandler(LookupError)
    def handler(req: Request, exc: Exception) -> str:
        logger.exception("unhandled")  # noqa: LOG004 - Flasgo calls error handlers while handling the exception
        try:
            raise
        except LookupError as active:
            return f"same exception: {active is exc}"

    @app.get("/")
    async def endpoint() -> str:
        raise LookupError("missing row")

    assert app.test_client().get("/").text == "same exception: True"
    record = next(record for record in caplog.records if record.name == logger.name)
    assert isinstance(record.exc_info, tuple)
    assert str(record.exc_info[1]) == "missing row"


@pytest.mark.parametrize("sync_validator", [True, False])
def test_parallel_requests_cannot_test_more_credentials_than_the_failure_limit(sync_validator: bool) -> None:
    app = _app(SECURITY_FAILURE_RATE_LIMIT=5)
    tested: list[str] = []

    def validate(token: str) -> None:
        tested.append(token)
        time.sleep(0.001)

    async def validate_async(token: str) -> None:
        tested.append(token)
        await asyncio.sleep(0.001)

    app.register_auth_backend("bearer", bearer_token_backend(validate if sync_validator else validate_async))

    @app.get("/")
    @app.authorize(backend="bearer")
    async def endpoint() -> str:
        return "secret"

    async def main() -> list[int]:
        client = app.test_client()
        requests = (client.arequest("GET", "/", headers={"authorization": f"Bearer guess-{index}"}) for index in range(60))
        return [response.status_code for response in await asyncio.gather(*requests)]

    statuses = asyncio.run(main())
    assert len(tested) == 5
    assert (statuses.count(401), statuses.count(429)) == (5, 55)


def test_parallel_requests_with_valid_credentials_all_succeed() -> None:
    app = _app(SECURITY_FAILURE_RATE_LIMIT=5)

    def validate(token: str) -> User:
        time.sleep(0.001)
        return User(id=token, is_authenticated=True)

    app.register_auth_backend("bearer", bearer_token_backend(validate))

    @app.get("/")
    @app.authorize(backend="bearer")
    def endpoint() -> str:
        return "ok"

    async def main() -> None:
        client = app.test_client()
        tasks = [asyncio.create_task(client.arequest("GET", "/", headers={"authorization": "Bearer alice"})) for _ in range(60)]
        await asyncio.sleep(0.002)
        # Cancelling requests that wait for their turn must not stop the ones behind them.
        for task in tasks[10:30]:
            task.cancel()
        results = await asyncio.wait_for(asyncio.gather(*tasks, return_exceptions=True), _TIMEOUT)
        assert [r.text for r in results if not isinstance(r, BaseException)].count("ok") >= 40

    asyncio.run(main())


def test_cancelling_an_attempt_as_it_is_resumed_resumes_the_next_one() -> None:
    throttle = SecurityFailureThrottle(SecurityConfig(secret_key="x" * 40, security_failure_rate_limit=1))
    finished: list[str] = []

    async def attempt(name: str) -> None:
        async with throttle.attempt("client"):
            finished.append(name)

    async def main() -> None:
        async with throttle.attempt("client"):
            # A task that inherits this context counts as part of the unfinished attempt; separate requests do not.
            second, third = (asyncio.create_task(attempt(name), context=Context()) for name in ("second", "third"))
            await asyncio.sleep(0.01)
            assert finished == []
        # Leaving the block chose the second attempt to run next, but it has not resumed yet.
        second.cancel()
        await asyncio.wait_for(third, _TIMEOUT)

    asyncio.run(main())
    assert finished == ["third"]


def test_cancelled_request_returns_its_thread() -> None:
    app = _app()
    threads: list[int] = []

    @app.before_request
    def before(req: Request) -> None:
        threads.append(threading.get_ident())

    @app.get("/")
    async def endpoint() -> str:
        await asyncio.sleep(60)
        return "ok"

    async def main() -> None:
        client = app.test_client()
        for _ in range(3):
            task = asyncio.create_task(client.arequest("GET", "/"))
            await asyncio.sleep(0.05)
            task.cancel()
            await asyncio.wait([task])
            await asyncio.sleep(0.05)

    asyncio.run(main())
    assert len(threads) == 3
    assert len(set(threads)) == 1


_SCRIPT = """
import asyncio, os, sys
from collections.abc import Iterator
from typing import Annotated
from flasgo import Depends, Flasgo

app = Flasgo(settings={"CSRF_ENABLED": False})

@app.get("/")
def endpoint() -> str:
    return "ok"

def database() -> Iterator[None]:
    yield

@app.get("/wait")
async def wait(_database: Annotated[None, Depends(database)]) -> str:
    await asyncio.sleep(60)
    return "ok"
"""


def _run_script(body: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run([sys.executable, "-W", "ignore", "-c", _SCRIPT + body], capture_output=True, text=True, timeout=20, check=False)


@pytest.mark.skipif(not hasattr(os, "fork"), reason="requires os.fork")
def test_forked_process_serves_sync_handlers_after_the_parent_used_them() -> None:
    result = _run_script("""
asyncio.run(app.test_client().arequest("GET", "/"))
if os.fork() == 0:
    response = asyncio.run(asyncio.wait_for(app.test_client().arequest("GET", "/"), 5))
    sys.exit(0 if response.text == "ok" else 1)
sys.exit(os.waitstatus_to_exitcode(os.wait()[1]))
""")
    assert result.returncode == 0, result.stderr


def test_abandoned_request_does_not_stop_the_process_from_exiting() -> None:
    result = _run_script("""
loop = asyncio.new_event_loop()
task = loop.create_task(app.test_client().arequest("GET", "/wait"))
loop.call_later(0.1, loop.stop)
loop.run_forever()
os.write(1, b"stopped")
""")
    assert (result.returncode, result.stdout) == (0, "stopped"), result.stderr
