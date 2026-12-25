"""Skipping unused per-request resources must not change dependency cleanup or session rollback."""

import asyncio
from collections.abc import Generator
from typing import Any

import pytest

from flasgo import Depends, Flasgo, HTTPException
from flasgo._threads import WorkerThreads
from flasgo.app import _copy_session
from flasgo.di import DependencyContext
from flasgo.session import Session


def test_unused_dependency_scopes_close_without_hiding_the_exception() -> None:
    async def run() -> None:
        context = DependencyContext(WorkerThreads().for_request())
        with pytest.raises(ValueError, match="handler failed"):
            async with context.function_stack:
                raise ValueError("handler failed")
        await context.close_request(ValueError("handler failed"))
        await context.close_request()

    asyncio.run(run())


@pytest.mark.parametrize("scope", ["function", "request"])
def test_cleanup_runs_once_even_when_the_scope_is_closed_repeatedly(scope: Any) -> None:
    closed = []

    def resource() -> Generator[str]:
        yield "resource"
        closed.append(scope)

    async def run() -> None:
        context = DependencyContext(WorkerThreads().for_request())
        async with context.function_stack:
            assert await context.enter(resource(), Depends(resource, scope=scope)) == "resource"
            assert closed == []
        await context.close_request()
        await context.close_request()

    asyncio.run(run())
    assert closed == [scope]


def test_scope_can_be_used_again_after_it_was_closed_empty() -> None:
    """A stream attached while finishing the response is registered after an earlier close and must still be closed."""
    closed = []

    async def close() -> None:
        closed.append("closed")

    async def run() -> None:
        context = DependencyContext(WorkerThreads().for_request())
        await context.close_request()
        context.request_stack.open().push_async_callback(close)
        await context.close_request()
        await context.close_request()

    asyncio.run(run())
    assert closed == ["closed"]


@pytest.mark.parametrize("scope", ["function", "request"])
def test_provider_cannot_suppress_the_application_exception(scope: Any) -> None:
    def resource() -> Generator[str]:
        try:
            yield "resource"
        except ValueError:
            return

    async def run() -> None:
        context = DependencyContext(WorkerThreads().for_request())
        await context.enter(resource(), Depends(resource, scope=scope))
        error = ValueError("handler failed")
        stack = context.function_stack if scope == "function" else context.request_stack
        with pytest.raises(RuntimeError, match="must not suppress"):
            await stack.__aexit__(ValueError, error, None)

    asyncio.run(run())


@pytest.mark.parametrize("data", [{}, {"count": 1}, {"roles": ["admin"]}])
def test_session_snapshot_never_shares_state_with_the_live_session(data: dict[str, Any]) -> None:
    live = Session(data, modified=True, _session_id="id", _stored=b"raw", _rotate=True)
    snapshot = _copy_session(live)
    assert snapshot == live
    assert snapshot.data is not live.data
    before = {key: list(value) if isinstance(value, list) else value for key, value in data.items()}
    live["added"] = True
    for value in live.data.values():
        if isinstance(value, list):
            value.append("mutated")
    assert snapshot.data == before


def test_failed_request_with_no_prior_session_does_not_persist_its_writes() -> None:
    app = Flasgo()
    seen = []

    @app.get("/")
    def endpoint(request: Any) -> str:
        request.session["user_id"] = 1
        raise HTTPException(409, "conflict")

    @app.errorhandler(HTTPException)
    def handle(request: Any, _exc: Exception) -> tuple[str, int]:
        seen.append(dict(request.session))
        return "handled", 409

    client = app.test_client()
    assert client.get("/").status_code == 409
    assert seen == [{}]
    assert "flasgo-session" not in client.cookies
    assert "flasgo-csrf" in client.cookies
