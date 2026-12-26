"""Regression tests for the review before the 0.13 release, each next to a test for the legitimate use."""

import asyncio
import errno
import functools
import gc
import inspect
import io
import json
import math
import socket
import sqlite3
import sys
import threading
import time
import traceback
import types
import weakref
from collections import OrderedDict, deque
from collections.abc import AsyncGenerator, AsyncIterator, Callable, Iterator
from dataclasses import dataclass, field
from pathlib import Path
from typing import Annotated, Any, NamedTuple, Self, cast

import attrs
import pytest
import uvicorn

import flasgo.logging as logging_module
import flasgo.staticfiles as staticfiles_module
import flasgo.streaming as streaming_module
from flasgo import (
    AllowAny,
    BackgroundTasks,
    Blueprint,
    Body,
    Depends,
    EventSourceResponse,
    Flasgo,
    HasScope,
    HTTPException,
    IsAuthenticated,
    JinjaTemplates,
    Request,
    Response,
    ServerSentEvent,
    SSRFViolation,
    User,
    WebSocket,
    WebSocketDisconnect,
    bearer_token_backend,
    current_user,
    request,
    session,
)
from flasgo._callables import signature_path, underlying_callables, wrapped_functions
from flasgo.auth import Permission, is_same_permission
from flasgo.logging import configure_logging, release_traceback
from flasgo.policy import policy_snapshot
from flasgo.security import SecurityConfig
from flasgo.server import run_dev_server
from flasgo.validation import _model_hints


def _app(**settings: Any) -> Flasgo:
    app = Flasgo(settings={"CSRF_ENABLED": False, **settings})
    app.register_auth_backend("bearer", bearer_token_backend(_user))
    return app


def _user(token: str) -> User | None:
    users = {"alice": frozenset[str](), "admin": frozenset({"admin"})}
    return User(id=token, is_authenticated=True, scopes=users[token]) if token in users else None


def _fail() -> str:
    raise ValueError("bad value")


def _bearer(token: str) -> dict[str, str]:
    return {"authorization": f"Bearer {token}"}


def _statuses(app: Flasgo, path: str = "/") -> list[int]:
    client = app.test_client()
    return [client.get(path, headers=headers).status_code for headers in ({}, _bearer("alice"), _bearer("admin"))]


@pytest.fixture
def logs() -> Iterator[io.StringIO]:
    stream = io.StringIO()
    logger = configure_logging(stream=stream)
    yield stream
    logger.handlers.clear()
    logger.propagate = True


# --- The proxies as dependencies ---


@pytest.mark.parametrize("proxy", [current_user, session, request], ids=["current_user", "session", "request"])
def test_context_proxies_can_be_dependencies(proxy: Any) -> None:
    app = _app()

    @app.get("/parameter")
    async def parameter(value: Annotated[Any, Depends(proxy)]) -> str:
        return type(value).__name__

    app.get("/route", dependencies=[Depends(proxy)])(lambda: "ok")
    client = app.test_client()
    assert [client.get(path).text for path in ("/parameter", "/route")] == [
        {current_user: "User", session: "Session", request: "Request"}[proxy],
        "ok",
    ]


def test_context_proxies_outside_a_request_equal_only_themselves() -> None:
    assert current_user == current_user
    assert current_user != User.anonymous()
    assert current_user != session
    assert len({current_user, session, request, current_user}) == 3


# --- The startup check of authorize() ---


class _IsOwner:
    def __init__(self, resource: str = "post") -> None:
        self.resource = resource

    def has_permission(self, request: Request, user: User) -> bool:
        return user.is_authenticated


@dataclass(slots=True, eq=False)
class _Slotted:
    resource: str = "post"
    roles: list[Any] = field(default_factory=lambda: [_IsOwner()])

    def has_permission(self, request: Request, user: User) -> bool:
        return user.is_authenticated


class _Locked(_IsOwner):
    def __init__(self) -> None:
        self.lock = threading.Lock()


def _require(role: str) -> Callable[[Request, User], bool]:
    def check(request: Request, user: User) -> bool:
        return user.is_authenticated and role != "nobody"

    return check


def _require_anything(request: Request, user: User, *, role: str) -> bool:
    return user.is_authenticated


@pytest.mark.parametrize(
    ("create", "other"),
    [
        (_IsOwner, lambda: _IsOwner("comment")),
        (_Slotted, lambda: _Slotted("comment")),
        (_Slotted, lambda: _Slotted(roles=[_IsOwner("comment")])),
        (lambda: _require("admin"), lambda: _require("owner")),
        (lambda: functools.partial(_require_anything, role="admin"), lambda: functools.partial(_require_anything, role="owner")),
        (lambda: _IsOwner().has_permission, lambda: _IsOwner("comment").has_permission),
        (lambda: HasScope("admin"), lambda: HasScope("owner")),
        (_IsOwner, _Locked),
        (_IsOwner, lambda: _require("admin")),
    ],
    ids=["class", "slots", "nested", "closure", "partial", "method", "eq", "subclass", "kind"],
)
def test_equal_permissions_on_a_dependency_and_its_endpoint(create: Callable[[], Any], other: Callable[[], Any]) -> None:
    for endpoint_permission, starts in ((create(), True), (other(), False)):
        app = _app()

        @app.authorize(create(), backend="bearer")
        def guard() -> str:
            return "secret"

        @app.get("/")
        @app.authorize(endpoint_permission, backend="bearer")
        def view(value: Annotated[str, Depends(guard)]) -> str:
            return value

        if starts:
            assert _statuses(app) == [401, 403 if isinstance(endpoint_permission, HasScope) else 200, 200]
        else:
            with pytest.raises(TypeError, match="same permission objects"):
                app.test_client().get("/")


class _Role(Permission):
    def __init__(self, name: str) -> None:
        self.name = name

    def has_permission(self, request: Request, user: User) -> bool:
        return self.name in user.scopes


class _Tenant(HasScope):
    def __init__(self, scope: str, tenant: str) -> None:
        super().__init__(scope)
        object.__setattr__(self, "tenant", tenant)


class _Text(str):  # noqa: SLOT000 - the attribute is the point
    limit: int


class _Outside:
    """A descriptor that stores the values itself, as SQLAlchemy and others do."""

    def __init__(self) -> None:
        self.values: weakref.WeakKeyDictionary[Any, str] = weakref.WeakKeyDictionary()

    def __get__(self, instance: Any, owner: type | None = None) -> Any:
        return self if instance is None else self.values[instance]

    def __set__(self, instance: Any, value: str) -> None:
        self.values[instance] = value


class _DescribedRole:
    name = _Outside()

    def __init__(self, name: str) -> None:
        self.name = name


def _text(value: str, limit: int) -> _Text:
    text = _Text(value)
    text.limit = limit
    return text


def test_permissions_are_compared_with_all_of_their_state() -> None:
    same: Any = is_same_permission
    assert same(_Role("admin"), _Role("admin"))
    assert not same(_Role("admin"), _Role("user"))
    assert same(_Tenant("read", "a"), _Tenant("read", "a"))
    assert not same(_Tenant("read", "a"), _Tenant("read", "b"))  # The inherited ``__eq__`` knows only the scope.
    assert same(_text("read", 1), _text("read", 1))
    assert not same(_text("read", 1), _text("read", 2))
    assert not same(_DescribedRole("admin"), _DescribedRole("user"))


class _Named(NamedTuple):
    role: str

    def has_permission(self, request: Request, user: User) -> bool:
        return self.role in user.scopes


class _AnyOf:
    def __init__(self, collection: Callable[[list[Any]], Any], *items: Any) -> None:
        self.items = collection(list(items))


@pytest.mark.parametrize("collection", [list, tuple, frozenset, set, deque])
def test_permissions_in_a_collection_are_compared_one_by_one(collection: Any) -> None:
    same: Any = is_same_permission
    first, other = (_AnyOf(collection, _Tenant("read", tenant), _IsOwner()) for tenant in ("a", "b"))
    assert same(first, _AnyOf(collection, _Tenant("read", "a"), _IsOwner()))
    assert not same(first, other)
    assert not same(_AnyOf(OrderedDict.fromkeys, _Tenant("read", "a")), _AnyOf(OrderedDict.fromkeys, _Tenant("read", "b")))
    assert same(_Named("admin"), _Named("admin"))
    assert not same(_Named("admin"), _Named("user"))


def test_permissions_whose_state_cannot_be_compared_differ() -> None:
    assert not is_same_permission(_Locked(), _Locked())
    shared = _Locked()
    assert is_same_permission(shared, shared)

    class Broken(_IsOwner):
        def __eq__(self, other: object) -> bool:
            raise RuntimeError

        __hash__ = None

    assert not is_same_permission(Broken(), Broken())


def test_methods_of_an_authorized_class_can_be_hooks_and_dependencies() -> None:
    app = _app()

    @app.authorize(HasScope("admin"), backend="bearer")
    class Admin:
        def load(self, request: Request) -> None:
            request.scope["loaded"] = True

        @classmethod
        def configuration(cls) -> str:
            return "public"

        def view(self) -> str:
            return "secret"

    view = Admin()
    app.before_request(view.load)
    app.before_request(functools.partial(view.load))
    app.get("/admin", name="admin")(view.view)

    @app.get("/")
    def public(request: Request, value: Annotated[str, Depends(view.configuration)]) -> str:
        return f"{value} {request.scope['loaded']}"

    with app.test_client() as client:
        assert client.get("/").text == "public True"
    assert _statuses(app, "/admin") == [401, 403, 200]


# --- Which failures count as wrong credentials ---


def _guess(app: Flasgo, *, body: bool = False, guesses: int = 8) -> list[int]:
    """Send requests whose body never arrives, unless ``body`` is true, and return their statuses."""

    async def send_one() -> int:
        never = asyncio.Event()

        async def receive() -> dict[str, Any]:
            if not body:
                await never.wait()
            return {"type": "http.request", "body": b"{}", "more_body": False}

        sent: list[dict[str, Any]] = []

        async def send(message: dict[str, Any]) -> None:
            sent.append(message)

        headers = [(b"host", b"localhost"), (b"x-pin", b"0000"), (b"authorization", b"Bearer alice")]
        scope = {"type": "http", "method": "GET", "path": "/", "headers": headers, "client": ("192.0.2.1", 1), "query_string": b""}
        await app(scope, receive, send)
        return sent[0]["status"]

    async def run() -> list[int]:
        return [await send_one() for _ in range(guesses)]

    return asyncio.run(run())


@pytest.mark.parametrize(("own_timeout", "raw"), [(False, False), (True, False), (True, True)])
@pytest.mark.parametrize("where", ["backend", "permission"])
def test_withheld_bodies_do_not_hide_wrong_credentials(where: str, own_timeout: bool, raw: bool) -> None:
    app = _app(SECURITY_FAILURE_RATE_LIMIT=3, REQUEST_READ_TIMEOUT_SECONDS=5 if own_timeout else 0.01)

    async def check(request: Request) -> bool:
        if request.headers.get("x-pin") == "4711":
            return True
        async with asyncio.timeout(0.01 if own_timeout else 5):
            if raw:
                return bool((await request.receive())["body"])
            return "pin" in await Request(request.scope, request.receive).json()

    async def backend(request: Request) -> User | None:
        return User(id="1", is_authenticated=True) if await check(request) else None

    async def permission(request: Request, user: User) -> bool:
        return await check(request)

    app.register_auth_backend("pin", backend)
    guard = app.authorize(backend="pin") if where == "backend" else app.authorize(permission, backend="bearer")
    app.get("/")(guard(lambda: "secret"))
    refused = 500 if where == "backend" else 403
    assert _guess(app) == [refused] * 3 + [429] * 5


def test_an_outage_after_a_complete_body_is_not_counted() -> None:
    app = _app(SECURITY_FAILURE_RATE_LIMIT=3)

    async def backend(request: Request) -> User | None:
        await request.json()
        raise ConnectionError("the user service is down")

    app.register_auth_backend("pin", backend)
    app.get("/")(app.authorize(backend="pin")(lambda: "secret"))
    assert _guess(app, body=True) == [500] * 8


def _refused_url(cause: Exception) -> Exception:
    error = SSRFViolation("Outbound host could not be resolved.")
    error.__cause__ = cause
    return error


@pytest.mark.parametrize(
    ("error", "counted"),
    [
        (_refused_url(socket.gaierror("unknown host")), True),
        (_refused_url(TimeoutError()), True),
        (OSError(errno.ENAMETOOLONG, "File name too long"), True),
        (OSError(errno.EINVAL, "Invalid argument"), True),
        (OSError("bad token"), True),
        (OSError(errno.ENETUNREACH, "Network is unreachable"), False),
        (OSError(errno.EHOSTUNREACH, "No route to host"), False),
        (OSError("Multiple exceptions: [Errno 111] Connect call failed, [Errno 101] Connect call failed"), False),
        (socket.gaierror("the user service is gone"), False),
    ],
)
def test_only_network_errors_are_outages(error: Exception, counted: bool) -> None:
    app = _app(SECURITY_FAILURE_RATE_LIMIT=3)

    def backend(request: Request) -> User | None:
        raise error

    app.register_auth_backend("pin", backend)
    app.get("/")(app.authorize(backend="pin")(lambda: "secret"))
    assert _guess(app, body=True) == ([500] * 3 + [429] * 5 if counted else [500] * 8)


# --- Models that name a class defined later ---


@dataclass
class _Order:
    items: list[_Item]


def _order_app(monkeypatch: pytest.MonkeyPatch) -> Flasgo:
    """Register a route while a class that its model names does not exist yet, as in a module that is loading."""
    app = _app(ENABLE_DOCS=True)
    item = _Item
    monkeypatch.delitem(globals(), "_Item")

    @app.post("/")
    async def create(order: Annotated[_Order, Body()]) -> dict[str, Any]:
        return {"items": len(order.items), "kind": type(order.items[0]).__name__}

    monkeypatch.setitem(globals(), "_Item", item)
    return app


def test_a_model_may_name_a_class_defined_later(monkeypatch: pytest.MonkeyPatch) -> None:
    client = _order_app(monkeypatch).test_client()
    assert client.post("/", json={"items": [{"name": "x"}]}).json() == {"items": 1, "kind": "_Item"}
    assert client.post("/", json={"items": [{"name": 5}]}).status_code == 422


def test_documentation_describes_a_class_defined_later(monkeypatch: pytest.MonkeyPatch) -> None:
    schemas = _order_app(monkeypatch).openapi_spec()["components"]["schemas"]
    assert any("name" in schema.get("properties", {}) for schema in schemas.values())


@dataclass
class _Item:
    name: str


# --- One exception object raised again and again ---


class _Unavailable(Exception):
    pass


_SHARED = _Unavailable("shared")
_SHARED_HTTP = HTTPException(403, "shared")


def _raise_shared(*_args: Any, **_kwargs: Any) -> Any:
    raise _SHARED


def _raise_shared_http(*_args: Any, **_kwargs: Any) -> Any:
    raise _SHARED_HTTP


def _raising_app(where: str) -> Flasgo:
    app = _app(SECURITY_FAILURE_RATE_LIMIT=0, SECURITY_ENFORCE_ALLOWED_HOSTS=False)
    if where == "permission":
        app.get("/")(app.authorize(_raise_shared, backend="bearer")(lambda: "ok"))
    elif where == "http permission":
        app.get("/")(app.authorize(_raise_shared_http, backend="bearer")(lambda: "ok"))
    elif where == "backend":
        app.register_auth_backend("broken", _raise_shared)
        app.get("/")(app.authorize(backend="broken")(lambda: "ok"))
    elif where == "handler":
        app.get("/")(lambda: str(_raise_shared()))
    elif where == "error handler":
        app.errorhandler(ValueError)(_raise_shared)
        app.get("/")(_fail)
    elif where == "background":
        app.get("/")(lambda: Response(b"ok", background=_background(_raise_shared)))
    elif where == "cleanup":

        def resource() -> Iterator[None]:
            yield
            _raise_shared()

        app.get("/", dependencies=[Depends(resource)])(lambda: "ok")
    return app


def _background(function: Callable[..., Any]) -> BackgroundTasks:
    tasks = BackgroundTasks()
    tasks.add_task(function)
    return tasks


@pytest.mark.parametrize("where", ["permission", "http permission", "backend", "handler", "error handler", "background", "cleanup"])
def test_raising_one_exception_object_repeatedly_logs_only_the_last_time(where: str, logs: io.StringIO) -> None:
    client = _raising_app(where).test_client()
    sizes = []
    for _ in range(5):
        before = logs.tell()
        client.get("/", headers=_bearer("alice"))
        sizes.append(logs.tell() - before)
    # The traceback is still there, and as long as the first one.
    assert "Traceback" in logs.getvalue()
    assert "raise _SHARED" in logs.getvalue()
    assert max(sizes) - min(sizes) < 20, sizes


def test_raising_one_exception_object_in_websocket_handlers_logs_only_the_last_time(logs: io.StringIO) -> None:
    app = _app()

    @app.websocket("/ws")
    async def handler(websocket: WebSocket) -> None:
        await websocket.accept()
        _raise_shared()

    sizes = []
    with app.test_client() as client:
        for _ in range(5):
            before = logs.tell()
            with client.websocket_connect("/ws") as websocket, pytest.raises(WebSocketDisconnect):
                websocket.receive_text()
            sizes.append(logs.getvalue()[before:].count("raise _SHARED"))
    assert sizes == [1] * 5


@dataclass(frozen=True)
class _Frozen(Exception):
    reason: str = "frozen"


def _raise_frozen(*_args: Any, **_kwargs: Any) -> Any:
    raise _Frozen


def test_immutable_exceptions_are_handled_like_others() -> None:
    app = _app(SECURITY_FAILURE_RATE_LIMIT=3)
    ran: list[str] = []
    app.register_auth_backend("broken", _raise_frozen)
    app.get("/backend", name="backend")(app.authorize(backend="broken")(lambda: "ok"))
    app.get("/handler", name="handler")(lambda: str(_raise_frozen()))
    tasks = BackgroundTasks()
    tasks.add_task(_raise_frozen)
    tasks.add_task(ran.append, "second")
    app.get("/background", name="background")(lambda: Response(b"ok", background=tasks))

    @app.websocket("/ws")
    async def feed(websocket: WebSocket) -> None:
        await websocket.accept()
        _raise_frozen()

    with app.test_client() as client:
        assert [client.get(path).status_code for path in ("/handler", "/background")] == [500, 200]
        assert ran == ["second"]
        with client.websocket_connect("/ws") as websocket, pytest.raises(WebSocketDisconnect) as closed:
            websocket.receive_text()
        assert closed.value.code == 1011
        assert [client.get("/backend").status_code for _ in range(5)] == [500, 500, 500, 429, 429]


@pytest.mark.parametrize("asynchronous", [False, True])
def test_error_handlers_get_immutable_exceptions(asynchronous: bool) -> None:
    app = _app()

    async def later(request: Request, error: _Frozen) -> tuple[str, int]:
        return error.reason, 418

    app.errorhandler(_Frozen)(later if asynchronous else lambda request, error: (error.reason, 418))
    app.get("/")(lambda: str(_raise_frozen()))
    assert app.test_client().get("/").status_code == 418


def test_wrong_credentials_that_raise_an_immutable_exception_in_a_permission_are_counted() -> None:
    app = _app(SECURITY_FAILURE_RATE_LIMIT=3)
    app.get("/")(app.authorize(_raise_frozen, backend="bearer")(lambda: "ok"))
    client = app.test_client()
    assert [client.get("/", headers=_bearer("alice")).status_code for _ in range(5)] == [403, 403, 403, 429, 429]


@pytest.mark.parametrize("how", ["itself", "cause", "context", "group"])
def test_an_exception_object_that_an_error_handler_answers_does_not_keep_every_request(how: str) -> None:
    app = _app()
    shared = _Unavailable("shared")
    lengths: list[int] = []

    def fail() -> str:
        if how == "itself":
            raise shared
        if how == "group":
            raise ExceptionGroup("failures", [shared])
        try:
            raise shared
        except _Unavailable as error:
            if how == "cause":
                raise ValueError from error
            raise ValueError  # noqa: B904 - the context is what this tests

    @app.errorhandler(Exception)
    def answer(request: Request, error: Exception) -> tuple[str, int]:
        lengths.append(len(traceback.extract_tb(shared.__traceback__)))
        return "failed", 500

    app.get("/")(fail)
    client = app.test_client()
    for _ in range(6):
        client.get("/")
    assert max(lengths[2:]) <= 2 * max(lengths[0], 1), lengths


def test_error_handlers_do_not_see_a_mark_on_a_shared_exception() -> None:
    app = _app()
    shared = _Unavailable("shared")
    shared.code = "q1"  # ty: ignore[missing-attribute]

    def fail() -> str:
        raise shared

    app.errorhandler(_Unavailable)(lambda request, error: dict(vars(error)))
    app.get("/")(fail)
    client = app.test_client()
    assert [client.get("/").json() for _ in range(3)] == [{"code": "q1"}] * 3


def test_error_handler_and_its_background_task_still_get_the_traceback() -> None:
    app = _app()
    frames: list[bool] = []

    @app.errorhandler(ValueError)
    def report(request: Request, error: ValueError) -> Response:
        frames.append(error.__traceback__ is not None)
        return Response(b"", status_code=400, background=_background(lambda: frames.append(error.__traceback__ is not None)))

    app.get("/")(_fail)
    assert app.test_client().get("/").status_code == 400
    assert frames == [True, True]


def test_an_exception_that_the_application_keeps_after_the_response_has_its_traceback() -> None:
    app = _app()
    reports: list[ValueError] = []

    @app.errorhandler(ValueError)
    def report(request: Request, error: ValueError) -> tuple[str, int]:
        reports.append(error)  # For example for a task that sends reports later.
        return "failed", 400

    app.get("/")(_fail)
    client = app.test_client()
    assert [client.get("/").status_code for _ in range(2)] == [400, 400]
    assert all(error.__traceback__ is not None for error in reports)


def test_the_log_shows_a_shared_exception_after_its_error_handler_failed(logs: io.StringIO) -> None:
    app = _app()

    @app.errorhandler(_Unavailable)
    def broken(request: Request, error: _Unavailable) -> str:
        raise KeyError("handler")

    app.get("/")(lambda: str(_raise_shared()))
    client = app.test_client()
    for _ in range(3):
        before = logs.tell()
        client.get("/")
        assert "raise _SHARED" in logs.getvalue()[before:].partition("unhandled-exception")[2]


def test_debug_page_and_log_keep_the_traceback_if_an_error_handler_raises_the_error_again(logs: io.StringIO) -> None:
    app = _app(DEBUG=True)

    @app.errorhandler(ValueError)
    def give_up(request: Request, error: ValueError) -> Response:
        raise error

    @app.get("/")
    def broken() -> str:
        raise ValueError("bad value")

    app.test_client().get("/")
    last = logs.getvalue().partition("unhandled-exception")[2]
    assert "in broken" in last


# --- Error handlers ---


@pytest.mark.parametrize("asynchronous", [False, True])
def test_error_handler_may_return_an_http_exception(asynchronous: bool) -> None:
    app = _app()
    answer = HTTPException(400, "bad input", {"Retry-After": "5"})

    async def later(request: Request, error: Exception) -> HTTPException:
        return answer

    app.errorhandler(ValueError)(later if asynchronous else lambda request, error: answer)
    app.errorhandler(HTTPException)(lambda request, error: error)
    app.get("/")(_fail)
    app.get("/missing", name="missing")(lambda: HTTPException(410, "gone"))
    app.get("/odd", name="odd")(lambda: HTTPException(700))
    client = app.test_client()
    response = client.get("/")
    assert (response.status_code, response.text, response.headers["retry-after"]) == (400, "bad input", "5")
    assert [client.get(path).status_code for path in ("/missing", "/nowhere", "/odd")] == [410, 404, 500]


# --- Streams ---


@pytest.mark.parametrize("stubborn", [False, True])
def test_an_event_source_that_goes_on_after_its_cancellation_ends_at_once(stubborn: bool) -> None:
    app = _app()
    cleaned: list[str] = []

    async def events() -> AsyncIterator[ServerSentEvent]:
        try:
            while True:
                yield ServerSentEvent(data="tick")
                await asyncio.sleep(0.01 if not cleaned else 0)
                await asyncio.sleep(3600)
        except asyncio.CancelledError:
            if not stubborn:
                raise
            yield ServerSentEvent(data="bye")
        finally:
            cleaned.append("done")

    @app.get("/")
    async def stream() -> EventSourceResponse:
        return EventSourceResponse(events(), cleanup_timeout=30)

    async def run() -> None:
        started = asyncio.Event()
        incoming = [{"type": "http.request", "body": b"", "more_body": False}]

        async def receive() -> dict[str, Any]:
            if incoming:
                return incoming.pop()
            await started.wait()
            return {"type": "http.disconnect"}

        async def send(message: dict[str, Any]) -> None:
            if message.get("body"):
                started.set()

        scope = {"type": "http", "method": "GET", "path": "/", "headers": [(b"host", b"localhost")], "query_string": b""}
        async with asyncio.timeout(5):
            await app(scope, receive, send)

    asyncio.run(run())
    assert cleaned == ["done"]


# --- Broadcasts to a WebSocket that the server closed ---


@pytest.mark.parametrize("ending", ["raises", "returns", "closes", "lingers"])
def test_closing_one_websocket_does_not_break_a_broadcast_to_it(ending: str) -> None:
    app = _app()
    members: dict[str, WebSocket] = {}
    ended = asyncio.Event()
    results: list[str] = []

    @app.websocket("/room/<name>")
    async def room(websocket: WebSocket, name: str) -> None:
        await websocket.accept()
        members[name] = websocket
        text = await websocket.receive_text()
        if name == "mallory":
            if ending == "raises":
                raise KeyError(text)
            if ending in {"closes", "lingers"}:
                await websocket.close(1008, "bye")
            if ending == "lingers":
                await ended.wait()
            return
        for action in (members["mallory"].send_text, lambda _text: members["mallory"].receive_text()):
            try:
                await action(text)
            except WebSocketDisconnect:
                results.append("gone")
        await websocket.send_text("still here")
        ended.set()

    with (
        app.test_client() as client,
        client.websocket_connect("/room/alice") as alice,
        client.websocket_connect("/room/mallory") as mallory,
    ):
        mallory.send_text("x")
        with pytest.raises(WebSocketDisconnect):
            mallory.receive_text()
        alice.send_text("hello")
        assert alice.receive_text() == "still here"
    assert results == ["gone", "gone"]


def test_a_handler_that_uses_its_own_closed_websocket_still_gets_an_error() -> None:
    app = _app()
    errors: list[str] = []

    @app.websocket("/ws")
    async def handler(websocket: WebSocket) -> None:
        await websocket.accept()
        await websocket.close()
        for action in (websocket.send_text("x"), websocket.receive_text()):
            with pytest.raises(RuntimeError, match="is closed") as error:
                await action
            errors.append(type(error.value).__name__)

    with app.test_client() as client, client.websocket_connect("/ws") as websocket, pytest.raises(WebSocketDisconnect):
        websocket.receive_text()
    assert errors == ["RuntimeError", "RuntimeError"]


# --- Templates shared by applications ---


def _site(templates: JinjaTemplates, path: str) -> Flasgo:
    app = Flasgo(settings={"CSRF_ENABLED": False}, templates=templates)
    app.get(path, name="page")(lambda: app.render_template("page.html"))

    @app.websocket("/ws")
    async def feed(websocket: WebSocket) -> None:
        await websocket.accept()
        await websocket.send_text(app.render_template("page.html"))

    return app


@pytest.mark.parametrize("configured", [False, True])
def test_applications_that_share_templates_link_to_themselves(tmp_path: Path, configured: bool) -> None:
    (tmp_path / "page.html").write_text("{{ url_for('page') }}")
    if configured:
        first = _app()
        templates = first.configure_templates(tmp_path)
        first.get("/one", name="page")(lambda: first.render_template("page.html"))
    else:
        templates = JinjaTemplates(tmp_path)
        first = _site(templates, "/one")
    second = _site(templates, "/two")
    for app, path in ((first, "/one"), (second, "/two"), (first, "/one")):
        assert app.test_client().get(path).text == path
    with second.test_client() as client, client.websocket_connect("/ws") as websocket:
        assert websocket.receive_text() == "/two"
    # Without a request:
    assert [first.render_template("page.html"), second.render_template("page.html")] == ["/one", "/two"]
    assert templates.render("page.html") == "/one"


def test_templates_cannot_reach_the_application_through_url_for(tmp_path: Path) -> None:
    from jinja2.exceptions import SecurityError, UndefinedError

    for expression in ("__closure__", "__globals__", "app", "settings", "__wrapped__"):
        (tmp_path / "page.html").write_text("{{ url_for." + expression + " }}")
        templates = JinjaTemplates(tmp_path)
        _site(templates, "/one")
        with pytest.raises((SecurityError, UndefinedError)):
            templates.render("page.html")


def test_an_application_keeps_its_own_url_for(tmp_path: Path) -> None:
    (tmp_path / "page.html").write_text("{{ url_for('page') }}")
    app = _site(JinjaTemplates(tmp_path, globals={"url_for": lambda name: f"cdn:{name}"}), "/one")
    assert app.test_client().get("/one").text == "cdn:page"


# --- Settings without a limit ---

_LIMITS = [
    "MAX_REQUEST_BODY_BYTES",
    "MAX_REQUEST_HEAD_BYTES",
    "REQUEST_READ_TIMEOUT_SECONDS",
    "SECURITY_FAILURE_RATE_LIMIT",
    "SECURITY_FAILURE_WINDOW_SECONDS",
    "WEBSOCKET_MAX_MESSAGE_BYTES",
    "WEBSOCKET_MAX_MESSAGES_PER_MINUTE",
    "SERVER_LIMIT_CONCURRENCY",
    "SSRF_RESOLUTION_TIMEOUT_SECONDS",
]


@pytest.mark.parametrize("name", _LIMITS)
def test_infinity_means_no_limit(name: str) -> None:
    app = _app(**{name: math.inf})
    app.post("/")(app.authorize(backend="bearer")(lambda: "ok"))
    client = app.test_client()
    statuses = [client.post("/", data={"a": "b" * 2_000_000}, headers=headers).status_code for headers in ({}, _bearer("alice"))]
    assert statuses == [401, 200]
    for invalid in (math.nan, -math.inf):
        with pytest.raises(ValueError, match=name):
            _app(**{name: invalid})


@pytest.mark.parametrize(
    "name", ["MAX_MULTIPART_PARTS", "MAX_FORM_FIELDS", "MAX_VALIDATION_DEPTH", "MAX_VALIDATION_WORK", "MAX_VALIDATION_ISSUES"]
)
def test_limits_that_cannot_be_lifted_refuse_infinity(name: str) -> None:
    with pytest.raises(ValueError, match=f"^{name} must be a finite number"):
        _app(**{name: math.inf})
    with pytest.raises(ValueError, match=f"^{name.lower()} must be a finite number"):
        Flasgo(security=SecurityConfig(**cast(Any, {name.lower(): math.inf})))


@pytest.mark.parametrize(("limit", "statuses"), [(2.0, [200, 413]), (1.5e3, [200, 200])])
def test_a_field_limit_written_as_a_float_is_used(limit: float, statuses: list[int]) -> None:
    app = _app(MAX_FORM_FIELDS=limit)

    @app.post("/")
    async def fields(request: Request) -> str:
        return str(len(await request.form()))

    client = app.test_client()
    assert [client.post("/", data={str(index): "x" for index in range(count)}).status_code for count in (2, 1200)] == statuses


def test_validation_limits_written_as_floats_are_used() -> None:
    @dataclass
    class Model:
        numbers: list[int]

    app = _app(MAX_VALIDATION_WORK=50.0, MAX_VALIDATION_DEPTH=10.0, MAX_VALIDATION_ISSUES=3.0)

    @app.post("/", response_model=Model)
    async def create(model: Annotated[Model, Body()]) -> Model:
        return model

    client = app.test_client()
    assert client.post("/", json={"numbers": [1] * 10}).json() == {"numbers": [1] * 10}
    assert client.post("/", json={"numbers": [1] * 100}).status_code in {413, 422}
    assert len(client.post("/", json={"numbers": ["x"] * 10}).json()["errors"]) <= 3


def test_a_body_limit_written_as_a_float_is_enforced() -> None:
    app = _app(MAX_REQUEST_BODY_BYTES=1e3)

    @app.post("/")
    async def size(request: Request) -> str:
        return str(len(await request.body()))

    client = app.test_client()
    assert [client.post("/", body=b"x" * count).status_code for count in (1000, 1001)] == [200, 413]


@pytest.mark.parametrize(("limit", "passed"), [(math.inf, sys.maxsize), (5e6, 5_000_000), (4096, 4096)])
def test_the_development_server_gets_a_whole_message_size(monkeypatch: pytest.MonkeyPatch, limit: Any, passed: int) -> None:
    seen: list[object] = []

    class Server:
        def __init__(self, config: uvicorn.Config) -> None:
            seen.append(config.ws_max_size)

        def handle_exit(self, sig: int, frame: object) -> None: ...

        async def serve(self) -> None: ...

    monkeypatch.setattr(uvicorn, "Server", Server)
    asyncio.run(run_dev_server(_app(), "127.0.0.1", 0, websocket_max_message_bytes=limit))
    assert seen == [passed]
    assert type(seen[0]) is int


def test_policy_snapshot_without_a_limit_is_valid_json() -> None:
    snapshot = policy_snapshot(_app(MAX_REQUEST_BODY_BYTES=math.inf))
    assert json.loads(json.dumps(snapshot, allow_nan=False))["controls"]["request_body_bytes"] == "unlimited"


# --- Nested blueprints ---


def test_following_the_advice_for_a_nested_blueprint_lets_users_in() -> None:
    def register(app: Flasgo, **options: Any) -> None:
        parent, child = Blueprint("api", backend="bearer"), Blueprint("child", **options)
        child.get("/")(lambda: "ok")
        parent.register_blueprint(child)
        app.register_blueprint(parent)

    with pytest.raises(ValueError, match="but no permissions") as error:
        register(_app())
    advice = "permissions=[IsAuthenticated()], backend='bearer' to Blueprint('child')"
    assert advice in str(error.value)
    app = _app()
    register(app, permissions=[IsAuthenticated()], backend="bearer")
    assert _statuses(app) == [401, 200, 200]


# --- Decorators with __get__ ---


def _decorator(kind: str) -> Any:
    class Timed:
        def __init__(self, function: Any) -> None:
            functools.update_wrapper(self, function)
            self.function = function

        def __call__(self, *args: Any, **kwargs: Any) -> Any:
            return self.function(*args, **kwargs)

        def run(self, owner: Any, /, **kwargs: Any) -> Any:
            return self.function(owner, **kwargs)

        def __get__(self, instance: Any, owner: type | None = None) -> Any:
            if instance is None:
                return self
            if kind == "method":
                return types.MethodType(self, instance)
            if kind == "partial":
                return functools.partial(self, instance)
            if kind == "partial of call":
                return functools.partial(self.run, instance)
            if kind == "partial of function":
                return functools.partial(self.function, instance)
            if kind == "partial by keyword":
                return functools.partial(self.function, self=instance)
            if kind == "new object":
                return Timed(self.function.__get__(instance, owner))
            bound = self.function.__get__(instance, owner)

            @functools.wraps(bound)
            def inner(*args: Any, **kwargs: Any) -> Any:
                return bound(*args, **kwargs)

            return inner

    return Timed


@pytest.mark.parametrize("target", ["app", "blueprint", "websocket"])
@pytest.mark.parametrize("where", ["above", "below", "class", "nowhere"])
@pytest.mark.parametrize(
    "kind", ["method", "partial", "partial of call", "partial of function", "partial by keyword", "new object", "wraps"]
)
def test_authorize_with_a_decorator_that_defines_get(kind: str, where: str, target: str) -> None:
    if kind == "partial of call" and target == "websocket":
        pytest.skip("The WebSocket parameter cannot be found behind **kwargs, so the connection is refused.")
    app = _app()
    admin_only = app.authorize(HasScope("admin"), backend="bearer")
    timed = _decorator(kind)

    async def view(self: Any) -> str:
        return "secret"

    async def feed(self: Any, websocket: WebSocket) -> None:
        await websocket.accept()

    function = feed if target == "websocket" else view
    method = admin_only(timed(function)) if where == "above" else timed(admin_only(function)) if where == "below" else timed(function)
    view_class: Any = type("Views", (), {"view": method})
    if where == "class":
        view_class = admin_only(view_class)
    endpoint = view_class().view
    if target == "websocket":
        app.add_websocket_route("/", endpoint)
        outcomes = []
        with app.test_client() as client:
            for headers in ({}, _bearer("admin")):
                try:
                    with client.websocket_connect("/", headers=headers):
                        outcomes.append(True)
                except Exception:
                    outcomes.append(False)
        assert outcomes == [where == "nowhere", True]
        return
    if target == "blueprint":
        blueprint = Blueprint("views")
        blueprint.add_route("/", endpoint, name="view")
        app.register_blueprint(blueprint)
    else:
        app.add_route("/", endpoint, name="view")
    assert _statuses(app) == ([200] * 3 if where == "nowhere" else [401, 403, 200])


@pytest.mark.parametrize("where", ["call", "class"])
def test_authorize_on_an_object_whose_class_defines_get(where: str) -> None:
    app = _app()
    admin_only = app.authorize(HasScope("admin"), backend="bearer")

    class View:
        def __init__(self) -> None:
            functools.update_wrapper(self, _name)

        def __call__(self) -> str:
            return "secret"

        def __get__(self, instance: Any, owner: type | None = None) -> Any:
            return self

    if where == "call":
        View.__call__ = admin_only(View.__call__)
    else:
        admin_only(View)
    app.add_route("/", View(), name="view")
    assert _statuses(app) == [401, 403, 200]


@pytest.mark.parametrize("where", ["call", "class"])
def test_authorize_on_a_subclass_of_partial(where: str) -> None:
    app = _app()
    admin_only = app.authorize(HasScope("admin"), backend="bearer")

    class View(functools.partial):
        def __call__(self) -> str:
            return "secret"

    if where == "call":
        View.__call__ = admin_only(View.__call__)
    else:
        admin_only(View)
    app.add_route("/", View(_name), name="view")
    assert _statuses(app) == [401, 403, 200]


def test_a_guard_behind_a_method_of_a_decorator_object_runs_or_is_refused() -> None:
    def view(self: Any, user: Annotated[str, Depends(_deny)] = "") -> str:
        return "secret"

    views: Any = type("Views", (), {"view": _decorator("partial of call")(view)})
    with pytest.raises(TypeError, match="declares 'user' with Depends"):
        _app().add_route("/", views().view, name="view")


def test_other_methods_of_a_decorator_object_do_not_belong_to_the_function() -> None:
    app = _app()

    class Task:
        def __init__(self, function: Callable[..., Any]) -> None:
            functools.update_wrapper(self, function)
            self.function = function

        def __call__(self, **kwargs: Any) -> Any:
            return self.function(**kwargs)

        def __get__(self, instance: Any, owner: type | None = None) -> Any:
            return self

        def status(self) -> str:
            return "idle"

    @app.authorize(HasScope("admin"), backend="bearer")
    @Task
    def job(user: Annotated[str, Depends(_name)]) -> str:
        return user

    app.add_route("/job", job, name="job")
    app.add_route("/status", job.status, name="status")
    app.add_route("/call", app.authorize(HasScope("admin"), backend="bearer")(Task(_name)).__call__, name="call")
    assert _statuses(app, "/job") == _statuses(app, "/call") == [401, 403, 200]
    assert _statuses(app, "/status") == [200] * 3


def test_methods_of_an_object_with_an_authorized_call_are_not_affected() -> None:
    app = _app()

    class View:
        @app.authorize(backend="bearer")
        def __call__(self) -> str:
            return "secret"

        def public(self) -> str:
            return "public"

    app.add_route("/", View().public, name="public")
    app.add_route("/secret", View(), name="secret")
    assert (_statuses(app), _statuses(app, "/secret")) == ([200] * 3, [401, 200, 200])


def test_dependencies_of_an_object_whose_class_defines_get_run() -> None:
    app = _app()

    class View:
        def __init__(self) -> None:
            functools.update_wrapper(self, lambda user="": user)

        def __call__(self, user: Annotated[str, Depends(_deny)] = "") -> str:
            return "secret"

        def __get__(self, instance: Any, owner: type | None = None) -> Any:
            return self

    app.add_route("/", View(), name="view")
    assert app.test_client().get("/").status_code == 403


# --- Guards that no parameter receives ---


def _deny() -> str:
    raise HTTPException(403)


def _name() -> str:
    return "alice"


type _Guarded = Annotated[str, Depends(_deny)]


def _publishing(names: set[str]) -> Callable[[Callable[..., Any]], Callable[..., Any]]:
    """Return a decorator whose ``__signature__`` has only the parameters in ``names``."""

    def decorate(function: Callable[..., Any]) -> Callable[..., Any]:
        @functools.wraps(function)
        def wrapper(**kwargs: Any) -> Any:
            return function(**kwargs)

        signature = inspect.signature(function)
        published: Any = wrapper
        published.__signature__ = signature.replace(parameters=[item for item in signature.parameters.values() if item.name in names])
        return wrapper

    return decorate


@pytest.mark.parametrize("where", ["app", "blueprint", "dependency", "alias", "partial"])
def test_a_decorator_that_hides_a_guard_is_refused(where: str) -> None:
    app = _app()

    def view(user: Annotated[str, Depends(_deny)] = "", page: int = 1) -> str:
        return "secret"

    def aliased(user: _Guarded = "", page: int = 1) -> str:
        return "secret"

    hidden = _publishing({"page"})(aliased if where == "alias" else view)

    def register() -> None:
        if where == "blueprint":
            blueprint = Blueprint("api")
            blueprint.get("/")(hidden)
            app.register_blueprint(blueprint)
        elif where == "dependency":
            app.get("/", dependencies=[Depends(hidden)])(lambda: "ok")
        else:
            app.add_route("/", functools.partial(hidden, page=2) if where == "partial" else hidden, name="view")

    with pytest.raises(TypeError, match=r"declares 'user' with Depends.*would never run.*__signature__"):
        register()
    app.add_route("/ok", _publishing({"user", "page"})(view), name="ok")
    assert app.test_client().get("/ok").status_code == 403


def test_a_decorator_may_rename_the_parameter_of_a_guard() -> None:
    def view(user: Annotated[str, Depends(_name)]) -> str:
        return user

    @functools.wraps(view)
    def wrapper(who: str) -> str:
        return view(user=who)

    published: Any = wrapper
    hint = Annotated[str, Depends(_name)]
    published.__signature__ = inspect.Signature([inspect.Parameter("who", inspect.Parameter.KEYWORD_ONLY, annotation=hint)])
    app = _app()
    app.add_route("/", wrapper, name="view")
    assert app.test_client().get("/").text == "alice"


def test_what_the_application_supplies_or_hides_without_a_guard_is_accepted() -> None:
    app = _app()

    def view(user: Annotated[str, Depends(_deny)], page: int = 1) -> str:
        return f"{user} {page}"

    class ViewObject:
        def __call__(self, owner: object, user: Annotated[str, Depends(_deny)], page: int = 1) -> str:
            return f"{user} {page}"

    class Views:
        def view(self, user: Annotated[str, Depends(_deny)], page: int = 1) -> str:
            return f"{user} {page}"

        method = functools.partialmethod(view, "carol")
        by_object = functools.partialmethod(ViewObject(), "dave")

    app.add_route("/positional", functools.partial(view, "bob"), name="positional")
    app.add_route("/method", Views().method, name="method")
    app.add_route("/object", Views().by_object, name="object")
    app.add_route("/keyword", functools.partial(view, user="bob"), name="keyword")
    app.add_route("/plain", _publishing({"user"})(lambda user="x", page=1: f"{user} {page}"), name="plain")
    client = app.test_client()
    assert [client.get(path).text for path in ("/positional", "/method", "/object", "/plain")] == ["bob 1", "carol 1", "dave 1", "x 1"]
    assert client.get("/keyword").status_code == 403  # As before: a dependency runs although the application gives a value.


class _Forgotten:
    user: Annotated[str, Depends(_deny)]


@dataclass
class _InheritsForgotten(_Forgotten):
    page: int = 1


@dataclass
class _NoInit:
    user: Annotated[str, Depends(_deny)] = field(init=False, default="")


class _OwnInit(_Forgotten):
    def __init__(self, page: int = 1) -> None:
        self.page = page


@pytest.mark.parametrize("guard", [_Forgotten, _InheritsForgotten, _NoInit, _OwnInit])
def test_a_class_that_does_not_take_its_guard_is_refused(guard: type) -> None:
    with pytest.raises(TypeError, match=r"declares 'user' with Depends.*@dataclass"):
        _app().get("/", dependencies=[Depends(guard)])(lambda: "secret")


class _View:
    user: Annotated[str, Depends(_deny)]

    def __call__(self) -> str:
        return "secret"

    def view(self) -> str:
        return "secret"

    @classmethod
    def class_view(cls) -> str:
        return "secret"


class _DecoratedView(_View):
    @_decorator("partial")
    def by_partial(self) -> str:
        return "secret"

    @_decorator("partial of call")
    def by_call(self) -> str:
        return "secret"


@pytest.mark.parametrize(
    "endpoint",
    [
        _View().view,
        _View(),
        _View.class_view,
        functools.partial(_View().view),
        functools.partial(_View.view, _View()),
        functools.partial(_View.view, self=_View()),
        _DecoratedView().by_partial,
        _DecoratedView().by_call,
    ],
)
def test_a_guard_on_an_attribute_of_a_view_is_refused(endpoint: Any) -> None:
    with pytest.raises(TypeError, match=r"'_(Decorated)?View' declares 'user' with Depends"):
        _app().add_route("/", endpoint, name="view")
    with pytest.raises(TypeError, match=r"'_(Decorated)?View' declares 'user' with Depends"):
        _app().get("/", dependencies=[Depends(endpoint)])(lambda: "ok")


def test_a_guard_on_an_attribute_of_a_websocket_view_is_refused() -> None:
    class Feed:
        user: Annotated[str, Depends(_deny)]

        async def connect(self, websocket: WebSocket) -> None:
            await websocket.accept()

    with pytest.raises(TypeError, match="'Feed' declares 'user' with Depends"):
        _app().add_websocket_route("/", Feed().connect)


def test_a_view_that_was_created_with_the_value_works() -> None:
    app = _app()

    @dataclass
    class View:
        user: Annotated[str, Depends(_deny)]

        def view(self) -> str:
            return self.user

    @dataclass(slots=True)
    class Slotted:
        user: Annotated[str, Depends(_deny)]

        def view(self) -> str:
            return self.user

    class SetsItself:
        user: _Guarded  # Used as a type.

        def __init__(self) -> None:
            self.user = "carol"

        def __call__(self) -> str:
            return self.user

    class Computed:
        name: _Guarded  # Provided by the property below.

        def __call__(self) -> str:
            return self.name

    Computed.name = functools.cached_property(lambda self: "erin")  # ty: ignore[invalid-assignment]
    Computed.__dict__["name"].__set_name__(Computed, "name")
    app.add_route("/computed", Computed(), name="computed")

    class SlottedItself(SetsItself):
        __slots__ = ("user",)
        user: _Guarded

    class SlottedAlone:
        __slots__ = ("user",)
        user: _Guarded

        def __init__(self) -> None:
            self.user = "dave"

        def __call__(self) -> str:
            return self.user

    app.add_route("/alone", SlottedAlone(), name="alone")
    app.add_route("/both", SlottedItself(), name="both")
    app.add_route("/", View("bob").view, name="view")
    app.add_route("/slotted", Slotted("bob").view, name="slotted")
    app.add_route("/itself", SetsItself(), name="itself")
    assert [app.test_client().get(path).text for path in ("/", "/slotted", "/itself", "/alone", "/both", "/computed")] == [
        "bob",
        "bob",
        "carol",
        "dave",
        "carol",
        "erin",
    ]


class _CallsWithKeywords(type):
    def __call__(cls, **kwargs: Any) -> Any:
        return super().__call__(**kwargs)


class _MetaclassGuard(metaclass=_CallsWithKeywords):
    def __init__(self, user: Annotated[str, Depends(_deny)] = "") -> None: ...


class _NewGuard:
    def __new__(cls, **_kwargs: Any) -> Self:
        return super().__new__(cls)

    def __init__(self, user: Annotated[str, Depends(_deny)] = "") -> None: ...


class _NewWithoutGuard:
    def __new__(cls, user: Any = None) -> Self:
        return super().__new__(cls)

    def __init__(self, user: Annotated[str, Depends(_deny)] = "") -> None: ...


@pytest.mark.parametrize("guard", [_MetaclassGuard, _NewGuard, _NewWithoutGuard])
def test_a_guard_on_either_constructor_runs_or_is_refused(guard: type) -> None:
    app = _app()
    if guard is not _NewWithoutGuard:
        with pytest.raises(TypeError, match="declares 'user' with Depends"):
            app.get("/", dependencies=[Depends(guard)])(lambda: "secret")
        return
    app.get("/", dependencies=[Depends(guard)])(lambda: "secret")
    assert [app.test_client().get(path).status_code for path in ("/", "/?user=me")] == [403, 403]


class _TakesUser:
    user: _Guarded

    def __init__(self, user: _Guarded) -> None:
        self.user = user


class _Supplies(_TakesUser):
    def __init__(self) -> None:
        super().__init__("system")


@dataclass
class _SuppliesToDataclass(_Forgotten):
    user: _Guarded


class _SuppliesFromSubclass(_SuppliesToDataclass):
    def __init__(self) -> None:
        super().__init__("system")


class _AddsItsOwnGuard(_TakesUser):
    user: Annotated[str, Depends(_deny)]

    def __init__(self) -> None:
        super().__init__("system")


@dataclass
class _TakesNoLonger(_SuppliesToDataclass):
    user: _Guarded = field(init=False, default="")


@dataclass
class _GeneratedConstructor(_TakesUser):
    page: int = 1


@pytest.mark.parametrize("guard", [_AddsItsOwnGuard, _TakesNoLonger, _GeneratedConstructor])
def test_a_subclass_whose_own_guard_never_runs_is_refused(guard: type) -> None:
    with pytest.raises(TypeError, match="declares 'user' with Depends"):
        _app().get("/", dependencies=[Depends(guard)])(lambda: "secret")


@pytest.mark.parametrize("provider", [_Supplies, _SuppliesFromSubclass])
def test_a_subclass_may_supply_what_its_base_takes(provider: Any) -> None:
    app = _app()

    @app.get("/")
    def view(service: Annotated[Any, Depends(provider)]) -> str:
        return service.user

    assert app.test_client().get("/").text == "system"


def test_unknown_names_that_are_no_dependency_are_accepted_on_attributes() -> None:
    app = _app()
    names: dict[str, Any] = {}
    source = """
from __future__ import annotations
from typing import Annotated
from flasgo import Depends
class Page:
    total: Annotated[int, Ge(0)]
    column: Mapped[str] = 1
    def __init__(self, page: int = 1) -> None:
        self.page = page
class Guarded(Page):
    user: Annotated[str, Depends(lambda role=ADMIN: role)]
    def view(self) -> str:
        return "secret"
"""
    module = types.ModuleType("only_for_type_checking")
    exec(source, module.__dict__)  # noqa: S102
    names.update(module.__dict__)
    sys.modules[module.__name__] = module
    try:
        app.get("/", dependencies=[Depends(names["Page"])])(lambda: "ok")
        with pytest.raises(TypeError, match="declares 'user' with Depends"):
            app.get("/guarded", dependencies=[Depends(names["Guarded"])])(lambda: "ok")
        with pytest.raises(TypeError, match="declares 'user' with Depends"):
            app.add_route("/view", names["Guarded"]().view, name="view")
    finally:
        del sys.modules[module.__name__]
    assert app.test_client().get("/").text == "ok"


@dataclass
class _Checked:
    user: Annotated[str, Depends(_deny)]


@attrs.define
class _CheckedByAttrs:
    _user: Annotated[str, Depends(_deny)]


class _SetFromAnother:
    """The attribute has the annotation of the parameter that it is set from."""

    user: _Guarded

    def __init__(self, current: _Guarded) -> None:
        self.user = current


class _Untouched:
    name: str
    page: int = 1

    def __init__(self, user: Annotated[str, Depends(_deny)]) -> None:
        self.name = user


@dataclass
class _Redeclared(_Forgotten):
    user: str = "nobody"  # The subclass replaces the guard with an ordinary value.


@pytest.mark.parametrize("guard", [_Checked, _CheckedByAttrs, _SetFromAnother, _Untouched])
def test_a_class_that_takes_its_guard_works(guard: type) -> None:
    app = _app()
    app.get("/", dependencies=[Depends(guard)])(lambda: "secret")
    assert app.test_client().get("/").status_code == 403


def test_a_class_without_a_guard_works() -> None:
    app = _app()

    class Page:
        number: int
        size: "UnknownType"  # noqa: F821, UP037  # ty: ignore[unresolved-reference]

        def __init__(self, page: int = 1) -> None:
            self.number = page

    @app.get("/")
    def view(page: Annotated[Page, Depends(Page)], other: Annotated[_Redeclared, Depends(_Redeclared)]) -> str:
        return f"{page.number} {other.user}"

    assert app.test_client().get("/?page=3").text == "3 nobody"


# --- Endpoints of several applications ---


def _shared_route(first: Flasgo, how: str) -> tuple[Blueprint, Callable[..., Any]]:
    blueprint = Blueprint("shared")
    admin_only = first.authorize(HasScope("admin"), backend="bearer")

    def view() -> str:
        return "secret"

    def wrapper() -> str:
        return view()

    functools.update_wrapper(wrapper, view)
    if how == "below":
        admin_only(view)
        blueprint.get("/")(view)
    elif how == "above":
        admin_only(blueprint.get("/")(view))
    elif how == "wrapper":
        blueprint.get("/")(view)
        admin_only(wrapper)
    return blueprint, view


@pytest.mark.parametrize("how", ["below", "above", "wrapper"])
def test_a_route_authorized_with_another_application_is_refused(how: str) -> None:
    first, second = _app(), _app()
    blueprint, _view = _shared_route(first, how)
    first.register_blueprint(blueprint)
    second.register_blueprint(blueprint)
    assert _statuses(first) == [401, 403, 200]
    for _ in range(2):
        with pytest.raises(TypeError, match=r"Route '/' does not require HasScope\(scope='admin'\), which only authorize"):
            second.test_client().get("/")
    with pytest.raises(RuntimeError, match="startup failed"), second.test_client():
        pass


def test_a_weaker_blueprint_does_not_replace_the_authorization_of_another_application() -> None:
    first, second = _app(), _app()
    blueprint, _view = _shared_route(first, "below")
    first.register_blueprint(blueprint)
    parent = Blueprint("members", permissions=[IsAuthenticated()], backend="bearer")
    parent.register_blueprint(blueprint)
    second.register_blueprint(parent)
    with pytest.raises(TypeError, match="which only authorize"):
        second.test_client().get("/")


@pytest.mark.parametrize("how", ["authorize", "blueprint", "public", "public route", "afterwards"])
def test_a_route_authorized_with_both_applications_works(how: str) -> None:
    first, second = _app(), _app()
    blueprint, view = _shared_route(first, "below")
    first.register_blueprint(blueprint)
    if how == "authorize":
        second.authorize(HasScope("admin"), backend="bearer")(view)
        second.register_blueprint(blueprint)
    elif how == "blueprint":
        parent = Blueprint("admins", permissions=[HasScope("admin")], backend="bearer")
        parent.register_blueprint(blueprint)
        second.register_blueprint(parent)
    elif how == "public":
        second.authorize(AllowAny(), backend="bearer")(view)
        second.register_blueprint(blueprint)
    elif how == "public route":
        second.get("/", public=True)(view)
    else:
        second.authorize(HasScope("admin"), backend="bearer")(second.get("/")(view))
    assert _statuses(first) == [401, 403, 200]
    with second.test_client():
        pass
    assert _statuses(second) == ([200] * 3 if how.startswith("public") else [401, 403, 200])


@pytest.mark.parametrize("where", ["parameter", "route", "hook", "outer hook"])
def test_hooks_and_dependencies_authorized_with_another_application_are_refused(where: str) -> None:
    first, second = _app(), _app()

    def guard(request: Request) -> None: ...

    if where == "outer hook":

        @first.authorize(backend="bearer")
        @functools.wraps(guard)
        def outer(request: Request) -> None: ...

    else:
        first.authorize(backend="bearer")(guard)
    protected = second.authorize(backend="bearer")

    def view(value: Annotated[None, Depends(guard)]) -> str:
        return "secret"

    if where == "parameter":
        second.get("/")(view)
        second.get("/ok", name="ok")(protected(lambda value=None: "ok"))
    elif where == "route":
        second.get("/", dependencies=[Depends(guard)])(lambda: "secret")
    else:
        second.before_request(guard)
        second.get("/")(lambda: "secret")
    if where == "outer hook":  # As within one application, only the function itself counts for another one.
        assert second.test_client().get("/").status_code == 200
        return
    with pytest.raises(TypeError, match=r"authorize\(\) on the (before_request hook|dependency) .*guard"):
        second.test_client().get("/")


def test_a_dependency_authorized_with_another_application_works_if_the_endpoint_requires_the_same() -> None:
    first, second = _app(), _app()

    @first.authorize(HasScope("admin"), backend="bearer")
    def guard() -> str:
        return "secret"

    @second.get("/")
    @second.authorize(HasScope("admin"), backend="bearer")
    def view(value: Annotated[str, Depends(guard)]) -> str:
        return value

    assert _statuses(second) == [401, 403, 200]


def test_authorizing_a_served_function_later_with_another_application_is_noticed() -> None:
    first, second = _app(), _app()

    def view() -> str:
        return "secret"

    second.get("/")(view)
    client = second.test_client()
    assert client.get("/").status_code == 200
    first.authorize(backend="bearer")(view)
    with pytest.raises(TypeError, match="does not require IsAuthenticated"):
        client.get("/")


def test_a_refused_application_does_not_search_again_for_each_request(monkeypatch: pytest.MonkeyPatch) -> None:
    first, second = _app(), _app()

    def view() -> str:
        return "secret"

    second.get("/")(first.authorize(backend="bearer")(view))
    client = second.test_client()
    with pytest.raises(TypeError):
        client.get("/")
    monkeypatch.setattr(second, "_misplaced_auth", lambda: pytest.fail("searched again"))
    with pytest.raises(TypeError, match="does not require IsAuthenticated"):
        client.get("/")
    monkeypatch.undo()
    second.authorize(backend="bearer")(view)
    assert client.get("/").status_code == 401


def test_a_public_route_may_depend_on_an_endpoint_of_another_application() -> None:
    first, second = _app(), _app()

    @first.get("/")
    @first.authorize(backend="bearer")
    def shared() -> str:
        return "shared"

    @second.get("/", public=True)
    def view(value: Annotated[str, Depends(shared)]) -> str:
        return value

    assert (_statuses(first), _statuses(second)) == ([401, 200, 200], [200] * 3)


def test_an_application_that_is_gone_does_not_affect_the_next_one() -> None:
    def view() -> str:
        return "ok"

    def create(login: bool) -> Flasgo:
        app = _app()
        app.get("/")(app.authorize(backend="bearer")(view) if login else view)
        return app

    assert _statuses(create(login=True)) == [401, 200, 200]
    assert _statuses(create(login=False)) == [200] * 3


def test_websocket_routes_authorized_with_another_application_are_refused() -> None:
    first, second = _app(), _app()

    @second.websocket("/ws")
    @first.websocket("/ws")
    @first.authorize(backend="bearer")
    async def feed(websocket: WebSocket) -> None:
        await websocket.accept()

    with pytest.raises(RuntimeError, match="startup failed"), second.test_client():
        pass


def test_a_public_function_with_an_authorized_view_in_another_application_works() -> None:
    first, second = _app(), _app()

    def health() -> str:
        return "ok"

    @first.get("/")
    @first.authorize(backend="bearer")
    @functools.wraps(health)
    def detailed_health() -> str:
        return health()

    second.get("/")(health)
    assert (_statuses(first), _statuses(second)) == ([401, 200, 200], [200] * 3)


# --- What the README says about sqlite3 ---


@pytest.mark.parametrize("same_thread", [True, False])
@pytest.mark.parametrize("asynchronous", [False, True])
def test_sqlite_connection_of_a_sync_dependency(asynchronous: bool, same_thread: bool) -> None:
    app = _app()

    def connection() -> Iterator[sqlite3.Connection]:
        database = sqlite3.connect(":memory:", check_same_thread=same_thread)
        try:
            yield database
        finally:
            database.close()

    def sync_view(database: Annotated[sqlite3.Connection, Depends(connection)]) -> str:
        return str(database.execute("SELECT 1").fetchone()[0])

    async def async_view(database: Annotated[sqlite3.Connection, Depends(connection)]) -> str:
        return sync_view(database)

    app.get("/")(async_view if asynchronous else sync_view)
    assert app.test_client().get("/").status_code == (500 if asynchronous and same_thread else 200)


# --- The review of the pull request ---


class _CallableDecorator:
    def __init__(self, function: Callable[..., Any]) -> None:
        functools.update_wrapper(self, function)

    def __call__(self, *args: Any, **kwargs: Any) -> Any:
        return cast(Any, self).__wrapped__(*args, **kwargs)


def _stacked(function: Callable[..., Any], count: int, *, objects: bool) -> Callable[..., Any]:
    for _ in range(count):
        if objects:
            function = _CallableDecorator(function)
        else:
            inner = function
            function = functools.wraps(inner)(lambda *args, _inner=inner, **kwargs: _inner(*args, **kwargs))
            cast(Any, function).__signature__ = inspect.signature(inner)
    return function


@pytest.mark.parametrize("objects", [False, True])
def test_authorization_below_many_decorators_is_enforced(objects: bool) -> None:
    app = _app()
    app.get("/")(_stacked(app.authorize(HasScope("admin"), backend="bearer")(lambda: "secret"), 100, objects=objects))
    assert _statuses(app) == [401, 403, 200]


@pytest.mark.parametrize("objects", [False, True])
def test_dependencies_below_many_decorators_run(objects: bool) -> None:
    app = _app()

    def view(user: Annotated[str, Depends(lambda: "from the dependency")]) -> str:
        return user

    function: Callable[..., Any] = view
    for _ in range(100):
        function = _CallableDecorator(function) if objects else _wrap(function)
    app.get("/")(function)
    assert app.test_client().get("/?user=from+the+client").text == "from the dependency"


def _wrap(function: Callable[..., Any]) -> Callable[..., Any]:
    @functools.wraps(function)
    def wrapper(*args: Any, **kwargs: Any) -> Any:
        return function(*args, **kwargs)

    return wrapper


@pytest.mark.parametrize("objects", [False, True])
def test_an_endpoint_with_too_many_decorators_is_refused(objects: bool) -> None:
    app = _app()
    view = _stacked(app.authorize(HasScope("admin"), backend="bearer")(lambda: "secret"), 1100, objects=False)
    if objects:
        view = _CallableDecorator(view)
    with pytest.raises(TypeError, match=r"lambda.* wraps more than 1000 callables"):
        app.get("/")(view)
    assert app.test_client().get("/").status_code == 404


@pytest.mark.parametrize("search", [underlying_callables, signature_path, wrapped_functions])
def test_no_search_for_a_policy_stops_early(search: Callable[[object], Any]) -> None:
    function: Callable[..., Any] = _fail
    for _ in range(900):
        function = _wrap(function)
    assert list(search(function))[-1] is _fail
    for _ in range(200):
        function = _wrap(function)
    with pytest.raises(TypeError, match="more than 1000 callables"):
        list(search(function))


def _register_callback(app: Flasgo, kind: str, callback: Any) -> None:
    if kind == "after_request hook":
        app.after_request(callback)
    elif kind == "error handler":
        app.errorhandler(ValueError)(callback)
    elif kind == "auth backend":
        app.register_auth_backend("other", callback)
    else:
        app.get("/private")(app.authorize(callback)(lambda: "private"))


_CALLBACKS = ["after_request hook", "error handler", "auth backend", "permission"]


@pytest.mark.parametrize("order", ["below", "above", "wrapper", "method", "after_start"])
@pytest.mark.parametrize("kind", _CALLBACKS)
def test_authorize_on_a_callback_stops_the_application(kind: str, order: str) -> None:
    app = _app()
    admin = app.authorize(HasScope("admin"), backend="bearer")

    def callback(first: Any = None, second: Any = None) -> Any:
        return None

    class Callbacks:
        @admin
        def method(self, first: Any = None, second: Any = None) -> Any:
            return None

    app.get("/")(lambda: "ok")
    client = app.test_client()
    if order in {"below", "wrapper"}:
        admin(callback)
        _register_callback(app, kind, callback if order == "below" else _wrap(callback))
    elif order == "method":
        _register_callback(app, kind, Callbacks().method)
    elif order == "above":
        _register_callback(app, kind, callback)
        admin(callback)
    else:
        admin(callback)
        assert client.get("/").status_code == 200
        _register_callback(app, kind, callback)
    with pytest.raises(TypeError, match=rf"authorize\(\) on the {kind} .* protects nothing"):
        client.get("/")


@pytest.mark.parametrize("kind", _CALLBACKS)
def test_callbacks_work_beside_authorized_endpoints(kind: str) -> None:
    app = _app()

    @app.authorize(HasScope("admin"), backend="bearer")
    class Views:
        """The authorization is for the endpoints of this class."""

        def callback(self, first: Any = None, second: Any = None) -> Any:
            return second

        def view(self) -> str:
            return "secret"

    views = Views()
    _register_callback(app, kind, views.callback)
    app.errorhandler(KeyError)(app.authorize(AllowAny())(lambda request, error: ("missing", 404)))
    app.get("/")(views.view)
    assert _statuses(app) == [401, 403, 200]


class _Role:
    def __init__(self, name: str) -> None:
        self.name = name


class _AnyRole:
    def __init__(self, *names: str) -> None:
        self.roles = {_Role(name) for name in names}

    def has_permission(self, request: Request, user: User) -> bool:
        return any(role.name in user.scopes for role in self.roles)


@pytest.mark.parametrize(
    ("first", "second", "same"),
    [
        (("admin", "admin"), ("admin", "reader"), False),
        (("admin", "reader"), ("admin", "admin"), False),
        (("admin", "admin", "reader"), ("admin", "reader", "reader"), False),
        (("admin", "reader"), ("reader", "admin"), True),
        (("admin", "admin", "reader"), ("reader", "admin", "admin"), True),
    ],
)
def test_sets_in_permissions_must_match_one_to_one(first: tuple[str, ...], second: tuple[str, ...], same: bool) -> None:
    assert is_same_permission(_AnyRole(*first), _AnyRole(*second)) is same


@pytest.mark.parametrize("model", [dict[str, Annotated[int, {}]], list[Annotated[int, {}]], dict[str, list[Annotated[int, []]]]], ids=str)
def test_response_models_may_have_unhashable_metadata(model: Any) -> None:
    app = _app()
    value: Any = {"a": [1]} if "list[" in str(model)[5:] else [1] if str(model).startswith("list") else {"a": 1}
    app.get("/", response_model=model)(lambda: value)
    app.get("/wrong", response_model=model)(lambda: {"a": "text"})
    client = app.test_client()
    assert client.get("/").json() == value
    assert client.get("/wrong").status_code == 500


def test_a_model_dependency_is_found_although_its_name_was_missing_a_moment_ago(monkeypatch: pytest.MonkeyPatch) -> None:
    @dataclass
    class Order:
        item: str
        user: "_DefinedLater"  # ty: ignore[unresolved-reference]  # noqa: F821, UP037

    app = _app()
    app.post("/")(lambda order: order.item)

    def create(order: Annotated[Order, Body()]) -> str:
        return order.item

    app.post("/orders")(create)
    _model_hints(Order)  # Another use of the model, such as its schema, keeps the incomplete result for a moment.
    monkeypatch.setitem(globals(), "_DefinedLater", Annotated[str, Depends(lambda: "alice")])
    with pytest.raises(TypeError, match=r"field 'user' of 'Order' uses Depends\(\)"):
        app.test_client().get("/")


@pytest.mark.parametrize("error", [HTTPException(404, "No such item"), None])
def test_an_answered_http_exception_keeps_its_traceback_for_background_tasks(error: HTTPException | None) -> None:
    """Also if the application raises the same object again, but then its traceback must not grow with each request."""
    app = _app()
    frames: list[int] = []

    def count(error: BaseException) -> None:
        frames.append(len(traceback.extract_tb(error.__traceback__)))

    @app.errorhandler(HTTPException)
    def report(request: Request, error: HTTPException) -> Response:
        count(error)
        return Response(b"", status_code=error.status_code, background=_background(lambda: count(error)))

    @app.get("/")
    def item() -> str:
        raise error or HTTPException(404)

    client = app.test_client()
    assert [client.get("/").status_code for _ in range(5)] == [404] * 5
    assert min(frames) > 0
    assert max(frames) <= 2 * frames[0]


@pytest.mark.parametrize("asynchronous", [False, True])
@pytest.mark.parametrize("place", ["itself", "cause"])
def test_overlapping_requests_leave_a_shared_exception_its_traceback(place: str, asynchronous: bool) -> None:
    """Nor may one that takes long let the traceback grow with every request that comes meanwhile."""
    app = _app()
    shared = LookupError("shared")
    frames: dict[str, int] = {}
    waits, go_on = threading.Event(), threading.Event()

    def count(error: BaseException) -> int:
        return len(traceback.extract_tb(error.__traceback__))

    @app.get("/slow")
    def slow() -> str:
        raise shared

    @app.get("/other")
    def other() -> str:
        if place == "itself":
            raise shared
        try:
            raise shared
        except LookupError as error:
            raise RuntimeError("other") from error

    def report(request: Request, error: Exception) -> str:
        if request.path == "/slow" and not waits.is_set():
            frames["before"] = count(error)
            waits.set()
            assert go_on.wait(10)
            frames["after"] = count(error)
        else:
            frames["most"] = max(frames.get("most", 0), count(error.__cause__ or error))
        return "handled"

    async def report_asynchronously(request: Request, error: Exception) -> str:
        return await asyncio.to_thread(report, request, error)

    for error_type in (LookupError, RuntimeError):
        app.errorhandler(error_type)(report_asynchronously if asynchronous else report)

    async def main() -> None:
        async with app.test_client() as client:
            await client.arequest("GET", "/other")
            waiting = asyncio.create_task(client.arequest("GET", "/slow"))
            try:
                await asyncio.to_thread(waits.wait, 10)
                for _ in range(20):
                    assert (await client.arequest("GET", "/other")).text == "handled"
            finally:
                go_on.set()
            assert (await waiting).text == "handled"

    asyncio.run(main())
    assert 0 < frames["after"] <= 2 * frames["before"]
    assert frames["most"] <= 2 * frames["before"]
    assert shared.__traceback__ is None
    assert not logging_module._uses


class _Rejected(HTTPException):
    """Unlike its base class, this one can have weak references."""


@pytest.mark.parametrize("asynchronous", [False, True])
@pytest.mark.parametrize("error_type", [_Rejected, _Unavailable])
def test_an_answered_exception_is_released_without_a_garbage_collection(error_type: type[Exception], asynchronous: bool) -> None:
    app = _app()
    raised: list[weakref.ref[BaseException]] = []

    @app.errorhandler(error_type)
    def report(request: Request, error: BaseException) -> tuple[str, int]:
        raised.append(weakref.ref(error))
        return "failed", 400

    def fail() -> str:
        raise error_type(400)

    async def fail_asynchronously() -> str:
        return fail()

    app.get("/")(fail_asynchronously if asynchronous else fail)
    client = app.test_client()
    gc.collect()
    gc.disable()
    try:
        assert client.get("/").text == "failed"
        assert raised[0]() is None
    finally:
        gc.enable()


@pytest.mark.parametrize("handled", [False, True])
@pytest.mark.parametrize("place", ["request", "background"])
def test_a_cause_that_is_not_raised_again_keeps_its_traceback(place: str, handled: bool, logs: io.StringIO) -> None:
    app = _app()
    try:
        _fail()
    except ValueError as error:
        saved = error

    def fail() -> str:
        raise RuntimeError("unavailable") from saved

    if handled:
        app.errorhandler(RuntimeError)(lambda request, error: ("unavailable", 503))
    app.get("/")(fail if place == "request" else lambda: Response(b"", background=_background(fail)))
    client = app.test_client()
    for _ in range(4):
        client.get("/")
        assert [frame.name for frame in traceback.extract_tb(saved.__traceback__)][-1:] == ["_fail"]


@pytest.mark.parametrize("where", ["object", "class", "call", "method", None])
def test_authorize_on_a_permission_object_is_refused(where: str | None) -> None:
    app = _app()
    admin = app.authorize(HasScope("admin"), backend="bearer")

    def unchanged[T](item: T) -> T:
        return item

    @(admin if where == "class" else unchanged)
    class Owner:
        @(admin if where == "method" else unchanged)
        def has_permission(self, request: Request, user: User) -> bool:
            return True

        @(admin if where == "call" else unchanged)
        def __call__(self, request: Request, user: User) -> bool:
            return True

    owner = Owner()
    if where == "object":
        admin(owner)
    app.get("/")(app.authorize(owner, backend="bearer")(lambda: "secret"))
    if where is None:
        assert app.test_client().get("/", headers={"authorization": "Bearer alice"}).text == "secret"
    else:
        with pytest.raises(TypeError, match=r"authorize\(\) on the permission '.*Owner.*' protects nothing"):
            app.test_client().get("/")


def test_a_large_exception_group_is_released_quickly() -> None:
    group = ExceptionGroup("batch", [ValueError() for _ in range(200_000)])
    started = time.perf_counter()
    release_traceback(group)
    assert time.perf_counter() - started < 0.1


@pytest.mark.parametrize("fails", [False, True])
def test_the_cleanup_of_an_exhausted_event_source_may_take_a_moment(fails: bool) -> None:
    app = _app()
    closed: list[str] = []

    class Events:
        def __init__(self) -> None:
            self.left = 2

        def __aiter__(self) -> Self:
            return self

        async def __anext__(self) -> ServerSentEvent:
            self.left -= 1
            if self.left < 0:
                if fails:
                    raise ValueError("bad value")
                raise StopAsyncIteration
            return ServerSentEvent(data=self.left)

        async def aclose(self) -> None:
            await asyncio.sleep(0.05)
            closed.append("closed")

    app.get("/")(lambda: EventSourceResponse(Events()))
    if fails:
        with pytest.raises(RuntimeError):
            app.test_client().get("/")
    else:
        assert app.test_client().get("/").text == "data: 1\n\ndata: 0\n\n"
    assert closed == ["closed"]


@pytest.mark.parametrize("leaves", [False, True])
@pytest.mark.parametrize("resists", [False, True])
def test_an_exhausted_event_source_cannot_hold_the_stream_open(resists: bool, leaves: bool) -> None:
    cancelled, closing, released, closed = (asyncio.Event() for _ in range(4))

    class Events:
        def __aiter__(self) -> Self:
            return self

        async def __anext__(self) -> ServerSentEvent:
            raise StopAsyncIteration

        async def aclose(self) -> None:
            closing.set()
            try:
                await asyncio.Event().wait()
            except asyncio.CancelledError:
                cancelled.set()
                if not resists:
                    raise
                await released.wait()
                closed.set()

    async def main() -> None:
        active = len(streaming_module._active_cleanups)
        response = EventSourceResponse(Events(), cleanup_timeout=0.05)
        sent: list[dict[str, Any]] = []

        async def receive() -> dict[str, Any]:
            await (closing if leaves else asyncio.Event()).wait()
            return {"type": "http.disconnect"}

        async def send(message: dict[str, Any]) -> None:
            sent.append(message)

        response.receive = receive
        async with asyncio.timeout(2):
            await response.send(send)
            assert sent[-1] == {"type": "http.response.body", "body": b"", "more_body": False}
            assert response._metrics_outcome == "cleanup_timeout"
            await cancelled.wait()
            if resists:
                assert len(streaming_module._active_cleanups) == active + 1  # Until it really ends.
                released.set()
                await closed.wait()
            await asyncio.sleep(0.01)
            assert len(streaming_module._active_cleanups) == active

    asyncio.run(main())


def test_exhausted_event_sources_share_the_limit_on_cleanups(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(streaming_module, "_MAX_ACTIVE_CLEANUPS", 3)
    monkeypatch.setattr(streaming_module, "_active_cleanups", set())
    tasks: list[tuple[object, object]] = []
    running = most = 0
    finished = asyncio.Event()

    class Events:
        def __aiter__(self) -> Self:
            return self

        async def __anext__(self) -> ServerSentEvent:
            self.task = asyncio.current_task()
            raise StopAsyncIteration

        async def aclose(self) -> None:
            nonlocal running, most
            running += 1
            most = max(most, running)
            await asyncio.sleep(0.01)
            running -= 1
            tasks.append((self.task, asyncio.current_task()))
            if len(tasks) == 12:
                finished.set()

    async def send(message: dict[str, Any]) -> None: ...

    async def main() -> None:
        await asyncio.gather(*(EventSourceResponse(Events()).send(send) for _ in range(12)))
        await finished.wait()

    asyncio.run(asyncio.wait_for(main(), 5))
    assert most == 3
    assert all(first is second for first, second in tasks)  # Each is still closed in the task that ran it.


def test_reading_an_event_stream_to_its_end_leaves_no_task_behind() -> None:
    async def events() -> AsyncIterator[ServerSentEvent]:
        yield ServerSentEvent(1)

    async def main() -> int:
        assert [chunk async for chunk in EventSourceResponse(events()).iterator] == [b"data: 1\n\n"]
        await asyncio.sleep(0)
        return len(asyncio.all_tasks())

    assert asyncio.run(main()) == 1


@pytest.mark.parametrize("ending", ["exhausted", "failed", "invalid event", "reader stops"])
def test_reading_a_class_based_event_source_directly_closes_it(ending: str) -> None:
    tasks: list[object] = []

    class Events:
        started = False

        def __aiter__(self) -> Self:
            return self

        async def __anext__(self) -> ServerSentEvent:
            if not self.started:
                self.started = True
                tasks.append(asyncio.current_task())
                return ServerSentEvent(1)
            if ending == "failed":
                raise ValueError("bad value")
            if ending == "invalid event":
                return cast(ServerSentEvent, "text")
            raise StopAsyncIteration

        async def aclose(self) -> None:
            await asyncio.sleep(0)
            tasks.append(asyncio.current_task())

    async def main() -> None:
        response = EventSourceResponse(Events())
        iterator = cast(AsyncGenerator[bytes], response.iterator)
        assert await anext(iterator) == b"data: 1\n\n"
        if ending == "reader stops":
            await iterator.aclose()
        else:
            expected = {"failed": ValueError, "invalid event": TypeError}.get(ending, StopAsyncIteration)
            with pytest.raises(expected):
                await anext(iterator)
        left = len(asyncio.all_tasks())
        await response.aclose()
        assert left == 1
        assert len(tasks) == 2  # Closed once, even if the response is closed as well.
        assert tasks[0] is tasks[1]

    asyncio.run(asyncio.wait_for(main(), 5))


@pytest.mark.parametrize("generator", [True, False])
def test_an_event_source_that_is_not_read_to_its_end_cannot_block_shutdown(generator: bool) -> None:
    closed: list[bool] = []
    responses: list[EventSourceResponse] = []
    errors: list[dict[str, Any]] = []

    class Events:
        def __aiter__(self) -> Self:
            return self

        async def __anext__(self) -> ServerSentEvent:
            return ServerSentEvent(1)

        async def aclose(self) -> None:
            closed.append(True)

    async def events() -> AsyncIterator[ServerSentEvent]:
        try:
            while True:
                yield ServerSentEvent(1)
        finally:
            closed.append(True)

    async def main() -> None:
        asyncio.get_running_loop().set_exception_handler(lambda _loop, context: errors.append(context))
        responses.append(EventSourceResponse(events() if generator else Events()))
        async for _chunk in responses[0].iterator:
            break

    # In a thread, because a failure would hang the event loop where no timeout inside it can help.
    thread = threading.Thread(target=lambda: asyncio.run(main()), daemon=True)
    thread.start()
    thread.join(5)
    assert not thread.is_alive()
    assert closed == [True]
    responses.clear()
    gc.collect()
    assert not errors


def test_a_reader_can_be_cancelled_while_its_event_source_closes() -> None:
    cancelled: list[bool] = []

    class Events:
        def __aiter__(self) -> Self:
            return self

        async def __anext__(self) -> ServerSentEvent:
            raise StopAsyncIteration

        async def aclose(self) -> None:
            try:
                await asyncio.sleep(1)
            except asyncio.CancelledError:
                cancelled.append(True)
                raise

    async def main() -> None:
        with pytest.raises(TimeoutError):
            await asyncio.wait_for(anext(EventSourceResponse(Events()).iterator), 0.02)
        assert cancelled == [True]
        assert len(asyncio.all_tasks()) == 1

    asyncio.run(asyncio.wait_for(main(), 5))


@pytest.mark.parametrize(
    ("name", "content", "content_type"),
    [
        ("page.html", '<meta charset="utf-8">é'.encode(), "text/html; charset=utf-8"),
        ("page.html", b"<p>plain</p>", "text/html; charset=utf-8"),
        ("page.html", '<meta charset="windows-1252">é'.encode("cp1252"), "text/html"),
        ("page.html", '<meta charset="iso-2022-jp">日本'.encode("iso2022_jp"), "text/html"),
        ("page.txt", "text".encode("utf-16-le"), "text/plain"),
        ("page.txt", "é".encode() + b"a" * (1024 * 1024 - 2), "text/plain; charset=utf-8"),
        ("page.txt", "é".encode() + b"a" * (1024 * 1024 - 2) + b"\xe9", "text/plain"),  # Too long to check for every version.
        # All of these are valid UTF-8, but the file says that it means something else.
        ("page.html", b"<meta charset=windows-1252>\xc3\xa9", "text/html"),
        ("page.html", b'<META name="a"/><Meta http-equiv="Content-Type" content="text/html; charset=ISO-8859-1">', "text/html"),
        ("page.html", b"<!-- " + b"a" * 5000 + b"--><meta charset = 'koi8-r' >", "text/html"),
        ("page.css", b'@charset "windows-1252"; a { content: "\xc3\xa9" }', "text/css"),
        ("page.html", b"<?xml version='1.0' encoding='iso-8859-1'?><a>\xc3\xa9</a>", "text/html"),
        ("page.html", b'<!-- <meta charset="utf-8"> --><meta charset="windows-1252"><p>\xc3\xa9</p>', "text/html"),
        ("page.html", b'<meta content="charset=utf-8" charset="windows-1252">\xc3\xa9', "text/html"),
        ("page.html", b'<meta content="a > b" charset="windows-1252">\xc3\xa9', "text/html"),
        ("page.html", b'<?xml version="1.0" encoding="utf-8"?><meta charset="windows-1252">\xc3\xa9', "text/html"),
        ("page.html", b'<meta content="a < b" charset="windows-1252">\xc3\xa9', "text/html"),
        ("page.html", b"<meta content = 'a > \"b' charset=windows-1252>\xc3\xa9", "text/html"),
        # The same, but it says UTF-8, or only mentions an encoding.
        ("page.html", b'<!-- <meta charset="utf-8"> --><meta charset="UTF-8">\xc3\xa9', "text/html; charset=utf-8"),
        ("page.html", b'<meta http-equiv="Content-Type" content="text/html; charset=UTF8">\xc3\xa9', "text/html; charset=utf-8"),
        ("page.css", b'@charset "UTF-8";', "text/css; charset=utf-8"),
        ("page.html", b'<meta name="a"><p>charset=windows-1252 \xc3\xa9', "text/html; charset=utf-8"),
        ("page.html", b'<meta name="viewport" content="a > b">charset=windows-1252 \xc3\xa9', "text/html; charset=utf-8"),
        ("page.html", b"<meta name=it's>charset=windows-1252, it's \xc3\xa9", "text/html; charset=utf-8"),
        ("page.html", b'<meta content=a="b>charset=windows-1252 "\xc3\xa9', "text/html; charset=utf-8"),
        ("page.html", b'<?xml version="1.0" encoding="utf-8"?>', "text/html; charset=utf-8"),
        ("page.txt", b"Use charset=windows-1252 or an encoding='iso-8859-1' \xc3\xa9", "text/plain; charset=utf-8"),
        ("page.txt", b"", "text/plain; charset=utf-8"),
        ("page.js", b"// caf\xc3", "text/javascript"),
        ("page.css.gz", b"\x1f\x8b", "text/css"),
        ("page.json", b"{}", "application/json"),
    ],
)
def test_static_text_is_only_declared_as_utf8_if_it_is(tmp_path: Path, name: str, content: bytes, content_type: str) -> None:
    (tmp_path / name).write_bytes(content)
    client = Flasgo(static_folder=tmp_path).test_client()
    assert client.get(f"/static/{name}").headers["content-type"] == content_type
    assert client.head(f"/static/{name}").headers["content-type"] == content_type
    (tmp_path / name).write_bytes(b"\xe9 changed")
    assert "charset" not in client.get(f"/static/{name}").headers["content-type"]


def test_the_encoding_of_a_static_file_is_checked_once(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    opened: list[str] = []
    original = Path.open

    def count(self: Path, *args: Any, **kwargs: Any) -> Any:
        opened.append(self.name)
        return original(self, *args, **kwargs)

    (tmp_path / "page.html").write_bytes(b"text")
    (tmp_path / "logo.png").write_bytes(b"image")
    (tmp_path / "long.txt").write_bytes(b"a" * (1024 * 1024 + 1))
    client = Flasgo(static_folder=tmp_path).test_client()
    monkeypatch.setattr(Path, "open", count)
    for _ in range(3):
        for name in ("page.html", "logo.png", "long.txt"):
            assert client.head(f"/static/{name}").status_code == 200
    assert opened == ["page.html"]
    assert client.get("/static/page.html").text == "text"
    assert opened == ["page.html"] * 2  # To send it.


@pytest.mark.parametrize(
    ("content", "content_type"),
    [
        (b'<meta charset="windows-1252">\xc3\xa9', "text/html"),
        ("é".encode("cp1252") * 100_000, "text/html"),
        ("é".encode() * 100_000, "text/html; charset=utf-8"),
    ],
)
def test_a_static_file_that_is_replaced_meanwhile_does_not_keep_the_encoding(
    content: bytes, content_type: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    page = tmp_path / "page.html"
    page.write_text("old", encoding="utf-8")
    original = staticfiles_module._open_static_file

    def replace_then_open(path: Path) -> Any:
        (tmp_path / "next").write_bytes(content)
        (tmp_path / "next").replace(page)
        return original(path)

    monkeypatch.setattr(staticfiles_module, "_open_static_file", replace_then_open)
    response = Flasgo(static_folder=tmp_path).test_client().get("/static/page.html")
    assert response.body == content
    assert response.headers["content-type"] == content_type


def test_checking_the_encoding_of_a_static_file_does_not_take_long(tmp_path: Path) -> None:
    (tmp_path / "page.html").write_bytes(b"<meta charset=" + b" " * 30_000)
    started = time.perf_counter()
    assert Flasgo(static_folder=tmp_path).test_client().head("/static/page.html").status_code == 200
    assert time.perf_counter() - started < 1
