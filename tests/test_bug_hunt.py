"""Regression tests for the December 2026 bug hunt over the whole repository."""

import asyncio
import enum
import functools
import gc
import inspect
import io
import json
import logging
import re
import socket
import threading
import time
import typing
import uuid
from collections import OrderedDict, deque
from collections.abc import AsyncGenerator, AsyncIterator, Callable, Collection, Hashable, Iterator, Mapping, Sequence
from contextvars import ContextVar
from dataclasses import InitVar, dataclass
from datetime import date
from decimal import Decimal
from pathlib import Path
from typing import (
    TYPE_CHECKING,
    Annotated,
    Any,
    ClassVar,
    Final,
    Literal,
    NamedTuple,
    NewType,
    Protocol,
    TypedDict,
    cast,
    runtime_checkable,
)

import pytest

import inheriting_endpoints
import postponed_endpoints
import typing_only_endpoints
from flasgo import (
    Body,
    Depends,
    EventSourceResponse,
    Flasgo,
    Form,
    Header,
    HTTPException,
    NDJSONResponse,
    Query,
    Request,
    Response,
    ServerSentEvent,
    SSRFConfig,
    SSRFGuard,
    SSRFViolation,
    StreamingResponse,
    UploadedFile,
    User,
    WebSocket,
    WebSocketDisconnect,
    bearer_token_backend,
    current_user,
    redirect,
    session,
)
from flasgo import params as params_module
from flasgo import streaming as streaming_module
from flasgo._request import FormData
from flasgo.ratelimit import RateLimiter, RateLimitRule, SharedScope
from flasgo.stores import StoreUnavailable


def _app(**settings: Any) -> Flasgo:
    return Flasgo(settings={"CSRF_ENABLED": False, "SESSION_COOKIE_SECURE": False, **settings})


def _route(app: Flasgo, endpoint: Callable[..., Any], *, path: str = "/", method: str = "GET", **options: Any) -> None:
    app.add_route(path, endpoint, methods={method}, name=f"{method}{path}", **options)


@pytest.fixture
def logs() -> Iterator[io.StringIO]:
    """Capture the text that Flasgo's own formatter writes."""
    stream = io.StringIO()
    from flasgo.logging import configure_logging

    logger = configure_logging(stream=stream)
    yield stream
    for handler in list(logger.handlers):
        logger.removeHandler(handler)
    logger.propagate = True
    logger.setLevel(logging.NOTSET)


# Dependencies and request types


@pytest.mark.parametrize("name", postponed_endpoints.ENDPOINTS)
def test_dependencies_apply_to_every_kind_of_callable(name: str) -> None:
    app = _app()
    _route(app, postponed_endpoints.ENDPOINTS[name])
    client = app.test_client()
    assert client.get("/").status_code == 403
    assert client.get("/?guard=x").status_code == 403
    assert client.get("/", headers={"X-Role": "admin"}).text == "secret"


def _owner() -> str:
    return "alice"


class _Service:
    user: str  # An ordinary attribute annotation, which must not replace the constructor's.

    def __init__(self, user: Annotated[str, Depends(_owner)] = "nobody") -> None:
        self.user = user


def test_class_dependency_reads_its_constructor() -> None:
    app = _app()

    async def endpoint(service: Annotated[_Service, Depends(_Service)]) -> str:
        return service.user

    _route(app, endpoint)
    assert app.test_client().get("/?user=mallory").text == "alice"


@pytest.mark.parametrize("postponed", ["", "from __future__ import annotations\n"])
@pytest.mark.parametrize(
    "annotation", ["Missing", "Annotated[str | None, Missing(print)]", "list[Missing]", "Annotated[int, Depends(Missing)]"]
)
def test_unresolvable_parameter_annotation_is_rejected(annotation: str, postponed: str) -> None:
    namespace: dict[str, Any] = {"Annotated": Annotated, "Depends": Depends}
    source = f"{postponed}async def endpoint(guard: {annotation} = None): ..."
    exec(compile(source, "snippet", "exec", dont_inherit=True), namespace)  # noqa: S102 - a fixed test snippet
    with pytest.raises(TypeError, match="Could not resolve the annotation"):
        _route(_app(), namespace["endpoint"])


type _Admin = Annotated[User, Depends(_owner)]
type _AdminOrNone = _Admin | None


async def _hidden_inside(user: _Admin | None = None) -> None: ...


async def _hidden_twice(user: _AdminOrNone = None) -> None: ...


async def _hidden_below(user: Annotated[Annotated[str, Depends(_owner)] | None, Query()] = None) -> None: ...


@pytest.mark.parametrize("endpoint", [_hidden_inside, _hidden_twice, _hidden_below])
def test_marker_hidden_in_an_alias_inside_a_union_is_rejected(endpoint: Callable[..., Any]) -> None:
    with pytest.raises(TypeError, match="nests a Flasgo marker"):
        _route(_app(), endpoint)


class _Database:
    def __init__(self) -> None:
        self.opened = 0

    def connect(self) -> int:
        self.opened += 1
        return self.opened


def test_bound_method_dependency_runs_once_per_request_and_object() -> None:
    app = _app()
    first, second = _Database(), _Database()

    async def endpoint(
        a: Annotated[int, Depends(first.connect)], b: Annotated[object, Depends(first.connect)], c: Annotated[int, Depends(second.connect)]
    ) -> list[object]:
        return [a, b, c, first.opened]

    _route(app, endpoint, dependencies=[Depends(first.connect)])
    client = app.test_client()
    assert client.get("/").json() == [1, 1, 1, 1]
    assert client.get("/").json() == [2, 2, 2, 2]


@dataclass
class _Pager:
    size: int

    def __call__(self, page: int = 1) -> int:
        return page * self.size


type _OwnerOrNone = Annotated[str | None, Depends(_owner)]
type _QueryNumber = Annotated[int, Query()]


async def _outer_dependency(user: Annotated[_OwnerOrNone | None, Depends(lambda: "outer")]) -> str | None:
    return user


async def _outer_query(user: Annotated[list[_QueryNumber], Query()]) -> list[int]:
    return user


@pytest.mark.parametrize(("endpoint", "result"), [(_outer_dependency, "outer"), (_outer_query, [1])])
def test_markers_below_another_marker_are_allowed_if_no_dependency_is_lost(endpoint: Callable[..., Any], result: object) -> None:
    app = _app()
    _route(app, endpoint)
    response = app.test_client().get("/?user=1")
    assert (response.text if isinstance(result, str) else response.json()) == result


@pytest.mark.parametrize("name", inheriting_endpoints.ENDPOINTS)
def test_generated_constructors_and_signatures_keep_inherited_guards(name: str) -> None:
    app = _app()
    _route(app, inheriting_endpoints.ENDPOINTS[name])
    client = app.test_client()
    assert client.get("/?who=mallory").status_code == 403
    assert client.get("/?limit=5", headers={"X-Role": "admin"}).json() == [None, 5]


@pytest.mark.parametrize("name", inheriting_endpoints.UNREADABLE)
def test_published_signature_that_may_hide_a_guard_is_rejected(name: str) -> None:
    message = {
        "nested": "nests a Flasgo marker",
        "other dependency": "is annotated with different dependencies",
        "not called": "uses a Flasgo marker incorrectly",
        "not in metadata": "uses a Flasgo marker incorrectly",
        "keyword arguments": r"\*\*who .* cannot use Depends",
    }.get(name, "Could not resolve the annotation of parameter 'who'")
    with pytest.raises(TypeError, match=message):
        _route(_app(), inheriting_endpoints.UNREADABLE[name])


def test_annotation_with_two_possible_meanings_is_rejected() -> None:
    with pytest.raises(TypeError, match="means something else in 'inheriting_endpoints' than in 'postponed_endpoints'"):
        _route(_app(), inheriting_endpoints.copies_annotations(postponed_endpoints.listing))


def test_unhashable_dependency_works_with_and_without_overrides() -> None:
    app = _app()

    async def endpoint(offset: Annotated[int, Depends(_Pager(50))], owner: Annotated[str, Depends(_owner)]) -> list[object]:
        return [offset, owner]

    _route(app, endpoint)
    client = app.test_client()
    assert client.get("/?page=2").json() == [100, "alice"]
    with app.override_dependencies({_owner: lambda: "bob"}):
        assert client.get("/?page=2").json() == [100, "bob"]


def test_class_dependency_constructor_does_not_block_the_event_loop() -> None:
    app = _app()
    threads: list[int] = []

    class Client:
        def __init__(self) -> None:
            threads.append(threading.get_ident())

        async def __call__(self) -> None: ...

    async def endpoint(client: Annotated[Client, Depends(Client)]) -> str:
        return "ok"

    _route(app, endpoint)

    async def main() -> None:
        assert (await app.test_client().arequest("GET", "/")).text == "ok"
        assert threads != [threading.get_ident()]

    asyncio.run(main())


_UserId = NewType("_UserId", int)
type _Tags = list[str]
type _Json = dict[str, _Json] | list[_Json] | str | int | None


@dataclass
class _Point:
    x: int


class _Typed(TypedDict):
    x: int


@pytest.mark.parametrize(
    ("annotation", "value", "bad"),
    [
        (_UserId, 5, "5"),
        (Final[int], 5, "5"),
        (frozenset[str], ["a"], [1]),
        (Sequence[int], [1, 2], ["a"]),
        (tuple, [1, "a"], {}),
        (set, [1, 2], 1),
        (dict[Any, int], {"a": 1}, {"a": "b"}),
        (_Tags, ["a"], [1]),
        (_Json, {"a": [1, {"b": None}]}, 1.5),
        (_Point | Decimal, {"x": 1}, {"x": "a"}),
    ],
)
def test_wrapped_and_abstract_request_types_are_read(annotation: Any, value: object, bad: object) -> None:
    app = _app(ENABLE_DOCS=True)

    async def endpoint(value: Annotated[Any, Body()]) -> str:
        return "ok"

    endpoint.__annotations__["value"] = Annotated[annotation, Body()]
    _route(app, endpoint, method="POST")
    client = app.test_client()
    assert client.post("/", json=value).status_code == 200
    assert client.post("/", json=bad).status_code == 422
    assert client.get("/openapi.json").status_code == 200


class _Plain(Protocol):
    x: int


class _Named(NamedTuple):
    x: int


@runtime_checkable
class _Sized(Protocol):
    def __len__(self) -> int: ...


class _AnyNumber(type):
    def __instancecheck__(cls, instance: object) -> bool:
        return isinstance(instance, int)


class _Number(metaclass=_AnyNumber): ...


@pytest.mark.parametrize(
    ("annotation", "value"),
    [
        (vars(typing)["Dict"], {"a": 1}),
        (vars(typing)["Mapping"], {"a": 1}),
        (Mapping, {"a": 1}),
        (list[Decimal], []),
        (dict[str, Decimal], {}),
        (_Sized, [1]),
        (_Number, 5),
        (Hashable, "a"),
    ],
)
def test_types_that_some_request_can_satisfy_still_register(annotation: Any, value: object) -> None:
    app = _app()

    async def endpoint(value: Annotated[Any, Body()]) -> str:
        return "ok"

    endpoint.__annotations__["value"] = Annotated[annotation, Body()]
    _route(app, endpoint, method="POST")
    assert app.test_client().post("/", json=value).status_code == 200


type _Box[T] = list[T]
type _Pair[A, B] = tuple[B, A]
type _Tree[T] = dict[str, _Tree[T]] | T
type _Grows[T] = list[_Grows[list[T]]] | T
type _Provided[T] = Annotated[T, Depends(_owner)]
type _Renamed[X] = _Provided[X | None]
type _Row[First, *Rest] = tuple[*Rest, First]
type _Numbers[T = int] = list[T]
type _SameByDefault[T, U = T] = dict[T, U]
type _Described = Annotated[int, {"unhashable": "metadata"}]
type _Unresolved = Annotated[str, Missing(print)]  # noqa: F821 # ty: ignore[unresolved-reference]
type _Text = "Missing"  # noqa: F821 # ty: ignore[unresolved-reference]


async def _unresolved_alias(user: _Unresolved = "") -> None: ...


async def _unresolved_member(user: list[_Unresolved] | None = None) -> None: ...


async def _text_alias(user: _Text = "") -> None: ...


async def _text_member(user: _Text | None = None) -> None: ...


@pytest.mark.parametrize("endpoint", [_unresolved_alias, _unresolved_member, _text_alias, _text_member])
def test_unresolvable_type_alias_is_rejected(endpoint: Callable[..., Any]) -> None:
    with pytest.raises(TypeError, match="Could not resolve the annotation of parameter 'user'"):
        _route(_app(), endpoint)


@pytest.mark.parametrize(
    ("annotation", "value", "bad"),
    [
        (_Box[int], [1], ["a"]),
        (_Pair[int, str], ["x", 1], [1, "x"]),
        (_Tree[int], {"a": {"b": 1}}, {"a": "x"}),
        (_Row[int, str, bool], ["a", True, 1], [1, "a", True]),
        (_Row[int], [1], [1, 2]),
        (_Numbers, [1], ["a"]),
        (_Numbers[str], ["a"], [1]),
        (_Described, 1, "a"),
        (_SameByDefault[str], {"a": "b"}, {"a": 1}),
        (_SameByDefault[str, int], {"a": 1}, {"a": "b"}),
        (_Grows[int], 1, "x"),
    ],
)
def test_generic_type_aliases_are_read(annotation: Any, value: object, bad: object) -> None:
    app = _app(ENABLE_DOCS=True)

    async def endpoint(value: Annotated[Any, Body()]) -> str:
        return "ok"

    endpoint.__annotations__["value"] = Annotated[annotation, Body()]
    _route(app, endpoint, method="POST")
    client = app.test_client()
    assert [client.post("/", json=item).status_code for item in (value, bad)] == [200, 422]
    assert client.get("/openapi.json").status_code == 200


async def _generic_alias(user: _Provided[str | None] = None) -> str | None:
    return user


async def _renamed_alias(user: _Renamed[str] = None) -> str | None:
    return user


@pytest.mark.parametrize("endpoint", [_generic_alias, _renamed_alias])
def test_dependency_in_a_generic_alias_applies(endpoint: Callable[..., Any]) -> None:
    app = _app()
    _route(app, endpoint)
    assert app.test_client().get("/?user=mallory").text == "alice"


@dataclass
class _Priced:
    price: Decimal


@dataclass
class _Optional:
    name: str
    price: Decimal = Decimal(1)


@dataclass
class _WithInit:
    name: str
    secret: InitVar[str]

    def __post_init__(self, secret: str) -> None: ...


@pytest.mark.parametrize(
    "annotation", [Decimal, _Typed, _Priced, tuple[_Priced, int], dict[int, str], _WithInit, bytes, asyncio.Queue, _Plain, _Named]
)
def test_request_types_that_can_never_be_read_fail_at_registration(annotation: Any) -> None:
    async def endpoint(value: Annotated[Any, Body()]) -> None: ...

    endpoint.__annotations__["value"] = Annotated[annotation, Body()]
    with pytest.raises(TypeError, match="cannot be read from a request"):
        _route(_app(), endpoint, method="POST")


def test_unsupported_types_with_defaults_and_uploads_still_register() -> None:
    app = _app()

    @dataclass
    class Upload:
        file: UploadedFile
        tags: list[str]

    async def optional(value: Annotated[_Optional, Body()], limit: Decimal = Decimal(3)) -> str:
        return f"{value.name} {value.price} {limit}"

    async def upload(form: Annotated[Upload, Form()]) -> list[str]:
        return [form.file.filename, *form.tags]

    _route(app, optional, method="POST")
    _route(app, upload, path="/upload", method="POST")
    client = app.test_client()
    assert client.post("/", json={"name": "a"}).text == "a 1 3"
    assert client.post("/upload", data={"tags": "x"}, files={"file": ("a.txt", b"hi")}).json() == ["a.txt", "x"]


class _Color(enum.Enum):
    RED = "red"


class _Day(enum.Enum):
    FIRST = date(2024, 1, 1)


class _Odd(enum.Enum):
    TEXT = "text"
    RAW = b"\xff"
    PRICE = Decimal(1)
    LIMIT = float("inf")


async def _odd(value: Annotated[_Odd | None, Query()] = None, raw: Annotated[Literal[b"\xff"] | None, Query()] = None) -> str:
    return "ok"


async def _literal(color: Annotated[Literal[_Color.RED], Query()] = _Color.RED) -> str:
    return "ok"


async def _annotated() -> Annotated[_Point, {"unhashable": True}] | None:
    return _Point(1)


async def _day() -> _Day:
    return _Day.FIRST


@pytest.mark.parametrize(
    ("endpoint", "options"),
    [
        (_literal, {}),
        (_odd, {}),
        (_annotated, {}),
        (_annotated, {"response_model": Annotated[_Point, {"unhashable": True}] | None}),
        (_day, {"response_model": _Day}),
    ],
)
def test_openapi_document_survives_values_json_cannot_represent(endpoint: Callable[..., Any], options: dict[str, Any]) -> None:
    app = _app(ENABLE_DOCS=True)
    _route(app, endpoint, **options)
    client = app.test_client()
    assert client.get("/").status_code == 200
    document = client.get("/openapi.json")
    assert document.status_code == 200
    if endpoint is _day:
        assert "2024-01-01" in document.text


# Errors and logs


def _raise(exc: Exception) -> Any:
    raise exc


def test_the_cause_of_every_failure_reaches_the_log(logs: io.StringIO) -> None:
    app = _app()

    async def endpoint() -> Any:
        raise KeyError("handler-cause")

    async def teardown() -> AsyncGenerator[None]:
        yield
        raise LookupError("teardown-cause")

    async def cleanup(value: Annotated[None, Depends(teardown)]) -> str:
        return "ok"

    async def rows() -> AsyncIterator[bytes]:
        yield b"row"
        raise ZeroDivisionError("stream-cause")

    async def stream() -> Response:
        return StreamingResponse(rows())

    async def unserializable() -> str:
        session["when"] = date(2024, 1, 1)
        return "ok"

    app.errorhandler(OSError)(lambda request, exc: _raise(ValueError("error-handler-cause")))
    _route(app, endpoint)
    _route(app, cleanup, path="/cleanup")
    _route(app, stream, path="/stream")
    _route(app, unserializable, path="/session")
    _route(app, lambda: _raise(OSError("original-cause")), path="/error-handler")
    client = app.test_client()
    assert [client.get(path).status_code for path in ("/", "/cleanup", "/session", "/error-handler")] == [500, 200, 500, 500]
    with pytest.raises(RuntimeError, match="incomplete response"):
        client.get("/stream")
    text = logs.getvalue()
    for cause in ("handler-cause", "teardown-cause", "stream-cause", "error-handler-cause", "original-cause", "JSON serializable"):
        assert cause in text, cause
    assert text.count("Traceback (most recent call last)") >= 5


def test_failed_startup_and_background_work_log_their_cause(logs: io.StringIO) -> None:
    app = _app()

    @app.lifespan
    async def lifespan(_app: Flasgo) -> AsyncGenerator[None]:
        raise RuntimeError("startup-cause")
        yield

    with pytest.raises(RuntimeError), app.test_client():
        pass
    assert "startup-cause" in logs.getvalue()

    other = _app()

    async def endpoint() -> Response:
        response = Response.text("ok")
        response.add_task(_raise, RuntimeError("background-cause"))
        return response

    _route(other, endpoint)
    other.test_client().get("/")
    assert "background-cause" in logs.getvalue()


def test_exception_text_cannot_forge_a_log_line(logs: io.StringIO) -> None:
    app = _app()
    _route(app, lambda: _raise(ValueError("x\ninfo http-request-complete event=forged\rinfo forged-too")))
    app.test_client().get("/")
    assert "forged" in logs.getvalue()
    assert not re.search(r"^info (http-request-complete event=forged|forged-too)", logs.getvalue(), re.MULTILINE)


class _FakeTelemetry:
    def __init__(self) -> None:
        self.flushed = 0

    def shutdown(self) -> None:
        self.flushed += 1


@pytest.mark.parametrize("fails", [False, True])
def test_telemetry_is_flushed_once_even_if_the_application_fails_to_shut_down(fails: bool) -> None:
    app = _app()
    telemetry = app._telemetry = _FakeTelemetry()  # ty: ignore[invalid-assignment]

    @app.lifespan
    async def lifespan(_app: Flasgo) -> AsyncGenerator[None]:
        yield
        if fails:
            raise RuntimeError("cleanup")

    incoming = [{"type": "lifespan.startup"}, {"type": "lifespan.shutdown"}]
    sent: list[str] = []

    async def receive() -> dict[str, Any]:
        return incoming.pop(0)

    async def send(message: dict[str, Any]) -> None:
        sent.append(message["type"])

    asyncio.run(app({"type": "lifespan"}, receive, send))
    assert sent[-1] == ("lifespan.shutdown.failed" if fails else "lifespan.shutdown.complete")
    assert telemetry.flushed == 1


# Authentication failures


class _InvalidToken(Exception):
    pass


def _raised_while_handling(first: Exception, second: Exception) -> Exception:
    """A backend that falls back from an unreachable cache to a local table."""
    second.__context__ = first
    return second


def _caused_by(cause: Exception) -> Exception:
    error = _InvalidToken("driver error")
    error.__cause__ = cause
    return error


@pytest.mark.parametrize(
    ("error", "locked"),
    [
        (ConnectionError("down"), False),
        (TimeoutError("slow"), False),
        (OSError("Multiple exceptions: [Errno 111] refused, [Errno 101] unreachable"), False),
        (StoreUnavailable("down"), False),
        (_caused_by(ConnectionError("down")), False),
        (_raised_while_handling(ConnectionError("cache down"), KeyError("bad token")), True),
        (ExceptionGroup("tasks", [ConnectionError("down")]), False),
        (KeyError("bad token"), True),
        (_InvalidToken("bad token"), True),
        (StopIteration(), True),
        (FileNotFoundError("tokens/bad"), True),
        (PermissionError("bad token"), True),
        (_caused_by(FileNotFoundError("tokens/bad")), True),
        (ExceptionGroup("tasks", [ConnectionError("down"), KeyError("bad token")]), True),
    ],
)
def test_backend_outage_does_not_lock_out_valid_clients(error: Exception, locked: bool) -> None:
    app = _app(SECURITY_FAILURE_RATE_LIMIT=5)
    failing = True

    def validate(token: str) -> User | None:
        if failing:
            raise error
        return User(id=token, is_authenticated=True)

    app.register_auth_backend("tokens", bearer_token_backend(validate))
    _route(app, app.authorize(backend="tokens")(lambda: "ok"))
    client = app.test_client()
    headers = {"authorization": "Bearer valid"}
    assert {client.get("/", headers=headers).status_code for _ in range(8)} == ({500, 429} if locked else {500})
    failing = False
    assert client.get("/", headers=headers).status_code == (429 if locked else 200)


@pytest.mark.parametrize("error", [ConnectionError("down"), KeyError("wrong pin")])
def test_failing_permission_check_counts_unless_a_service_is_down(error: Exception) -> None:
    app = _app(SECURITY_FAILURE_RATE_LIMIT=5)
    app.register_auth_backend("fixed", lambda request: User(id="1", is_authenticated=True))

    def check(request: Request, user: User) -> bool:
        raise error

    _route(app, app.authorize(check, backend="fixed")(lambda: "ok"))
    client = app.test_client()
    statuses = [client.get("/").status_code for _ in range(8)]
    assert statuses == ([403] * 8 if isinstance(error, ConnectionError) else [403] * 5 + [429] * 3)


def test_context_proxies_compare_like_the_objects_they_stand_for() -> None:
    app = _app()
    user = User(id="1", is_authenticated=True)
    app.register_auth_backend("fixed", lambda request: user)

    async def endpoint() -> dict[str, bool]:
        session["a"] = 1
        return {
            "same": current_user == User(id="1", is_authenticated=True),
            "other": current_user == User(id="2", is_authenticated=True),
            "not same": current_user != user,
            "session": session == {"a": 1},
            "other session": session == {"a": 2},
            "itself": current_user == current_user,
        }

    _route(app, app.authorize(backend="fixed")(endpoint))
    result = app.test_client().get("/").json()
    assert result == {"same": True, "other": False, "not same": False, "session": True, "other session": False, "itself": True}


# Responses


def test_status_and_headers_in_a_tuple_do_not_change_a_shared_response() -> None:
    app = _app()
    shared = Response.json({"ok": True})
    _route(app, lambda: shared, path="/a")
    _route(app, lambda: (shared, 404, {"x-user": "alice"}), path="/b")
    client = app.test_client()
    b = client.get("/b")
    a = client.get("/a")
    assert (b.status_code, b.headers["x-user"]) == (404, "alice")
    assert (a.status_code, "x-user" in a.headers) == (200, False)


def _session_app(respond: Callable[[], Response]) -> Flasgo:
    app = _app()

    def login() -> str:
        session["user"] = 1
        return "ok"

    _route(app, login, path="/login")
    _route(app, respond, path="/respond")
    _route(app, lambda: dict(session), path="/me")
    return app


def _public(change: Callable[[], object]) -> Callable[[], Response]:
    def respond() -> Response:
        change()
        return Response(b"x", headers={"cache-control": "public, max-age=60"}, allow_public_cache=True)

    return respond


def test_logout_works_on_a_response_marked_public() -> None:
    # The proxy can only be read during a request.
    client = _session_app(_public(lambda: session.clear())).test_client()  # noqa: PLW0108
    client.get("/login")
    response = client.get("/respond")
    assert "public" not in response.headers["cache-control"]
    assert client.get("/me").json() == {}


def test_other_session_changes_on_a_public_response_are_reported(logs: io.StringIO) -> None:
    client = _session_app(_public(lambda: session.update(a=2))).test_client()
    client.get("/login")
    response = client.get("/respond")
    assert (response.headers["cache-control"], "set-cookie" in response.headers) == ("public, max-age=60", False)
    assert client.get("/me").json() == {"user": 1}
    assert "session-change-dropped" in logs.getvalue()


def test_static_files_stay_public_when_a_hook_touches_the_session(tmp_path: Path, logs: io.StringIO) -> None:
    (tmp_path / "a.txt").write_text("a", encoding="utf-8")
    app = _app()
    app.configure_static(tmp_path)
    app.before_request(lambda request: session.clear())
    response = app.test_client().get("/static/a.txt", headers={"cookie": "flasgo-session=x"})
    assert response.headers["cache-control"].startswith("public")
    assert "session-change-dropped" not in logs.getvalue()


def test_after_request_hook_without_a_return_value_keeps_the_response() -> None:
    app = _app()

    @app.after_request
    def mark(request: Request, response: Response) -> Any:
        response.headers["x-hook"] = "1"

    _route(app, lambda: {"a": 1})
    response = app.test_client().get("/")
    assert (response.status_code, response.json(), response.headers["x-hook"]) == (200, {"a": 1}, "1")


@pytest.mark.parametrize(
    ("location", "expected"),
    [
        ("/café?q=日本#ü", "/caf%C3%A9?q=%E6%97%A5%E6%9C%AC#%C3%BC"),
        ("/a%20b?x=1&y=%2F", "/a%20b?x=1&y=%2F"),
        ("https://user@bücher.example:8443/ä", "https://user@xn--bcher-kva.example:8443/%C3%A4"),
        ("https://example.com/ä", "https://example.com/%C3%A4"),
        ("https://straße.de/", "https://stra%C3%9Fe.de/"),  # Not strasse.de, which is another site.
        ("https://βόλος.com/", "https://%CE%B2%CF%8C%CE%BB%CE%BF%CF%82.com/"),
        ("//[é", "//[%C3%A9"),
    ],
)
def test_redirect_targets_are_percent_encoded(location: str, expected: str) -> None:
    assert redirect(location).headers["location"] == expected


def test_redirect_does_not_encode_hostnames_that_are_too_long() -> None:
    """Encoding takes time that grows with the square of the length: about 6 seconds for this one."""
    host = "".join(chr(0x4E00 + index) for index in range(6_000)) + ".example.com"
    started = time.perf_counter()
    assert redirect(f"https://{host}/").headers["location"].startswith("https://%E4%B8%80")
    assert time.perf_counter() - started < 2


def test_redirect_still_rejects_control_characters() -> None:
    with pytest.raises(ValueError, match="Invalid header value"):
        redirect("/é\r\nset-cookie: a=b")


def test_request_headers_are_found_in_any_case() -> None:
    app = _app()

    async def endpoint(request: Request) -> list[object]:
        headers = request.headers
        return [headers.get("User-Agent"), headers["USER-AGENT"], "User-Agent" in headers, headers.get("X-None"), sorted(headers)]

    @app.websocket("/ws")
    async def websocket(ws: WebSocket) -> None:
        await ws.accept()
        await ws.send_json([ws.headers.get("X-Token"), ws.headers["x-token"]])

    _route(app, endpoint)
    with app.test_client() as client:
        assert client.get("/", headers={"User-Agent": "UA"}).json() == ["UA", "UA", True, None, ["host", "user-agent"]]
        with client.websocket_connect("/ws", headers={"X-Token": "t"}) as ws:
            assert json.loads(ws.receive_text()) == ["t", "t"]


def test_missing_form_field_is_a_client_error() -> None:
    app = _app()

    async def endpoint(request: Request) -> object:
        form = await request.form()
        if "optional" in form:
            return form["optional"]
        return form["email"]

    _route(app, endpoint, method="POST")
    client = app.test_client()
    missing = client.post("/", data={"x": "1"})
    assert (missing.status_code, missing.text) == (400, "Missing form field 'email'.")
    assert client.post("/", data={"email": "a@example.com"}).text == "a@example.com"
    assert client.post("/", data={"optional": "yes"}).text == "yes"
    with pytest.raises(KeyError) as caught:  # Code that handles a KeyError keeps working.
        FormData()["email"]
    assert caught.value.args == ("email",)


def test_file_sent_for_a_text_field_is_rejected() -> None:
    @dataclass
    class Model:
        tags: list[str]

    app = _app()

    async def endpoint(form: Annotated[Model, Form()]) -> list[str]:
        return form.tags

    _route(app, endpoint, method="POST")
    client = app.test_client()
    assert client.post("/", files={"tags": ("a.txt", b"x")}).status_code == 422
    assert client.post("/", data={"tags": "x"}).json() == ["x"]


# Streams and WebSockets


def _timed(wrap: Callable[[str], Any]) -> AsyncIterator[Any]:
    async def source() -> AsyncIterator[Any]:
        try:
            async with asyncio.timeout(0.02):
                yield wrap("first")
                await asyncio.sleep(5)
                yield wrap("never")
        except TimeoutError:
            yield wrap("timed out")
        yield wrap("last")

    return source()


@pytest.mark.parametrize("events", [True, False])
def test_timeout_inside_a_stream_source_fires(events: bool) -> None:
    app = _app()
    _route(app, lambda: EventSourceResponse(_timed(ServerSentEvent)) if events else NDJSONResponse(_timed(str)))
    assert re.findall(r'"([^"]*)"', app.test_client().get("/").text) == ["first", "timed out", "last"]


def test_event_source_runs_in_one_task_and_context() -> None:
    marker: ContextVar[str] = ContextVar("marker", default="unset")
    seen: list[object] = []

    async def source() -> AsyncIterator[ServerSentEvent]:
        token = marker.set("inside")
        try:
            for index in range(3):
                seen.append((marker.get(), asyncio.current_task()))
                yield ServerSentEvent(index)
        finally:
            seen.append((marker.get(), asyncio.current_task()))
            marker.reset(token)

    app = _app()
    _route(app, lambda: EventSourceResponse(source()))
    assert app.test_client().get("/").text.count("data:") == 3
    assert len(seen) == 4
    assert len(set(seen)) == 1


def test_timeout_that_expires_while_an_event_is_being_sent_reaches_the_source() -> None:
    async def main() -> list[object]:
        response = EventSourceResponse(_timed(ServerSentEvent))
        received: list[object] = []
        async for chunk in response.iterator:
            received.append(chunk)
            await asyncio.sleep(0.05 if len(received) == 1 else 0)  # A slow client: the source is suspended at its yield.
        return received

    assert asyncio.run(main()) == [b'data: "first"\n\n', b'data: "timed out"\n\n', b'data: "last"\n\n']


def test_slow_client_does_not_break_a_source_that_polls_with_a_timeout() -> None:
    async def source() -> AsyncIterator[ServerSentEvent]:
        for index in range(4):
            try:
                async with asyncio.timeout(0.01):
                    yield ServerSentEvent(index)
            except TimeoutError:
                continue

    async def main() -> list[object]:
        received: list[object] = []
        async for chunk in EventSourceResponse(source()).iterator:
            received.append(chunk)
            await asyncio.sleep(0.03)
        return received

    assert asyncio.run(main()) == [f"data: {index}\n\n".encode() for index in range(4)]


def test_nested_timeouts_that_both_expire_while_suspended_reach_the_source() -> None:
    async def source() -> AsyncIterator[ServerSentEvent]:
        try:
            async with asyncio.timeout(0.02):
                try:
                    async with asyncio.timeout(0.01):
                        yield ServerSentEvent("first")
                except TimeoutError:
                    yield ServerSentEvent("inner")
        except TimeoutError:
            yield ServerSentEvent("outer")

    async def main() -> list[object]:
        received: list[object] = []
        async for chunk in EventSourceResponse(source()).iterator:
            received.append(chunk)
            await asyncio.sleep(0.05)
        return received

    assert asyncio.run(main()) == [b'data: "first"\n\n', b'data: "outer"\n\n']


def test_source_that_cancels_itself_fails_the_response(logs: io.StringIO) -> None:
    async def source() -> AsyncIterator[ServerSentEvent]:
        yield ServerSentEvent(1)
        raise asyncio.CancelledError

    app = _app()
    _route(app, lambda: EventSourceResponse(source()))
    with pytest.raises(RuntimeError, match="incomplete response"):
        app.test_client().get("/")
    assert "cancelled from within" in logs.getvalue()


def test_event_source_is_closed_once_when_the_client_leaves() -> None:
    class Subscription:
        closed = 0

        def __aiter__(self) -> Subscription:
            return self

        async def __anext__(self) -> ServerSentEvent:
            await asyncio.sleep(0.005)
            return ServerSentEvent("tick")

        async def aclose(self) -> None:
            self.closed += 1

    async def main() -> list[int]:
        app = _app()
        subscriptions: list[Subscription] = []

        async def endpoint() -> Response:
            subscriptions.append(Subscription())
            return EventSourceResponse(subscriptions[-1])

        app.add_route("/", endpoint, methods={"GET", "HEAD"}, name="events")
        async with app.test_client() as client:
            async with client.astream("GET", "/") as stream:
                async for _chunk in stream.iter_bytes():
                    break
            await client.arequest("HEAD", "/")
        return [item.closed for item in subscriptions]

    assert asyncio.run(main()) == [1, 1]


def test_event_source_failures_reach_the_client_as_an_incomplete_response(logs: io.StringIO) -> None:
    async def source() -> AsyncIterator[ServerSentEvent]:
        yield ServerSentEvent(1)
        raise ValueError("source-cause")

    app = _app()
    _route(app, lambda: EventSourceResponse(source()))
    with pytest.raises(RuntimeError, match="incomplete response"):
        app.test_client().get("/")
    assert "source-cause" in logs.getvalue()


def test_many_streams_ending_together_all_finish(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(streaming_module, "_MAX_ACTIVE_CLEANUPS", 2)
    monkeypatch.setattr(streaming_module, "_MAX_PENDING_CLEANUPS", 2)

    async def main() -> tuple[int, int, int]:
        app = _app()
        gate = asyncio.Event()
        finished: list[str] = []
        closed: list[str] = []

        async def rows() -> AsyncIterator[bytes]:
            try:
                yield b"a"
                await gate.wait()
                yield b"b"
            finally:
                await asyncio.sleep(0)
                closed.append("source")

        async def endpoint() -> Response:
            response = StreamingResponse(rows())
            response.add_task(finished.append, "task")
            return response

        _route(app, endpoint)
        client = app.test_client()
        requests = [asyncio.create_task(client.arequest("GET", "/")) for _ in range(40)]
        await asyncio.sleep(0.05)
        gate.set()
        responses = await asyncio.gather(*requests)
        await asyncio.sleep(0.05)  # A few cleanups may still be queued.
        return sum(response.body == b"ab" for response in responses), len(finished), len(closed)

    assert asyncio.run(main()) == (40, 40, 40)


def test_stuck_cleanups_delay_other_streams_by_one_timeout_at_most(monkeypatch: pytest.MonkeyPatch) -> None:
    stuck = asyncio.new_event_loop()
    monkeypatch.setattr(streaming_module, "_active_cleanups", {streaming_module._CleanupSlot(stuck) for _ in range(5)})
    monkeypatch.setattr(streaming_module, "_MAX_ACTIVE_CLEANUPS", 5)
    monkeypatch.setattr(streaming_module, "_MAX_PENDING_CLEANUPS", 0)

    async def rows() -> AsyncIterator[bytes]:
        yield b"row"

    app = _app()
    _route(app, lambda: StreamingResponse(rows(), cleanup_timeout=0.2))
    started = time.perf_counter()
    assert app.test_client().get("/").body == b"row"
    assert 0.15 < time.perf_counter() - started < 0.35
    assert not streaming_module._cleanup_waiters  # A response that gave up is not remembered.

    stuck.close()  # Cleanups of a closed event loop never finish, so their capacity is taken back.
    started = time.perf_counter()
    assert app.test_client().get("/").body == b"row"
    assert time.perf_counter() - started < 0.15


# Loops that end while a cleanup is still queued for them abandon it, which Python may report.
@pytest.mark.filterwarnings("ignore::pytest.PytestUnraisableExceptionWarning")
def test_cleanup_capacity_survives_many_event_loops(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(streaming_module, "_MAX_ACTIVE_CLEANUPS", 4)
    monkeypatch.setattr(streaming_module, "_MAX_PENDING_CLEANUPS", 4)
    monkeypatch.setattr(streaming_module, "_active_cleanups", set())
    failures: list[BaseException] = []

    class Rows:
        async def __aiter__(self) -> AsyncIterator[bytes]:
            try:
                yield b"row"
            finally:
                await asyncio.sleep(0.002)

    async def send(message: dict[str, Any]) -> None: ...

    async def main() -> None:
        results = await asyncio.gather(
            *(StreamingResponse(Rows(), cleanup_timeout=5).send(send) for _ in range(40)), return_exceptions=True
        )
        failures.extend(item for item in results if item is not None)

    threads = [threading.Thread(target=lambda: asyncio.run(main())) for _ in range(4)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    asyncio.run(main())
    assert failures == []
    assert all(slot.loop.is_closed() for slot in streaming_module._active_cleanups)
    assert not streaming_module._cleanup_waiters
    streaming_module._pending_cleanups.clear()
    gc.collect()  # Report abandoned cleanups here and not during another test.


def test_test_client_reports_a_stream_that_breaks_off() -> None:
    async def rows() -> AsyncIterator[bytes]:
        yield b"row"
        raise ValueError("broken")

    app = _app()
    _route(app, lambda: StreamingResponse(rows()))
    with pytest.raises(RuntimeError, match="incomplete response"):
        app.test_client().get("/")


@pytest.mark.parametrize("name", postponed_endpoints.WEBSOCKETS)
def test_websocket_handler_may_be_any_callable(name: str) -> None:
    app = _app()
    app.add_websocket_route("/", postponed_endpoints.WEBSOCKETS[name])
    with app.test_client() as client, client.websocket_connect("/") as ws:
        assert ws.receive_text() == ("lobby" if name == "function" else name)


type _Connection = WebSocket


async def _alias_handler(ws: _Connection) -> None:
    await ws.accept()
    await ws.send_text("ok")


async def _peers_handler(peers: Collection[WebSocket] = frozenset(), *, ws: WebSocket) -> None:
    assert peers == frozenset()
    await _alias_handler(ws)


async def _optional_handler(ws: WebSocket | None = None) -> None:
    assert ws is not None
    await ws.accept()
    await ws.send_text("ok")


@pytest.mark.parametrize(
    "handler",
    [_alias_handler, _optional_handler, _peers_handler, inheriting_endpoints.Decorated(_alias_handler)],
    ids=["alias", "optional", "peers", "decorated"],
)
def test_websocket_parameter_is_found_in_any_annotation(handler: Callable[..., Any]) -> None:
    app = _app()
    app.add_websocket_route("/", handler)
    with app.test_client() as client, client.websocket_connect("/") as ws:
        assert ws.receive_text() == "ok"


@pytest.mark.parametrize("handler", [postponed_endpoints.guarded_websocket, postponed_endpoints.guarded_websocket_with_unknown_type])
def test_dependency_on_a_websocket_handler_is_rejected(handler: Callable[..., Any]) -> None:
    with pytest.raises(TypeError, match="which WebSocket handlers do not support"):
        _app().add_websocket_route("/", handler)


type _Endless = _Endless  # ty: ignore[cyclic-type-alias-definition]


type _EndlessMetadata = Annotated[_EndlessMetadata, 1]  # ty: ignore[cyclic-type-alias-definition]


async def _endless(value: _Endless = None) -> None: ...


async def _endless_metadata(value: _EndlessMetadata = None) -> None: ...


@pytest.mark.parametrize("endpoint", [_endless, _endless_metadata])
def test_type_alias_that_only_refers_to_itself_is_rejected(endpoint: Callable[..., Any]) -> None:
    with pytest.raises(TypeError, match="only refers to itself"):
        _route(_app(), endpoint)


async def _role_guarded(who: Annotated[None, Depends(postponed_endpoints.Role("admin"))] = None) -> str:
    return "secret"


def test_equal_guards_in_declaration_and_signature_do_not_conflict() -> None:
    """Without postponed annotations, each evaluation creates another guard."""
    app = _app()
    _route(app, inheriting_endpoints.publishes_signature(_role_guarded))
    client = app.test_client()
    assert client.get("/").status_code == 403
    assert client.get("/", headers={"X-Role": "admin"}).text == "secret"
    other = inheriting_endpoints.publishes(Annotated[None, Depends(postponed_endpoints.Role("guest"))])
    with pytest.raises(TypeError, match="is annotated with different dependencies"):
        _route(_app(), other(_role_guarded))


if TYPE_CHECKING:
    from flasgo import Request as OnlyForTypeCheckers

_LIMIT = 10
_ROLES = ["admin", "owner"]


async def _unknown_role(
    who: Annotated[None, Depends(postponed_endpoints.Role(OnlyForTypeCheckers.ADMIN))] = None,  # ty: ignore[missing-attribute]
    limit: Annotated[int, Query(alias=f"max_{_LIMIT}")] = 1,
) -> None: ...


async def _unknown_role_as_text(
    who: Annotated[None, Depends(postponed_endpoints.Role(str(OnlyForTypeCheckers.ADMIN)))] = None,  # ty: ignore[missing-attribute]
) -> None: ...


@pytest.mark.parametrize("endpoint", [_unknown_role, _unknown_role_as_text])
def test_unknown_name_in_the_arguments_of_a_guard_is_rejected(endpoint: Callable[..., Any]) -> None:
    """The first guard holds a placeholder and has no readable text, the second one has only the text."""
    with pytest.raises(TypeError, match="Could not resolve the annotation of parameter 'who'"):
        _route(_app(), endpoint)


def test_only_an_unguarded_request_may_have_an_unknown_type() -> None:
    app = _app()
    for name, endpoint in typing_only_endpoints.ACCEPTED.items():
        _route(app, endpoint, path=f"/{name}")
        assert app.test_client().get(f"/{name}").text == f"/{name}"
    texts = ["Annotated[Request, Depends(require_admin)]", "Annotated[Request, admin_guard]"]
    published = [inheriting_endpoints.publishes(text, name="request")(typing_only_endpoints.plain) for text in texts]
    for endpoint in (*typing_only_endpoints.REJECTED.values(), *published):
        with pytest.raises(TypeError, match="Could not resolve the annotation of parameter 'request'"):
            _route(_app(), endpoint)
    for endpoint in (typing_only_endpoints.keyword_arguments, postponed_endpoints.keyword_arguments_with_unknown_type):
        with pytest.raises(TypeError, match=r"\*\*who .* cannot use Depends"):
            _route(_app(), endpoint)


class _DescribedPage:
    def __init__(self, limit: Annotated[int, Query(alias=f"max_{_LIMIT}")] = 1) -> None:
        self.limit = limit


async def _described(page: Annotated[_DescribedPage, Depends(_DescribedPage)]) -> OnlyForTypeCheckers:
    return cast(Any, [page.limit])


async def _joined(
    page: Annotated[object, Depends(postponed_endpoints.Role("|".join(_ROLES[:1])))],
    limit: Annotated[int, Query(alias=f"max_{_LIMIT}")] = 1,
) -> OnlyForTypeCheckers:
    return cast(Any, [limit])


async def _lambda(page: Annotated[object, Depends(lambda request: request.path)], max_10: int = 1) -> OnlyForTypeCheckers:
    return cast(Any, [max_10])


@pytest.mark.parametrize("decorate", [lambda function: function, inheriting_endpoints.publishes_signature], ids=["plain", "decorated"])
@pytest.mark.parametrize("endpoint", [_described, _joined, _lambda])
def test_annotations_may_contain_any_expression(endpoint: Callable[..., Any], decorate: Callable[..., Any]) -> None:
    """Python cannot restore the text of an f-string or a lambda from an annotation."""
    app = _app()
    _route(app, decorate(endpoint))
    assert app.test_client().get("/?max_10=3", headers={"X-Role": "admin"}).json() == [3]


class _Stateful:
    """A guard with state that differs between two otherwise equal ones."""

    __slots__ = ("calls", "check", "created", "lock", "times")

    def __init__(self, times: int) -> None:
        self.times = times
        self.lock = threading.Lock()
        self.calls: dict[str, int] = {}
        self.created = time.perf_counter()
        self.check = self.__call__  # Refers to itself.

    def __call__(self, request: Request) -> int:
        self.calls[request.path] = self.calls.get(request.path, 0) + 1
        return self.calls[request.path]


async def _limited(count: Annotated[int, Depends(_Stateful(2))]) -> list[int]:
    return [count]


class _Identified:
    """A guard with a random id, such as one that holds a Redis client, and an object that must not be touched."""

    def __init__(self, role: str) -> None:
        self.role = role
        self.id = uuid.uuid4().hex
        self.lazy = _Lazy()

    def __call__(self, request: Request) -> None:
        postponed_endpoints.Role(self.role)(request)


class _Lazy:
    def __getattribute__(self, name: str) -> Any:
        raise ConnectionError("the database is down")


async def _identified(who: Annotated[None, Depends(_Identified("admin"))] = None) -> OnlyForTypeCheckers:
    return cast(Any, "secret")


@pytest.mark.parametrize("name", ["plain", "decorated", "forward reference"])
def test_state_of_a_guard_is_not_used_against_it(name: str) -> None:
    app = _app()
    if name == "plain":
        endpoint = _identified
    elif name == "decorated":
        endpoint = inheriting_endpoints.publishes_signature(inheriting_endpoints.publishes_signature(_identified))
    else:

        async def endpoint(
            who: Annotated[None, Depends(functools.partial(_with_type, vars(typing)["List"]["Unknown"]))] = None,
            limit: Annotated[int, Query(alias=f"max_{_LIMIT}")] = 1,
        ) -> OnlyForTypeCheckers:
            return cast(Any, "secret")

    _route(app, endpoint)
    client = app.test_client()
    assert client.get("/").status_code == 403
    assert client.get("/", headers={"X-Role": "admin"}).text == "secret"


def _wrapper_with(guard: Any) -> Callable[..., Any]:
    """A decorator with its own guard, around a callable object, whose annotations ``functools.wraps`` does not see."""

    def decorate(function: Any) -> Any:
        @functools.wraps(function)
        async def wrapper(who: Annotated[None, Depends(guard())] = None) -> object:
            return await function(who)

        wrapper.__signature__ = inspect.signature(function)  # ty: ignore[missing-attribute]
        return wrapper

    return decorate


class _DeleteEverything:
    async def __call__(self, who: Annotated[None, Depends(_Identified("admin"))] = None) -> str:
        return "deleted"


def _allow_everyone() -> Any:
    return lambda: None


@pytest.mark.parametrize("guard", [_allow_everyone, lambda: _Identified("guest")], ids=["other function", "other role"])
def test_random_state_does_not_hide_that_a_guard_is_another_one(guard: Any) -> None:
    with pytest.raises(TypeError, match="is annotated with different dependencies"):
        _route(_app(), _wrapper_with(guard)(_DeleteEverything()))
    app = _app()
    _route(app, _wrapper_with(lambda: _Identified("admin"))(_DeleteEverything()))
    assert app.test_client().get("/").status_code == 403


class _Unique:
    """A guard that can be created only once, for example because it registers a metric under its name."""

    names: ClassVar[set[str]] = set()

    def __init__(self, name: str) -> None:
        if name in self.names:
            raise ValueError(f"{name} exists")
        self.names.add(name)

    def __call__(self, request: Request) -> None:
        postponed_endpoints.require_admin(request)


async def _unique(who: Annotated[None, Depends(_Unique("logins"))] = None) -> str:
    return "secret"


class _Role(str):
    __slots__ = ()


class _Rule(typing.NamedTuple):
    role: str


def _nested_guard(role: str) -> Callable[..., Any]:
    def user(_check: Annotated[None, Depends(functools.partial(_check_role, role))]) -> str:
        return "ok"

    return user


def _class_guard(role: str) -> Callable[..., Any]:
    class Guard:
        def __call__(self) -> str:
            _check_role(role)
            return "ok"

    return Guard()


def _holding(wrap: Callable[[str], object]) -> Callable[[str], Callable[..., Any]]:
    def factory(role: str) -> Callable[..., Any]:
        config = wrap(role)

        def guard() -> object:
            return config

        return guard

    return factory


def _check_role(role: str) -> None:
    if role != "user":
        raise HTTPException(403, "no")


@pytest.mark.parametrize(
    "factory",
    [
        _nested_guard,
        _class_guard,
        _holding(_Role),
        _holding(_Rule),
        _holding(lambda role: deque([role])),
        _holding(lambda role: OrderedDict(role=role)),
        _holding(lambda role: {_Rule(role), _Rule("owner"), _Rule("guest")}),
        _holding(lambda role: [[[[[[role]]]]]]),
    ],
    ids=["nested", "class", "str-subclass", "named-tuple", "deque", "ordered-dict", "set", "deep"],
)
def test_guards_that_differ_only_in_their_configuration_conflict(factory: Callable[[str], Callable[..., Any]]) -> None:
    def view(user: Annotated[str, Depends(factory("user"))]) -> str:
        return user

    def publish(guard: Callable[..., Any]) -> Callable[..., Any]:
        @functools.wraps(view)
        def wrapper(**kwargs: Any) -> str:
            return view(**kwargs)

        signature = inspect.signature(view)
        parameter = signature.parameters["user"].replace(annotation=Annotated[str, Depends(guard)])
        cast(Any, wrapper).__signature__ = signature.replace(parameters=[parameter])
        return wrapper

    with pytest.raises(TypeError, match="different dependencies"):
        _route(_app(), publish(factory("admin")))
    _route(_app(), publish(factory("user")))


def test_guard_whose_set_leads_back_to_itself_can_be_compared() -> None:
    class Node:
        def __init__(self) -> None:
            self.group: set[Node] = {self}

    group = Node().group

    def guard() -> str:
        return str(len(group))

    def view(user: Annotated[str, Depends(guard)]) -> str:
        return user

    params_module._describe(functools.partial(guard))
    _route(_app(), view)


_GUARD_AS_DEFAULT = Depends(_check_role)


@pytest.mark.parametrize("websocket", [False, True])
def test_guard_given_as_a_default_in_a_class_based_decorator_is_rejected(websocket: bool) -> None:
    class Guarded:
        def __init__(self, function: Callable[..., Any]) -> None:
            functools.update_wrapper(cast(Any, self), function)
            self.function = function

        async def __call__(self, *args: Any, _guard: Any = _GUARD_AS_DEFAULT, **kwargs: Any) -> Any:
            return await self.function(*args, **kwargs)

    async def handler(websocket: WebSocket) -> None:
        await websocket.accept()

    async def view() -> str:
        return "ok"

    app = _app()
    add, function = (app.add_websocket_route, handler) if websocket else (app.add_route, view)
    with pytest.raises(TypeError, match="marker as the default of '_guard'"):
        add("/", cast(Any, Guarded(function)))


def test_guard_that_can_be_created_only_once() -> None:
    app = _app()
    _route(app, inheriting_endpoints.publishes_signature(inheriting_endpoints.publishes_signature(_unique)))
    assert app.test_client().get("/").status_code == 403
    with pytest.raises(TypeError, match="is annotated with different dependencies"):
        _route(_app(), inheriting_endpoints.publishes(Annotated[None, Depends(_owner)])(_unique))


def _with_type(_type: object, /, request: Request) -> None:
    postponed_endpoints.require_admin(request)


def test_annotation_is_evaluated_once_through_all_decorators() -> None:
    app = _app()
    endpoint = inheriting_endpoints.publishes_signature(inheriting_endpoints.publishes_signature(postponed_endpoints.counted))
    postponed_endpoints.Counted.created = 0
    _route(app, endpoint)
    assert postponed_endpoints.Counted.created == 1


def test_only_a_part_of_a_large_guard_is_inspected() -> None:
    values = [list(range(100_000)), dict.fromkeys(range(100_000)), set(range(100_000))]
    assert [len(params_module._contents(item)) for item in values] == [100, 100, 100]


async def _quoted(page: Annotated[int, Query(alias=f"{_LIMIT}_page")] = 1, limit: "int" = 1) -> list[int]:  # noqa: UP037
    return [page, limit]


def test_quoted_annotation_next_to_one_without_text() -> None:
    app = _app()
    _route(app, inheriting_endpoints.publishes_signature(_quoted))
    assert app.test_client().get("/?10_page=2&limit=3").json() == [2, 3]


def test_guard_created_in_an_annotation_exists_once() -> None:
    """``functools.wraps`` evaluates the annotation again. The guard of the function itself is the one to use."""
    app = _app()
    _route(app, inheriting_endpoints.publishes_signature(inheriting_endpoints.publishes_signature(_limited)))
    client = app.test_client()
    assert [client.get("/").json() for _ in range(2)] == [[1], [2]]
    guard = inspect.signature(_limited).parameters["count"].annotation.__metadata__[0].provider
    assert guard.calls == {"/": 2}


class _TwoGuards:
    who: Annotated[str, Depends(postponed_endpoints.require_admin)]

    def __init__(self, who: Annotated[str, Depends(_owner)] = "nobody") -> None: ...


class _UnknownType:
    who: Annotated[OnlyForTypeCheckers, Depends(postponed_endpoints.require_admin)]

    def __init__(self, who: str = "nobody") -> None: ...


@pytest.mark.parametrize(("provider", "message"), [(_TwoGuards, "different dependencies"), (_UnknownType, "Could not resolve")])
def test_guard_on_a_class_attribute_is_not_replaced(provider: Any, message: str) -> None:
    async def endpoint(value: Annotated[Any, Depends(provider)]) -> None: ...

    with pytest.raises(TypeError, match=message):
        _route(_app(), endpoint)


class _Token:
    token: Annotated[str, Header("x-token")]

    def __init__(self, token: str = "none") -> None:  # noqa: S107
        self.token = token


def test_marker_on_a_class_attribute_is_used() -> None:
    app = _app()

    async def endpoint(value: Annotated[_Token, Depends(_Token)], q: Annotated[str, Query] = "") -> list[str]:
        return [value.token, q]

    _route(app, endpoint)
    assert app.test_client().get("/?token=url&q=1", headers={"X-Token": "header"}).json() == ["header", "1"]


class _RequireAdmin:
    def __init__(self, function: Callable[..., Any]) -> None:
        functools.update_wrapper(self, function)
        self.function = function

    async def __call__(self, *args: Any, who: Annotated[Any, Depends(postponed_endpoints.require_admin)] = None, **kwargs: Any) -> object:
        return await self.function(*args, **kwargs)


def test_guard_of_a_class_based_decorator_runs_or_is_rejected() -> None:
    async def other(limit: int = 1) -> str:
        return "secret"

    with pytest.raises(TypeError, match=r"The decorator '_RequireAdmin' .* uses Depends"):
        _route(_app(), _RequireAdmin(other))

    for decorated in (inheriting_endpoints.publishes_signature(_RequireAdmin(other)), typing_only_endpoints.RequireAdmin(other)):
        with pytest.raises(TypeError, match=r"The decorator '_?RequireAdmin' .* uses Depends"):
            _route(_app(), decorated)

    async def same(who: str = "nobody") -> str:
        return "secret"

    app = _app()
    _route(app, _RequireAdmin(same))
    client = app.test_client()
    assert client.get("/?who=mallory").status_code == 403
    assert client.get("/", headers={"X-Role": "admin"}).text == "secret"


class _Loose:
    limit: MissingType  # noqa: F821 # ty: ignore[unresolved-reference]

    def __init__(self, limit: int = 1) -> None:
        self.limit = limit


def test_unresolvable_attribute_with_the_name_of_an_annotated_parameter_is_ignored() -> None:
    app = _app()

    async def endpoint(value: Annotated[_Loose, Depends(_Loose)]) -> list[int]:
        return [value.limit]

    _route(app, endpoint)
    assert app.test_client().get("/?limit=3").json() == [3]


def test_decorators_may_annotate_the_return_value_differently() -> None:
    """The same name can be another object in each module. That matters only for dependencies."""
    source = """from __future__ import annotations
import inspect
from typing import TypeVar

T = TypeVar("T")

def wrap(function):
    async def wrapper(limit: T = 1) -> T:
        return await function(limit=limit)
    wrapper.__wrapped__ = function
    wrapper.__signature__ = inspect.signature(function)
    return wrapper
"""
    namespaces: list[dict[str, Any]] = [{"__name__": "first"}, {"__name__": "second"}]
    for namespace in namespaces:
        exec(compile(source, "module", "exec", dont_inherit=True), namespace)  # noqa: S102 - a fixed test snippet

    async def endpoint(limit: int = 1) -> list[int]:
        return [limit]

    app = _app()
    _route(app, namespaces[0]["wrap"](namespaces[1]["wrap"](endpoint)))
    assert app.test_client().get("/").json() == [1]


def test_sending_to_a_client_that_left_raises_disconnect() -> None:
    app = _app()
    outcomes: list[object] = []

    @app.websocket("/")
    async def endpoint(ws: WebSocket) -> None:
        await ws.accept()
        async for _message in ws.iter_text():
            pass
        for _attempt in range(2):
            try:
                await ws.send_text("bye")
            except WebSocketDisconnect as exc:
                outcomes.append(exc.code)

    @app.websocket("/closed")
    async def closed(ws: WebSocket) -> None:
        await ws.accept()
        await ws.close()
        with pytest.raises(RuntimeError, match="closed"):
            await ws.send_text("bye")
        outcomes.append("own close")

    with app.test_client() as client:
        with client.websocket_connect("/") as ws:
            ws.close(1001)
        with client.websocket_connect("/closed"):
            pass
    assert outcomes == [1001, 1001, "own close"]


# Limits and outbound URLs


def test_shared_limit_counts_requests_from_before_its_own_route_was_called(monkeypatch: pytest.MonkeyPatch) -> None:
    now = 1_000.0
    monkeypatch.setattr("flasgo.ratelimit.time.monotonic", lambda: now)
    app = _app()
    _route(app, app.ratelimit(10, per=1, scope="api")(lambda: "ok"), path="/search")
    _route(app, app.ratelimit(5, per=60, scope="api")(lambda: "ok"), path="/export")
    client = app.test_client()
    for _ in range(8):
        assert client.get("/search").status_code == 200
        now += 2
    denied = client.get("/export")
    assert denied.status_code == 429
    now += int(denied.headers["retry-after"])
    assert client.get("/export").status_code == 200


def test_shared_limit_keeps_no_more_requests_than_its_largest_quota(monkeypatch: pytest.MonkeyPatch) -> None:
    now = 1_000.0
    monkeypatch.setattr("flasgo.ratelimit.time.monotonic", lambda: now)
    limiter = RateLimiter()
    app = Flasgo(settings={"CSRF_ENABLED": False}, rate_limiter=limiter)
    _route(app, app.ratelimit(2, per=1, scope="api")(lambda: "ok"), path="/search")
    _route(app, app.ratelimit(20, per=86_400, scope="api")(lambda: "ok"), path="/export")
    client = app.test_client()
    for _ in range(50):
        assert client.get("/search").status_code == 200
        now += 1
    assert [len(times) for times in limiter._buckets.values()] == [20]
    assert client.get("/export").status_code == 429


def test_limiter_without_an_application_keeps_what_other_rules_may_need(monkeypatch: pytest.MonkeyPatch) -> None:
    now = 1_000.0
    monkeypatch.setattr("flasgo.ratelimit.time.monotonic", lambda: now)
    limiter = RateLimiter()
    short, long = RateLimitRule(1, 1, scope="api"), RateLimitRule(3, 60, scope="api")
    request = Request({"type": "http", "headers": [], "client": ("198.51.100.1", 1)}, lambda: asyncio.sleep(0, {}))

    async def main() -> list[bool]:
        nonlocal now
        allowed = [(await limiter.check(long, request, endpoint_id="x")).allowed]
        for _ in range(2):
            now += 2
            allowed.append((await limiter.check(short, request, endpoint_id="x")).allowed)
        return [*allowed, (await limiter.check(long, request, endpoint_id="x")).allowed]

    assert asyncio.run(main()) == [True, True, True, False]


def test_limits_on_routes_added_later_are_included() -> None:
    app = _app()
    _route(app, app.ratelimit(10, per=1, scope="api")(lambda: "ok"), path="/search")
    app.test_client().get("/search")
    assert app._shared_scopes() == {"api": SharedScope(1, 10)}
    _route(app, app.ratelimit(5, per=60, scope="api")(lambda: "ok"), path="/export")
    assert app._shared_scopes() == {"api": SharedScope(60, 10)}


@pytest.mark.parametrize("asynchronous", [False, True])
def test_outbound_url_uses_the_first_address_the_resolver_returns(monkeypatch: pytest.MonkeyPatch, asynchronous: bool) -> None:
    def resolve(*addresses: str) -> str:
        infos = [(socket.AF_INET6 if ":" in item else socket.AF_INET, 1, 6, "", (item, 443)) for item in addresses for _ in range(2)]
        monkeypatch.setattr(socket, "getaddrinfo", lambda *args, **kwargs: infos)
        guard = SSRFGuard(SSRFConfig())
        url = "https://www.example.com/"
        return (asyncio.run(guard.aresolve_url(url)) if asynchronous else guard.resolve_url(url)).url

    ipv4, ipv6 = "142.250.74.36", "2a00:1450:4001:82b::2004"
    assert resolve(ipv4, ipv6) == f"https://{ipv4}/"
    assert resolve(ipv6, ipv4) == f"https://[{ipv6}]/"
    with pytest.raises(SSRFViolation, match="restricted"):
        resolve(ipv4, "10.0.0.1")


@pytest.mark.parametrize("asynchronous", [False, True])
def test_outbound_url_with_very_many_addresses_is_rejected(monkeypatch: pytest.MonkeyPatch, asynchronous: bool) -> None:
    """Whoever controls the host's DNS chooses the number, and could choose addresses that are slow to compare."""
    infos = [(socket.AF_INET, 1, 6, "", (f"8.0.{index >> 8}.{index & 255}", 443)) for index in range(257)]
    guard = SSRFGuard(SSRFConfig(allow_unresolvable_hosts=True))
    url = "https://www.example.com/"

    def resolve() -> str:
        return (asyncio.run(guard.aresolve_url(url)) if asynchronous else guard.resolve_url(url)).url

    monkeypatch.setattr(socket, "getaddrinfo", lambda *args, **kwargs: infos)
    with pytest.raises(SSRFViolation, match="too many addresses"):
        resolve()
    infos.pop()
    assert resolve() == "https://8.0.0.0/"


def test_readme_quick_start_runs(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    text = (Path(__file__).parent.parent / "README.md").read_text(encoding="utf-8")
    example = re.search(r"Create `app.py`:\n\n```python\n(.*?)```", text, re.DOTALL)
    assert example is not None
    monkeypatch.chdir(tmp_path)
    namespace: dict[str, Any] = {"__name__": "quick_start"}
    exec(example[1], namespace)  # noqa: S102 - runs the project's own README
    assert namespace["app"].test_client().get("/").json() == {"framework": "flasgo", "status": "ok"}
