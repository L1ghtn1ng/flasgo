"""Regression tests for the December 2026 security audit. Each covers the attack and the legitimate use beside it."""

import asyncio
import functools
import gc
import inspect
import io
import json
import re
import socket
import sys
import threading
import time
import traceback
import tracemalloc
import weakref
from collections import defaultdict
from collections.abc import AsyncGenerator, Callable
from dataclasses import dataclass, field
from datetime import date
from enum import IntEnum
from pathlib import Path
from typing import TYPE_CHECKING, Annotated, Any, Self, cast
from uuid import UUID

import pytest

from flasgo import (
    AllowAny,
    Blueprint,
    Body,
    CORSConfig,
    Depends,
    EventSourceResponse,
    Flasgo,
    HasScope,
    Header,
    HTTPException,
    IsAuthenticated,
    NDJSONResponse,
    Request,
    Response,
    ResponseValidationError,
    ServerSentEvent,
    SSRFConfig,
    SSRFGuard,
    SSRFViolation,
    User,
    WebSocket,
    WebSocketDisconnect,
    WebSocketHandshakeError,
    abort,
    bearer_token_backend,
    is_safe_redirect_target,
    rate_limit,
    session,
)
from flasgo import ratelimit as ratelimit_module
from flasgo._callables import _stand_ins
from flasgo._clients import client_key, wider_client_key
from flasgo._request import _sanitize_filename
from flasgo.logging import configure_logging
from flasgo.ratelimit import SHARED_SCOPES_KEY, RateLimiter, RateLimitRule, SharedScope
from flasgo.security import SecurityConfig, SecurityFailureThrottle
from flasgo.streaming import _json_payload
from flasgo.validation import RequestValidationError, ValidationBudget, validate_value

if TYPE_CHECKING:
    from collections import OrderedDict

_METRICS_TOKEN = "audit-metrics-token-" + "m" * 32


def _app(**settings: Any) -> Flasgo:
    app = Flasgo(settings={"CSRF_ENABLED": False, **settings})
    app.register_auth_backend("bearer", bearer_token_backend(_user))
    return app


def _user(token: str) -> User | None:
    users = {"alice": frozenset[str](), "admin": frozenset({"admin"})}
    return User(id=token, is_authenticated=True, scopes=users[token]) if token in users else None


def _bearer(token: str, **headers: str) -> dict[str, str]:
    return {"authorization": f"Bearer {token}", **headers}


async def _no_body() -> dict[str, Any]:
    return {"type": "http.request", "body": b"", "more_body": False}


def _request(client: str, headers: list[tuple[bytes, bytes]] | None = None) -> Request:
    return Request({"type": "http", "method": "GET", "path": "/", "headers": headers or [], "client": (client, 1)}, _no_body)


async def _get(app: Flasgo, path: str, client: str, *headers: tuple[bytes, bytes]) -> int:
    """Send a GET from a chosen client address and return the status."""
    statuses: list[int] = []

    async def send(message: dict[str, Any]) -> None:
        if message["type"] == "http.response.start":
            statuses.append(message["status"])

    scope = {
        "type": "http",
        "method": "GET",
        "scheme": "http",
        "path": path,
        "query_string": b"",
        "headers": [(b"host", b"localhost"), *headers],
        "client": (client, 1),
    }
    await app(scope, _no_body, send)
    return statuses[0]


# Redirect helper


@pytest.mark.parametrize(
    "target", [" ///evil.example", "  ///evil.example", " /\\/evil.example", " \\\\\\evil.example", "/home ", "\u3000///evil"]
)
def test_redirect_target_with_surrounding_whitespace_is_unsafe(target: str) -> None:
    assert is_safe_redirect_target(target) is False


@pytest.mark.parametrize("target", ["/dashboard", "?page=2", "/search?q=a b", "/a//b"])
def test_ordinary_redirect_targets_stay_safe(target: str) -> None:
    assert is_safe_redirect_target(target) is True


# SSRF guard


@pytest.mark.parametrize(
    "url", ["http://127.0.0.1\\@1.1.1.1/", "http://user:pa\\ss@1.1.1.1/", "http://us er@1.1.1.1/", "http://1.1.1.1\\/"]
)
def test_ssrf_rejects_backslashes_and_whitespace_in_the_authority(url: str) -> None:
    with pytest.raises(SSRFViolation, match="malformed"):
        SSRFGuard(SSRFConfig(allow_userinfo=True)).resolve_url(url)


def test_ssrf_encodes_allowed_credentials_in_the_pinned_url() -> None:
    target = SSRFGuard(SSRFConfig(allow_userinfo=True)).resolve_url("http://a@b:p%40ss%ff@1.1.1.1:8080/x")
    assert target.url == "http://a%40b:p%40ss%FF@1.1.1.1:8080/x"


@pytest.mark.parametrize("zone", ["%.example.com", "%25.example.com", "%eth0"])
@pytest.mark.parametrize("allowed_hosts", [set(), {".example.com"}])
def test_ssrf_rejects_ipv6_zone_ids(zone: str, allowed_hosts: set[str]) -> None:
    with pytest.raises(SSRFViolation, match="zone ID"):
        SSRFGuard(SSRFConfig(allowed_hosts=allowed_hosts)).resolve_url(f"https://[2606:4700:4700::1111{zone}]/")


@pytest.mark.parametrize("allowed_hosts", [set(), {"api.example.com"}])
def test_ssrf_rejects_long_hostnames_before_encoding_them(allowed_hosts: set[str]) -> None:
    """Encoding this name took about 1.5 seconds; the cost grew with the square of its length."""
    guard = SSRFGuard(SSRFConfig(allowed_hosts=allowed_hosts))
    host = "".join(chr(0x4E00 + index) for index in range(3_000))
    started = time.perf_counter()
    with pytest.raises(SSRFViolation, match="invalid hostname"):
        asyncio.run(guard.aresolve_url(f"https://{host}/"))
    assert time.perf_counter() - started < 0.5


def test_timed_out_lookups_do_not_hold_up_static_files_or_pile_up(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    (tmp_path / "app.js").write_text("ok", encoding="utf-8")
    release = threading.Event()
    lock = threading.Lock()
    started = 0

    def stuck_getaddrinfo(*args: object, **kwargs: object) -> list[Any]:
        nonlocal started
        with lock:
            started += 1
        release.wait(10)
        return [(socket.AF_INET, socket.SOCK_STREAM, 0, "", ("93.184.216.34", 443))]

    monkeypatch.setattr(socket, "getaddrinfo", stuck_getaddrinfo)
    app = Flasgo(static_folder=tmp_path, settings={"SSRF_RESOLUTION_TIMEOUT_SECONDS": 0.2})

    async def main() -> None:
        lookups = [app.aresolve_outbound_url(f"https://host{index}.example/") for index in range(150)]
        results = await asyncio.gather(*lookups, return_exceptions=True)
        assert all(isinstance(result, SSRFViolation) for result in results)
        # Lookups that never got a thread must not start after their caller gave up.
        assert started == 64
        response = await asyncio.wait_for(app.test_client().arequest("GET", "/static/app.js"), 2)
        assert response.text == "ok"
        release.set()
        await asyncio.sleep(0.05)
        assert (await app.aresolve_outbound_url("https://later.example/")).url == "https://93.184.216.34/"

    try:
        asyncio.run(main())
    finally:
        release.set()


# Request parsing


@pytest.mark.parametrize("byte", [0xA0, 0x85, 0x1C, 0x1D, 0x1E, 0x1F, 0x0B, 0x0C])
def test_cookie_names_are_not_stripped_of_other_whitespace(byte: int) -> None:
    prefix = bytes([byte])
    request = _request("127.0.0.1", [(b"cookie", prefix + b"__Host-session=evil; \t__Host-session = good\t")])
    assert request.cookie_values("__Host-session") == ("good",)


@pytest.mark.parametrize("body", [b'{"text": "\\ud800"}', b'{"\\uDFFF": 1}', b'["\\udc00\\ud800"]'])
def test_json_with_unpaired_surrogates_is_rejected(body: bytes) -> None:
    app = _app()

    @app.post("/")
    async def endpoint(request: Request) -> Any:
        return await request.json()

    assert app.test_client().post("/", body=body, headers={"content-type": "application/json"}).status_code == 400


def test_json_with_paired_surrogates_is_accepted() -> None:
    app = _app()

    @app.post("/")
    async def endpoint(request: Request) -> Any:
        return await request.json()

    response = app.test_client().post("/", body=b'["\\ud83d\\ude00", "\\\\ud800"]', headers={"content-type": "application/json"})
    assert response.json() == ["\N{GRINNING FACE}", "\\ud800"]


def test_websocket_json_with_unpaired_surrogate_closes_the_connection() -> None:
    app = _app()

    @app.websocket("/")
    async def endpoint(websocket: WebSocket) -> None:
        await websocket.accept()
        await websocket.receive_json()

    with app.test_client() as client, client.websocket_connect("/") as websocket:
        websocket.send_text('"\\ud800"')
        with pytest.raises(WebSocketDisconnect) as caught:
            websocket.receive_text()
    assert caught.value.code == 1007


def test_stored_unpaired_surrogate_does_not_fail_responses_or_streams() -> None:
    app = _app()

    @app.get("/list")
    async def items() -> list[str]:
        return ["a\ud800b"]

    @app.get("/events")
    async def events() -> EventSourceResponse:
        async def source() -> AsyncGenerator[ServerSentEvent]:
            yield ServerSentEvent("a\ud800b")
            yield ServerSentEvent("next")

        return EventSourceResponse(source())

    client = app.test_client()
    assert client.get("/list").json() == ["a?b"]
    assert 'data: "next"' in client.get("/events").text


def _nested(levels: int) -> bytes:
    return b"[" * levels + b"]" * levels


@pytest.mark.parametrize("value", [b"1e999", b"-1e999", b"[1.0, 1E+400]", _nested(129), _nested(2000), b'{"a":' * 129 + b"1" + b"}" * 129])
def test_json_that_no_response_could_contain_is_rejected(value: bytes) -> None:
    app = _app()

    @app.post("/untyped")
    async def untyped(request: Request) -> Any:
        return await request.json()

    @app.post("/typed")
    async def typed(body: Annotated[_Post, Body()]) -> str:
        return "ok"

    @app.websocket("/")
    async def connect(websocket: WebSocket) -> None:
        await websocket.accept()
        await websocket.receive_json()

    with app.test_client() as client:
        for path in ("/untyped", "/typed"):
            body = b'{"text": "a", "meta": ' + value + b"}" if path == "/typed" else value
            assert client.post(path, body=body, headers={"content-type": "application/json"}).status_code == 400
        with client.websocket_connect("/") as websocket:
            websocket.send_text(value.decode())
            with pytest.raises(WebSocketDisconnect) as caught:
                websocket.receive_text()
        assert caught.value.code == 1007


@dataclass
class _Post:
    text: str
    meta: Any = None
    numbers: list[int] = field(default_factory=list)


@dataclass
class _Reply:
    text: str
    replies: list[_Reply] = field(default_factory=list)


@pytest.mark.parametrize(
    "post",
    [
        {"text": "x" * 70_000},
        {"text": "a", "numbers": [7] * 5_100},
        {"text": "a", "meta": json.loads(_nested(120))},
        {"text": "a", "meta": [0] * 400_000},
        {"text": "a", "meta": ["[" * 200, '\\"]]', {"b": 1.5}]},
    ],
    ids=["long-text", "numbers", "deep", "large", "brackets-in-text"],
)
def test_accepted_input_can_be_sent_to_other_clients(post: dict[str, Any]) -> None:
    """One client's message must not end the streams of the others, or fail responses that contain it."""
    app = _app()
    stored: list[_Post] = []

    @app.post("/posts")
    async def create(body: Annotated[_Post, Body()]) -> str:
        stored.append(body)
        return "ok"

    @app.get("/posts", response_model=list[_Post])
    async def read() -> list[_Post]:
        return stored

    async def items() -> AsyncGenerator[_Post]:
        for item in (*stored, _Post("next")):
            yield item

    async def events() -> AsyncGenerator[ServerSentEvent]:
        async for item in items():
            yield ServerSentEvent(item)

    app.add_route("/events", lambda: EventSourceResponse(events()), methods={"GET"}, name="events")
    app.add_route("/typed-events", lambda: EventSourceResponse(events(), item_model=_Post), methods={"GET"}, name="typed-events")
    app.add_route("/lines", lambda: NDJSONResponse(items()), methods={"GET"}, name="lines")
    app.add_route("/typed-lines", lambda: NDJSONResponse(items(), item_model=_Post), methods={"GET"}, name="typed-lines")

    client = app.test_client()
    assert client.post("/posts", json=post).status_code == 200
    expected = [{"text": "a", "meta": None, "numbers": [], **post}, {"text": "next", "meta": None, "numbers": []}]
    assert client.get("/posts").json() == expected[:1]
    for path in ("/events", "/typed-events"):
        assert [json.loads(line.removeprefix("data: ")) for line in client.get(path).text.split("\n\n")[:-1]] == expected
    for path in ("/lines", "/typed-lines"):
        assert [json.loads(line) for line in client.get(path).text.splitlines()] == expected


class _Color(IntEnum):
    RED = 1, "red"

    def __new__(cls, number: int, label: str) -> Self:
        member = int.__new__(cls, number)
        member._value_ = cast(Any, label)
        return member


@dataclass
class _Record(dict):
    a: int = 1
    _secret: str = "hidden"


def test_untyped_data_is_converted_like_typed_data() -> None:
    """Subclasses of plain types are not plain: they may hold private fields, or have another value."""
    record = _Record()
    record["_secret"] = "also hidden"
    for model in (Any, object, list[Any], list):
        assert _json_payload([record, _Color.RED, 1.5, None], model, None) == '[{"a":1},"red",1.5,null]'


@pytest.mark.parametrize("model", [Any, object, dict[str, Any], dict], ids=str)
def test_shared_objects_in_untyped_data_count_every_time(model: object) -> None:
    message: dict[str, Any] = {"text": "x"}
    for _ in range(40):
        message = {"reply_to": message, "quote": message}
    started = time.perf_counter()
    with pytest.raises(ResponseValidationError):
        _json_payload(message, model, None)
    assert time.perf_counter() - started < 3


@pytest.mark.parametrize("model", [Any, object, list, list[Any]], ids=str)
def test_reusing_one_object_does_not_multiply_the_memory(model: object) -> None:
    """A small request can name a stored value thousands of times. The limit must apply before the values are collected."""
    item = [0] * 4_000
    reused = [item] * 4_000
    tracemalloc.start()
    try:
        with pytest.raises(ResponseValidationError):
            _json_payload(reused, model, None)
        assert tracemalloc.get_traced_memory()[1] < 2_000_000
    finally:
        tracemalloc.stop()
    assert _json_payload([item] * 100, model, None) == json.dumps([item] * 100, separators=(",", ":"))


@pytest.mark.parametrize("shared", ["returned", "raised"])
def test_reusing_an_exception_does_not_keep_requests(shared: str) -> None:
    app = _app()
    not_found = HTTPException(404, "No such item")
    requests: list[weakref.ref[object]] = []

    class RequestData:
        pass

    @app.get("/")
    async def item() -> Any:
        data = RequestData()
        requests.append(weakref.ref(data))
        if shared == "raised":
            raise not_found
        return not_found

    client = app.test_client()
    responses = [client.get("/") for _ in range(5)]
    assert [(response.status_code, response.text) for response in responses] == [(404, "No such item")] * 5
    assert not_found.__traceback__ is None
    gc.collect()
    assert [reference() for reference in requests] == [None] * 5


@pytest.mark.parametrize("model", [Any, object, list, list[Any], Annotated[Any, "x"]], ids=str)
def test_large_untyped_data_is_checked_quickly(model: object) -> None:
    """Every subscriber of a stream does this again for each message, which can be as long as the body limit."""
    numbers = [0] * 520_000
    started = time.perf_counter()
    assert len(_json_payload(numbers, model, None)) == 1_040_001
    assert time.perf_counter() - started < 1


def test_long_reply_chains_fit_into_a_response_model() -> None:
    app = _app()
    chain = _Reply("0")
    for index in range(1, 100):
        chain = _Reply(str(index), [chain])

    @app.get("/", response_model=list[_Reply])
    async def read() -> list[_Reply]:
        return [chain]

    assert app.test_client().get("/").status_code == 200


def test_streamed_items_are_sent_in_bounded_chunks() -> None:
    async def items() -> AsyncGenerator[str]:
        yield "\N{GRINNING FACE}" * 100

    async def main() -> list[bytes]:
        response = NDJSONResponse(items(), max_chunk_bytes=64)
        return [cast(bytes, chunk) async for chunk in response.iterator]

    chunks = asyncio.run(main())
    assert max(map(len, chunks)) == 64
    assert json.loads(b"".join(chunks)) == "\N{GRINNING FACE}" * 100


def test_values_without_a_model_are_still_converted_in_streams() -> None:
    @dataclass
    class Item:
        created: date
        _secret: str = "hidden"

    async def items() -> AsyncGenerator[object]:
        yield {"item": Item(date(2026, 12, 24)), "tags": ("a", {"b"})}

    async def main() -> bytes:
        return b"".join([cast(bytes, chunk) async for chunk in NDJSONResponse(items()).iterator])

    assert json.loads(asyncio.run(main())) == {"item": {"created": "2026-12-24"}, "tags": ["a", ["b"]]}


# Values that the application fixes


def _require_role(role: str) -> str:
    if role != "viewer":
        abort(403)
    return role


async def _require_role_async(role: str) -> None:
    _require_role(role)


class _Guards:
    def check(self, role: str) -> None:
        _require_role(role)

    admin = functools.partialmethod(check, role="admin")


@functools.wraps(_require_role)
def _logged(*args: Any, **kwargs: Any) -> str:
    return _require_role(*args, **kwargs)


@functools.wraps(functools.partial(_require_role, role="admin"), updated=())
def _wrapper_around_partial(**kwargs: Any) -> str:
    return _require_role(**{"role": "admin", **kwargs})


def _publishing_wrapper(role: str = "viewer") -> str:
    return _require_role(role)


functools.update_wrapper(_publishing_wrapper, functools.partial(_require_role, role="admin"), updated=())
cast(Any, _publishing_wrapper).__signature__ = inspect.signature(functools.partial(_require_role, role="admin"))


def _viewer_by_default(role: str = "viewer") -> str:
    return _require_role(role)


def _named(function: Callable[..., Any]) -> Callable[..., Any]:
    """Give a partial the name of its function, which makes Python report the function's signature for it."""
    return functools.update_wrapper(functools.partial(function, role="admin"), function)


_signed = functools.partial(_viewer_by_default, role="admin")
cast(Any, _signed).__signature__ = inspect.signature(_viewer_by_default)


@functools.wraps(_named(_viewer_by_default), updated=())
def _publishing_the_name(role: str = "viewer") -> str:
    return _require_role(role)


cast(Any, _publishing_the_name).__signature__ = inspect.signature(_viewer_by_default)


@pytest.mark.parametrize(
    "guard",
    [
        functools.partial(_require_role, role="admin"),
        _named(_require_role),
        _named(_viewer_by_default),
        _named(functools.partial(_require_role, role="viewer")),
        _signed,
        _publishing_the_name,
        functools.partial(_require_role_async, role="admin"),
        functools.partial(functools.partial(_require_role, role="viewer"), role="admin"),
        functools.partial(_logged, role="admin"),
        _Guards().admin,
        _wrapper_around_partial,
        _publishing_wrapper,
    ],
    ids=[
        "partial",
        "named",
        "named-default",
        "named-nested",
        "signed",
        "published-name",
        "async",
        "nested",
        "wrapped-inside",
        "partialmethod",
        "wrapped-outside",
        "published",
    ],
)
def test_clients_cannot_replace_arguments_that_a_partial_fixes(guard: Callable[..., Any]) -> None:
    app = _app()
    blueprint = Blueprint("b", dependencies=[Depends(guard)])

    @app.get("/parameter")
    async def parameter(_guard: Annotated[None, Depends(guard)]) -> str:
        return "secret"

    @app.get("/route", dependencies=[Depends(guard)])
    async def route() -> str:
        return "secret"

    @app.get("/path/<role>", dependencies=[Depends(guard)])
    async def path(role: str) -> str:
        return "secret"

    @blueprint.get("/blueprint")
    async def in_blueprint() -> str:
        return "secret"

    app.register_blueprint(blueprint)
    client = app.test_client()
    for target in ("/parameter", "/route", "/blueprint", "/path/viewer"):
        assert [client.get(target + query).status_code for query in ("", "?role=viewer")] == [403, 403], target
    assert not [
        item for path, methods in app.openapi_spec()["paths"].items() if "{" not in path for item in methods["get"].get("parameters", [])
    ]


def test_partial_arguments_of_an_endpoint() -> None:
    app = _app()

    async def listing(tenant: Annotated[str, Header(alias="x-tenant")], page: int = 1, show_private: bool = False) -> dict[str, Any]:
        return {"tenant": tenant, "page": page, "show_private": show_private}

    app.add_route("/", functools.partial(listing, show_private=False), methods={"GET"}, name="public")
    app.add_route("/fixed", functools.partial(listing, tenant="a"), methods={"GET"}, name="fixed")
    app.add_route("/pages/<int:page>", functools.partial(listing, page=1), methods={"GET"}, name="pages")
    client = app.test_client()
    headers = {"x-tenant": "b"}
    assert client.get("/?show_private=true&page=3", headers=headers).json() == {"tenant": "b", "page": 3, "show_private": False}
    assert client.get("/fixed", headers=headers).json()["tenant"] == "a"
    assert client.get("/pages/4", headers=headers).json()["page"] == 4  # The route itself names this one.


def test_wrapper_with_a_parameter_of_its_own_stays_open_to_clients() -> None:
    app = _app()

    def items(limit: int = 10) -> list[int]:
        return [limit]

    def capped(limit: int = 10) -> list[int]:
        return items(limit=min(limit, 100))

    signature = inspect.signature(capped)
    functools.update_wrapper(capped, functools.partial(items, limit=10), updated=())
    cast(Any, capped).__signature__ = signature
    app.add_route("/", capped, methods={"GET"})
    assert [app.test_client().get(f"/?limit={limit}").json() for limit in (5, 500)] == [[5], [100]]


def test_dependency_override_keeps_arguments_that_a_partial_fixes() -> None:
    app = _app()

    def load(uid: str) -> str:
        return uid

    @app.get("/users/<uid>")
    async def view(uid: str, user: Annotated[str, Depends(load)]) -> list[str]:
        return [uid, user]

    with app.override_dependencies({load: functools.partial(load, uid="fixed")}):
        assert app.test_client().get("/users/7?uid=8").json() == ["7", "fixed"]


def test_partial_cannot_disable_a_guard() -> None:
    app = _app()

    async def view(user: Annotated[str, Depends(functools.partial(_require_role, role="admin"))]) -> str:
        return user

    app.add_route("/", functools.partial(view, user="nobody"), methods={"GET"})
    assert app.test_client().get("/").status_code == 403


@dataclass
class _Line:
    name: str = ""
    total: OrderedDict[str, int] | None = field(default=None, init=False)  # Unknown at runtime, like some real models.


def test_model_with_an_unknown_name_is_not_resolved_again_for_every_object() -> None:
    elapsed, outcome = _validation_cost(list[_Line], [{}] * 9_000)
    assert (elapsed < 1, outcome) == (True, "valid")


def test_unknown_charsets_are_not_looked_up() -> None:
    app = _app()

    @app.post("/")
    async def upload(request: Request) -> str:
        return (await request.form())["a"]

    def send(charset: str) -> int:
        headers = {"content-type": f"application/x-www-form-urlencoded; charset={charset}"}
        return app.test_client().post("/", body=b"a=b", headers=headers).status_code

    assert [send(name) for name in ("UTF-8", "latin-1", "Windows-1252", "utf_8")] == [200] * 4
    assert [send(name) for name in ("punycode", "no-such-charset", "x" * 5_000)] == [400] * 3
    assert "encodings.no_such_charset" not in sys.modules


@pytest.mark.parametrize(
    ("sent", "saved"), [(". . a.txt . .", "a.txt"), ("..\\..\\etc/passwd", "passwd"), ("a\x85b\x9bc", "abc"), (". " * 5_000, "")]
)
def test_upload_filenames_are_cleaned(sent: str, saved: str) -> None:
    assert _sanitize_filename(sent) == saved


# Requests and permissions that could mean two things


def test_several_authorization_headers_are_refused() -> None:
    """A proxy may have checked the first one, while Flasgo used the last."""
    app = _app()

    @app.get("/")
    @app.authorize(HasScope("admin"), backend="bearer")
    async def endpoint() -> str:
        return "secret"

    async def main() -> list[int]:
        alice, admin = (b"authorization", b"Bearer alice"), (b"authorization", b"Bearer admin")
        return [await _get(app, "/", "192.0.2.1", *headers) for headers in ((admin,), (alice, admin), (admin, admin))]

    assert asyncio.run(main()) == [200, 401, 401]


def test_authorize_without_parentheses_is_rejected() -> None:
    app = _app()

    async def endpoint() -> str:
        return "secret"

    with pytest.raises(TypeError, match=r"@app.authorize\(\) with parentheses"):
        app.authorize(cast(Any, endpoint))
    with pytest.raises(TypeError, match=r"Create one, as in IsAuthenticated\(\)"):
        app.authorize(cast(Any, IsAuthenticated))
    app.authorize(lambda request, user: True, IsAuthenticated(), HasScope("a"), functools.partial(lambda a, request, user: True, 1))


def test_terminal_control_characters_are_escaped_in_the_text_log() -> None:
    output = io.StringIO()
    app = _app()

    @app.get("/")
    async def endpoint() -> None:
        raise ValueError("a\x1b[2J\x9b1Gb\tc")

    logger = configure_logging(stream=output)
    try:
        app.test_client().get("/")
    finally:
        logger.handlers.clear()
    assert "ValueError: a\\x1b[2J\\x9b1Gb\tc" in output.getvalue()


@pytest.mark.parametrize(
    "url", ["https://user:secret@example.com:port/", "https://user:secret@[::1/", "https://user:secret@example.com:99999/"]
)
def test_malformed_outbound_urls_do_not_put_credentials_into_tracebacks(url: str) -> None:
    with pytest.raises(SSRFViolation) as caught:
        SSRFGuard(SSRFConfig(allow_userinfo=True)).resolve_url(url)
    assert "secret" not in "".join(traceback.format_exception(caught.value)).replace(url, "")


# Validation cost


def _validation_cost(annotation: object, value: object) -> tuple[float, str]:
    started = time.perf_counter()
    try:
        validate_value(annotation, value, location=("body",), budget=ValidationBudget())
    except RequestValidationError as exc:
        return time.perf_counter() - started, exc.issues[0].code
    return time.perf_counter() - started, "valid"


@pytest.mark.parametrize(
    ("annotation", "count", "make"),
    [(set[UUID], 4_000, lambda number: str(UUID(int=number))), (set[int], 9_000, lambda number: number)],
)
def test_colliding_set_items_are_rejected_quickly(annotation: object, count: int, make: Callable[[int], object]) -> None:
    modulus = (1 << 61) - 1
    elapsed, code = _validation_cost(annotation, [make((index + 1) * modulus) for index in range(count)])
    assert code == "validation_limit"
    assert elapsed < 0.4
    assert _validation_cost(annotation, [make(index % 3_000) for index in range(count)])[1] == "valid"


@dataclass
class _Both:
    left: _Both | _Either | _Leaf
    right: _Both | _Either | _Leaf


@dataclass
class _Either:
    left: _Both | _Either | _Leaf
    right: _Both | _Either | _Leaf


@dataclass
class _Leaf:
    day: date


@pytest.mark.parametrize(
    "leaf",
    [{"k" * 100_000: 1}, {f"{'k' * 60}{index}": 1 for index in range(150)}, {"day": "1" * 1_000_000}],
    ids=["long key", "many keys", "long date"],
)
def test_recursive_union_input_has_bounded_cost(leaf: dict[str, object]) -> None:
    node: dict[str, object] = leaf
    for _ in range(8):
        node = {"left": node, "right": {"day": "2026-12-23"}}
    elapsed, code = _validation_cost(_Both | _Either | _Leaf, node)
    assert code != "valid"
    assert elapsed < 0.3


def test_valid_recursive_union_input_is_accepted() -> None:
    leaf = {"day": "2026-12-23"}
    value = validate_value(_Both | _Either | _Leaf, {"left": {"left": leaf, "right": leaf}, "right": leaf}, location=("body",))
    assert value == _Both(_Both(_Leaf(date(2026, 12, 23)), _Leaf(date(2026, 12, 23))), _Leaf(date(2026, 12, 23)))


@dataclass
class _Wide:
    name: str
    day: date
    extra0: int = 0
    extra1: int = 0
    extra2: int = 0
    extra3: int = 0
    extra4: int = 0
    extra5: int = 0
    extra6: int = 0
    extra7: int = 0
    extra8: int = 0
    extra9: int = 0
    extra10: int = 0
    extra11: int = 0
    extra12: int = 0
    extra13: int = 0
    extra14: int = 0
    extra15: int = 0
    extra16: int = 0
    extra17: int = 0
    extra18: int = 0
    extra19: int = 0
    extra20: int = 0
    extra21: int = 0
    extra22: int = 0
    extra23: int = 0
    extra24: int = 0


# Authorization


def _wrap(function: Callable[..., Any]) -> Callable[..., Any]:
    @functools.wraps(function)
    async def wrapper() -> object:
        return await function()

    return wrapper


def _admin_endpoints(app: Flasgo) -> dict[str, Callable[..., Any]]:
    admin_only = app.authorize(HasScope("admin"), backend="bearer")

    class Admin:
        @admin_only
        async def method(self) -> str:
            return "secret"

        @classmethod
        @admin_only
        async def class_method(cls) -> str:
            return "secret"

        @staticmethod
        @admin_only
        async def static_method() -> str:
            return "secret"

        @admin_only
        @classmethod
        async def outer_class_method(cls) -> str:
            return "secret"

        @admin_only
        @staticmethod
        async def outer_static_method() -> str:
            return "secret"

    class Subclass(Admin):
        pass

    # ``slots=True`` replaces the class that was authorized with a copy.
    @dataclass(slots=True)
    @admin_only
    class Slotted:
        name: str = "x"

        async def __call__(self) -> str:
            return "secret"

        async def view(self) -> str:
            return "secret"

    @app.authorize(IsAuthenticated(), backend="bearer")
    @dataclass(slots=True)
    @admin_only
    class TwiceAuthorized:
        async def view(self) -> str:
            return "secret"

    class Callable_:
        @admin_only
        async def __call__(self) -> str:
            return "secret"

    @dataclass
    class Unhashable:
        name: str = "x"

        @admin_only
        async def __call__(self) -> str:
            return "secret"

    @admin_only
    class Decorated:
        async def __call__(self) -> str:
            return "secret"

        async def view(self) -> str:
            return "secret"

    @admin_only
    async def function(prefix: str = "") -> str:
        return "secret"

    async def unprotected(prefix: str = "", suffix: str = "") -> str:
        return "secret"

    async def with_owner(self: object, prefix: str = "") -> str:
        return "secret"

    class PartialMethods:
        view = functools.partialmethod(admin_only(with_owner), prefix="x")

    @admin_only
    class Page(Response):
        def __init__(self) -> None:
            super().__init__(body=b"secret")

    class SpecialPage(Page):
        pass

    # Python merges nested partials.
    authorized_partial = admin_only(functools.partial(unprotected, prefix="x"))

    return {
        "method": Admin().method,
        "class_method": Admin.class_method,
        "static_method": Admin.static_method,
        "outer_class_method": Admin.outer_class_method,
        "inherited_class_method": Subclass.outer_class_method,
        "outer_static_method": Admin.outer_static_method,
        "slotted": Slotted(),
        "slotted_view": Slotted().view,
        "twice_authorized": TwiceAuthorized().view,
        "callable": Callable_(),
        "unhashable": Unhashable(),
        "class": Decorated(),
        "class_view": Decorated().view,
        "partial": functools.partial(function, prefix="x"),
        "partial_method": functools.partial(Admin().method),
        "partial_of_partial": functools.partial(authorized_partial, suffix="y"),
        "nested_partials": functools.partial(functools.partial(authorized_partial, suffix="y"), suffix="z"),
        "partialmethod": PartialMethods().view,
        "function_of_partialmethod": functools.partial(PartialMethods.view, None),
        "page_class": Page,
        "inherited_page_class": SpecialPage,
    }


@pytest.mark.parametrize("in_blueprint", [False, True])
def test_authorize_applies_to_methods_callables_and_partials(in_blueprint: bool) -> None:
    app = _app()
    blueprint = Blueprint("admin")
    endpoints = _admin_endpoints(app)
    for name, endpoint in endpoints.items():
        (blueprint if in_blueprint else app).add_route(f"/{name}", endpoint, methods={"GET"}, name=name)
    if in_blueprint:
        app.register_blueprint(blueprint)
    client = app.test_client()
    for name in endpoints:
        statuses = [client.get(f"/{name}", headers=headers).status_code for headers in ({}, _bearer("alice"), _bearer("admin"))]
        assert statuses == [401, 403, 200], name


def test_authorize_applies_to_websocket_methods() -> None:
    app = _app()

    class Feed:
        @app.authorize(IsAuthenticated(), backend="bearer")
        async def connect(self, websocket: WebSocket) -> None:
            await websocket.accept()
            await websocket.send_text("secret")

        @app.authorize(IsAuthenticated(), backend="bearer")
        @classmethod
        async def class_method(cls, websocket: WebSocket) -> None:
            await cls().connect(websocket)

    @dataclass(slots=True)
    @app.authorize(IsAuthenticated(), backend="bearer")
    class Slotted:
        async def __call__(self, websocket: WebSocket) -> None:
            await Feed().connect(websocket)

    async def unprotected(websocket: WebSocket, topic: str, size: int) -> None:
        await Feed().connect(websocket)

    authorized_partial = app.authorize(IsAuthenticated(), backend="bearer")(functools.partial(unprotected, topic="x"))
    paths = {
        "/feed": Feed().connect,
        "/class": Feed.class_method,
        "/slotted": Slotted(),
        "/partial": functools.partial(authorized_partial, size=1),
    }
    for path, handler in paths.items():
        app.add_websocket_route(path, handler)
    with app.test_client() as client:
        for path in paths:
            with pytest.raises(WebSocketHandshakeError):
                client.websocket_connect(path).__enter__()
            with client.websocket_connect(path, headers=_bearer("alice")) as websocket:
                assert websocket.receive_text() == "secret"


@pytest.mark.parametrize(
    "decorate", [lambda app: app.authorize(IsAuthenticated()), lambda app: app.ratelimit(1, per=60)], ids=["authorize", "ratelimit"]
)
def test_policies_reject_objects_that_no_route_can_serve(decorate: Callable[[Flasgo], Callable[[Any], Any]]) -> None:
    for item in (functools.partialmethod(lambda self: "x"), property(lambda self: "x")):
        with pytest.raises(TypeError, match="Apply it below that decorator"):
            decorate(_app())(item)


def test_rate_limit_above_a_class_or_static_method_applies() -> None:
    app = _app()

    class Views:
        @app.ratelimit(1, per=60)
        @classmethod
        async def class_method(cls) -> str:
            return "ok"

        @app.ratelimit(1, per=60)
        @staticmethod
        async def static_method() -> str:
            return "ok"

    app.add_route("/class", Views.class_method, methods={"GET"}, name="class")
    app.add_route("/static", Views.static_method, methods={"GET"}, name="static")
    client = app.test_client()
    assert [client.get(path).status_code for path in ("/class", "/class", "/static", "/static")] == [200, 429, 200, 429]


@dataclass
class _UnhashableView:
    name: str = "view"

    async def __call__(self) -> str:
        return self.name


@dataclass(slots=True)
class _UnhashableViewWithoutWeakReferences:
    name: str = "view"

    async def __call__(self) -> str:
        return self.name


class _ViewWithoutWeakReferences:
    __slots__ = ()

    async def __call__(self) -> str:
        return "view"


_UNUSUAL_VIEWS = [_UnhashableView, _UnhashableViewWithoutWeakReferences, _ViewWithoutWeakReferences]


@pytest.mark.parametrize("in_blueprint", [False, True])
@pytest.mark.parametrize("view_class", _UNUSUAL_VIEWS)
def test_policies_above_a_route_reach_objects_that_cannot_be_keys(view_class: Callable[[], Any], in_blueprint: bool) -> None:
    app = _app()
    router = Blueprint("views") if in_blueprint else app
    views = {name: view_class() for name in ("authorized", "limited", "public")}
    for name, view in views.items():
        router.add_route(f"/{name}", view, methods={"GET"}, name=name)
    app.authorize(HasScope("admin"), backend="bearer")(_wrap(_wrap(views["authorized"])))
    app.ratelimit(1, per=60)(_wrap(_wrap(views["limited"])))
    if isinstance(router, Blueprint):
        app.register_blueprint(router)
    client = app.test_client()
    assert [client.get("/authorized", headers=headers).status_code for headers in ({}, _bearer("alice"), _bearer("admin"))] == [
        401,
        403,
        200,
    ]
    assert [client.get("/limited").status_code for _ in range(2)] == [200, 429]
    assert [client.get("/public").status_code for _ in range(2)] == [200, 200]


def test_views_that_cannot_be_keys_are_not_kept_alive() -> None:
    app = _app()
    view = _UnhashableView()
    app.add_route("/", view, methods={"GET"})
    reference = weakref.ref(view)
    known = len(_stand_ins)
    del app, view
    gc.collect()
    assert reference() is None
    assert len(_stand_ins) < known


def test_authorizing_a_partial_leaves_the_original_function_public() -> None:
    app = _app()

    @app.get("/public")
    async def view(name: str = "public") -> str:
        return name

    app.add_route("/private", app.authorize(backend="bearer")(functools.partial(view, name="private")), methods={"GET"}, name="private")
    client = app.test_client()
    assert client.get("/public").status_code == 200
    assert client.get("/private").status_code == 401


@pytest.mark.parametrize("wrapped", [False, True])
def test_repeated_authorize_adds_requirements(wrapped: bool) -> None:
    app = _app()

    def passthrough(function: Callable[..., Any]) -> Callable[..., Any]:
        if not wrapped:
            return function

        @functools.wraps(function)
        async def wrapper() -> object:
            return await function()

        return wrapper

    @app.get("/")
    @app.authorize(IsAuthenticated(), backend="bearer")
    @passthrough
    @app.authorize(HasScope("admin"), backend="bearer")
    async def endpoint() -> str:
        return "secret"

    client = app.test_client()
    assert [client.get("/", headers=headers).status_code for headers in ({}, _bearer("alice"), _bearer("admin"))] == [401, 403, 200]


def test_authorize_above_a_route_adds_to_the_requirements_inside_it() -> None:
    app = _app()

    @app.authorize(HasScope("admin"), backend="bearer")
    @_wrap
    @app.get("/")
    @app.authorize(IsAuthenticated(), backend="bearer")
    async def endpoint() -> str:
        return "secret"

    client = app.test_client()
    assert [client.get("/", headers=headers).status_code for headers in ({}, _bearer("alice"), _bearer("admin"))] == [401, 403, 200]


def test_authorized_wrapper_with_its_own_route_leaves_the_inner_route_alone() -> None:
    app = _app()

    @app.get("/user")
    @app.authorize(IsAuthenticated(), backend="bearer")
    async def view() -> str:
        return "ok"

    app.add_route("/admin", app.authorize(HasScope("admin"), backend="bearer")(_wrap(view)), methods={"GET"}, name="admin")
    client = app.test_client()
    assert [client.get(path, headers=_bearer("alice")).status_code for path in ("/user", "/admin")] == [200, 403]
    assert client.get("/admin", headers=_bearer("admin")).status_code == 200


@pytest.mark.parametrize("in_blueprint", [False, True])
@pytest.mark.parametrize("strict_on_call", [False, True])
def test_callable_wrapper_enforces_its_own_and_the_wrapped_rules(in_blueprint: bool, strict_on_call: bool) -> None:
    app = _app()
    strict, weak = app.authorize(HasScope("admin"), backend="bearer"), app.authorize(IsAuthenticated(), backend="bearer")

    async def view() -> str:
        return "secret"

    class Cached:
        def __init__(self, function: Callable[..., Any]) -> None:
            functools.update_wrapper(self, function)
            self.function = function

        @app.ratelimit(1, per=60)
        async def __call__(self) -> Any:
            return await self.function()

    (strict if strict_on_call else weak)(Cached.__call__)
    (weak if strict_on_call else strict)(view)
    blueprint = Blueprint("cached")
    (blueprint if in_blueprint else app).add_route("/", Cached(view), methods={"GET"}, name="view")
    if in_blueprint:
        app.register_blueprint(blueprint)

    async def main() -> list[int]:
        requests = [(b"alice", "10.0.0.1"), (b"admin", "10.0.0.2"), (b"admin", "10.0.0.2")]
        anonymous = await _get(app, "/", "10.0.0.3")
        return [anonymous, *[await _get(app, "/", client, (b"authorization", b"Bearer " + token)) for token, client in requests]]

    assert asyncio.run(main()) == [401, 403, 200, 429]


def _bare_view() -> Callable[..., Any]:
    async def view() -> str:
        return "ok"

    return view


def _statuses(app: Flasgo, path: str) -> list[int]:
    client = app.test_client()
    return [client.get(path, headers=headers).status_code for headers in ({}, _bearer("alice"), _bearer("admin"))]


def test_requirements_above_a_route_survive_another_app_serving_the_same_view() -> None:
    app, other = _app(), _app()

    @app.authorize(HasScope("admin"), backend="bearer")
    @_wrap
    @app.get("/")
    @app.authorize(IsAuthenticated(), backend="bearer")
    async def endpoint() -> str:
        return "secret"

    other.add_route("/", endpoint, methods={"GET"}, name="other")
    assert _statuses(app, "/") == [401, 403, 200]


def test_a_later_weaker_wrapper_does_not_replace_the_inherited_requirements() -> None:
    app, view = _app(), _bare_view()
    app.add_route("/view", view, methods={"GET"}, name="view")
    app.add_route("/admin", app.authorize(HasScope("admin"), backend="bearer")(_wrap(view)), methods={"GET"}, name="admin")
    unrouted = app.authorize(IsAuthenticated(), backend="bearer")(_wrap(view))
    assert _statuses(app, "/view") == [401, 403, 200]
    del unrouted


def test_blueprint_route_authorization_does_not_depend_on_order_or_mounts() -> None:
    blueprint, view = Blueprint("items"), _bare_view()
    wrapper = _wrap(view)
    first, second = _app(), _app()
    for app in (first, second):
        app.authorize(IsAuthenticated(), backend="bearer")(view)
        app.authorize(HasScope("admin"), backend="bearer")(wrapper)
    blueprint.add_route("/items", view, name="items")
    blueprint.add_route("/admin", wrapper, name="admin")
    for name, app in (("one", first), ("two", first), ("three", second)):
        parent = Blueprint(name, url_prefix=f"/{name}")
        parent.register_blueprint(blueprint)
        app.register_blueprint(parent)
        assert _statuses(app, f"/{name}/items") == [401, 200, 200]
        assert _statuses(app, f"/{name}/admin") == [401, 403, 200]


@pytest.mark.parametrize("order", ["items first", "admin first", "admin on the app"])
def test_policies_of_a_wrapper_served_elsewhere_do_not_reach_a_blueprint_route(order: str) -> None:
    app, view = _app(), _bare_view()
    app.authorize(IsAuthenticated(), backend="bearer")(view)
    wrapper = app.ratelimit(1, per=60)(app.authorize(HasScope("admin"), backend="bearer")(_wrap(view)))
    items, admin = Blueprint("items"), Blueprint("admin")
    items.add_route("/items", view, name="items")
    app.ratelimit(1, per=60)(wrapper)
    if order == "admin on the app":
        app.register_blueprint(items)
        app.add_route("/admin", wrapper, methods={"GET"}, name="admin")
    else:
        admin.add_route("/admin", wrapper, name="admin")
        for blueprint in (items, admin) if order == "items first" else (admin, items):
            app.register_blueprint(blueprint)
    client = app.test_client()
    assert [client.get("/items", headers=_bearer("alice")).status_code for _ in range(3)] == [200] * 3
    assert client.get("/admin", headers=_bearer("admin")).status_code == 200
    assert client.get("/admin", headers=_bearer("admin")).status_code == 429


def test_blueprint_route_keeps_requirements_stacked_above_it() -> None:
    app, blueprint = _app(), Blueprint("items")

    @app.authorize(HasScope("admin"), backend="bearer")
    @_wrap
    @blueprint.get("/")
    @app.authorize(IsAuthenticated(), backend="bearer")
    async def endpoint() -> str:
        return "secret"

    app.register_blueprint(blueprint)
    assert _statuses(app, "/") == [401, 403, 200]


def test_routed_wrappers_of_one_view_may_use_different_backends() -> None:
    app, blueprint, view = _app(), Blueprint("items"), _bare_view()
    app.register_auth_backend("other", bearer_token_backend(_user))
    blueprint.add_route("/view", view, name="view")
    blueprint.add_route("/a", app.authorize(HasScope("admin"), backend="bearer")(_wrap(view)), name="a")
    blueprint.add_route("/b", app.authorize(IsAuthenticated(), backend="other")(_wrap(view)), name="b")
    app.register_blueprint(blueprint)
    assert [_statuses(app, path) for path in ("/view", "/a", "/b")] == [[401, 403, 200], [401, 403, 200], [401, 200, 200]]


def test_wrapper_with_another_backend_is_refused_in_this_order_too() -> None:
    app, view = _app(), _bare_view()
    app.register_auth_backend("other", bearer_token_backend(_user))
    wrapper = app.authorize(HasScope("admin"), backend="other")(_wrap(view))
    app.add_route("/", app.authorize(IsAuthenticated(), backend="bearer")(view), methods={"GET"}, name="view")
    with pytest.raises(TypeError, match="uses the authentication backend 'bearer', so authorize\\(\\) with the backend 'other'"):
        _statuses(app, "/")
    del wrapper


def test_failed_blueprint_registration_leaves_authorization_unchanged() -> None:
    app, blueprint = _app(), Blueprint("broken")

    @app.authorize(HasScope("admin"), backend="bearer")
    @_wrap
    @app.get("/")
    @app.authorize(IsAuthenticated(), backend="bearer")
    async def endpoint() -> str:
        return "secret"

    blueprint.add_route("/alias", endpoint, name="alias")
    blueprint.add_route("/", _bare_view(), name="duplicate")
    with pytest.raises(ValueError, match="conflicts"):
        app.register_blueprint(blueprint)
    assert _statuses(app, "/") == [401, 403, 200]


def test_endpoint_with_conflicting_backends_gets_no_route() -> None:
    app, view = _app(), _bare_view()

    class Cached:
        def __init__(self, function: Callable[..., Any]) -> None:
            functools.update_wrapper(self, function)
            self.function = function

        @app.authorize(backend="other")
        async def __call__(self) -> Any:
            return await self.function()

    app.authorize(backend="bearer")(view)
    with pytest.raises(ValueError, match="cannot combine"):
        app.add_route("/", Cached(view), methods={"GET"}, name="view")
    assert app.test_client().get("/").status_code == 404


def test_repeated_authorize_rejects_a_different_backend() -> None:
    app = _app()

    @app.authorize(backend="bearer")
    async def endpoint() -> str:
        return "secret"

    with pytest.raises(ValueError, match="cannot combine the auth backends 'bearer', 'other'"):
        app.authorize(backend="other")(endpoint)


# Security-failure throttle


@pytest.mark.parametrize("site", ["cross-site", "same-site"])
@pytest.mark.parametrize("path", ["/account", "/metrics"])
def test_other_sites_cannot_lock_a_visitor_out(path: str, site: str) -> None:
    app = _app(SECURITY_FAILURE_RATE_LIMIT=5, METRICS_ENABLED=True, METRICS_BEARER_TOKEN=_METRICS_TOKEN)

    @app.get("/account")
    @app.authorize(backend="bearer")
    async def account() -> str:
        return "ok"

    client = app.test_client()
    statuses = [client.get(path, headers={"sec-fetch-site": site}).status_code for _ in range(8)]
    assert statuses == [401] * 3 + [429] * 5
    for own in ({}, {"sec-fetch-site": "none"}, {"sec-fetch-site": "same-origin"}):
        assert client.get("/account", headers=_bearer("alice", **own)).status_code == 200


def test_claiming_to_come_from_elsewhere_adds_few_guesses() -> None:
    app = _app(SECURITY_FAILURE_RATE_LIMIT=6)
    tested: list[str] = []

    def validate(token: str) -> None:
        tested.append(token)

    app.register_auth_backend("counted", bearer_token_backend(validate))

    @app.get("/")
    @app.authorize(backend="counted")
    async def endpoint() -> str:
        return "ok"

    client = app.test_client()
    forged = [
        {},
        {"sec-fetch-site": "cross-site"},
        {"sec-fetch-site": "cross-site", "sec-fetch-dest": "document"},
        {"sec-fetch-site": "same-site"},
        {"sec-fetch-site": "none"},
        {"sec-fetch-site": "unknown", "origin": "https://front.example"},
        {"sec-fetch-site": "cross-site", "origin": "https://front.example"},
    ]
    for headers in forged:
        for index in range(20):
            client.get("/", headers=_bearer(f"guess-{index}", **headers))
    assert len(tested) == 6 + 3 + 3


@pytest.mark.parametrize("site", ["cross-site", "same-site"])
def test_other_sites_cannot_lock_a_visitor_out_of_links_from_elsewhere(site: str) -> None:
    app = _app(SECURITY_FAILURE_RATE_LIMIT=5, METRICS_ENABLED=True, METRICS_BEARER_TOKEN=_METRICS_TOKEN)
    app.register_auth_backend(
        "own-cookie", lambda request: User(id="a", is_authenticated=True) if request.cookies.get("sid") == "x" else None
    )

    @app.get("/login")
    async def login() -> str:
        session["user"] = "alice"
        return "ok"

    @app.get("/account")
    @app.authorize(lambda request, user: "user" in session)
    async def account() -> str:
        return "ok"

    @app.get("/own")
    @app.authorize(backend="own-cookie")
    async def own() -> str:
        return "ok"

    image = {"sec-fetch-site": site, "sec-fetch-dest": "image"}
    link = {"sec-fetch-site": site, "sec-fetch-dest": "document"}
    visitor = app.test_client()
    for path in ("/account", "/own", "/metrics"):
        assert app.test_client().get(path, headers=image).status_code in {401, 403, 429}
        for _ in range(8):
            app.test_client().get(path, headers=image)
    assert visitor.get("/login").status_code == 200
    assert visitor.get("/account", headers=link).status_code == 200
    assert visitor.get("/account", headers=_bearer("alice", **{"sec-fetch-site": site})).status_code == 200
    assert app.test_client().get("/own", headers={**link, "cookie": "sid=x"}).status_code == 200


@pytest.mark.parametrize("headers", [{"cookie": "sid=wrong"}, {"cookie": "sid=wrong", "sec-fetch-dest": "document"}, {}])
@pytest.mark.parametrize("site", ["cross-site", "same-site"])
def test_every_kind_of_failure_from_elsewhere_is_limited(headers: dict[str, str], site: str) -> None:
    app = _app(SECURITY_FAILURE_RATE_LIMIT=5)

    @app.get("/")
    @app.authorize(IsAuthenticated())
    async def endpoint() -> str:
        return "ok"

    client = app.test_client()
    assert [client.get("/", headers={"sec-fetch-site": site, **headers}).status_code for _ in range(7)] == [401] * 3 + [429] * 4


_LINK = {"sec-fetch-site": "cross-site", "sec-fetch-dest": "document"}


def _site_with_sessions(**settings: Any) -> Flasgo:
    app = _app(**{"SECURITY_FAILURE_RATE_LIMIT": 6, "METRICS_ENABLED": True, "METRICS_BEARER_TOKEN": _METRICS_TOKEN, **settings})

    @app.get("/login/<name>")
    async def login(name: str) -> str:
        session["user"] = name
        return "ok"

    def signed_in(request: Request) -> User | None:
        name = session.get("user")
        return User(id=name, is_authenticated=True) if name else None

    app.register_auth_backend("session", signed_in)

    @app.get("/account")
    @app.authorize(backend="session")
    async def account() -> str:
        return "ok"

    @app.get("/admin/<page>")
    @app.authorize(lambda request, user: user.id == "root", backend="session")
    async def admin(page: str) -> str:
        return "ok"

    return app


@pytest.mark.parametrize("site", ["cross-site", "same-site"])
def test_pages_that_deny_a_signed_in_visitor_do_not_block_other_links(site: str) -> None:
    """Another website can start such a navigation in the background and cancel it."""
    app = _site_with_sessions()
    link = {**_LINK, "sec-fetch-site": site}
    visitor, administrator = app.test_client(), app.test_client()
    visitor.get("/login/alice")
    administrator.get("/login/root")
    # The limit applies to the route, not to each address.
    assert [visitor.get(f"/admin/{index}", headers=link).status_code for index in range(5)] == [403] * 3 + [429] * 2
    for _ in range(5):
        visitor.get("/metrics", headers=link)
    assert visitor.get("/account", headers=link).status_code == 200
    assert administrator.get("/admin/1", headers=link).status_code == 200
    assert visitor.get("/account").status_code == 200


def test_denied_requests_of_the_site_itself_count_as_before() -> None:
    app = _site_with_sessions()
    visitor = app.test_client()
    visitor.get("/login/alice")
    assert [visitor.get("/admin/1").status_code for _ in range(7)] == [403] * 6 + [429]
    assert visitor.get("/account").status_code == 429


def test_parallel_denials_from_elsewhere_are_limited() -> None:
    """A permission may check a second secret, so parallel requests must not all pass the check of the limit."""
    app = _app(SECURITY_FAILURE_RATE_LIMIT=6)
    checked: list[str] = []

    async def pin(request: Request, user: User) -> bool:
        checked.append(request.headers["x-pin"])
        await asyncio.sleep(0.01)
        return False

    app.add_route("/", app.authorize(pin, backend="bearer")(lambda: "ok"), methods={"GET"})

    async def main() -> list[int]:
        headers = ((b"authorization", b"Bearer alice"), (b"sec-fetch-site", b"cross-site"))
        return await asyncio.gather(*[_get(app, "/", "192.0.2.1", *headers, (b"x-pin", b"%d" % index)) for index in range(20)])

    assert sorted(asyncio.run(main())) == [403] * 3 + [429] * 17
    assert len(checked) == 3


def test_the_csrf_cookie_does_not_count_as_a_credential() -> None:
    """Every visitor has it, so a page could use up the limit for a visitor who returns from an external login."""
    app = _site_with_sessions(CSRF_ENABLED=True)
    visitor = app.test_client()
    visitor.get("/nowhere")
    assert app.security.csrf_cookie_name in visitor.cookies
    for _ in range(5):
        visitor.get("/account", headers=_LINK)
    assert visitor.get("/account", headers=_LINK).status_code == 429
    visitor.get("/login/alice")
    assert visitor.get("/account", headers=_LINK).status_code == 200


@pytest.mark.parametrize("site", ["cross-site", "same-site"])
def test_other_sites_cannot_block_a_front_end_that_the_app_lists(site: str) -> None:
    app = _app(SECURITY_FAILURE_RATE_LIMIT=6, WEBSOCKET_ALLOWED_ORIGINS={"https://front.example"})
    app.register_auth_backend("cookie", lambda request: User(id="a", is_authenticated=True) if request.cookies.get("sid") == "x" else None)

    @app.get("/data", cors=CORSConfig(allow_origins={"https://front.example"}, allow_credentials=True))
    @app.authorize(backend="cookie")
    async def data() -> str:
        return "ok"

    @app.websocket("/feed")
    @app.authorize(backend="cookie")
    async def feed(websocket: WebSocket) -> None:
        await websocket.accept()
        await websocket.send_text("ok")

    front_end = {"sec-fetch-site": site, "sec-fetch-dest": "empty", "origin": "https://front.example"}
    client = app.test_client()
    for headers in ({**front_end, "origin": "https://evil.example"}, {**front_end, "sec-fetch-dest": "document", "cookie": "sid=y"}):
        hostile = {**headers, "origin": "https://evil.example"}
        assert [client.get("/data", headers=hostile).status_code for _ in range(5)][-1] == 429
    signed_in = {**front_end, "cookie": "sid=x"}
    assert client.get("/data", headers=signed_in).status_code == 200
    with client, client.websocket_connect("/feed", headers={**signed_in, "sec-fetch-dest": "websocket"}) as websocket:
        assert websocket.receive_text() == "ok"
    # A client can forge the origin, so these count toward the limit for the site's own requests.
    assert [client.get("/data", headers=front_end).status_code for _ in range(7)] == [401] * 6 + [429]
    assert client.get("/data").status_code == 429


def test_scoped_failures_of_one_network_do_not_shut_others_out() -> None:
    throttle = _throttle(max_clients=2)
    for index in range(50):
        throttle.register("192.0.2.1", f" 'user-{index}' /admin")
    assert throttle.is_limited("192.0.2.7", " 'user' /admin")
    assert not throttle.is_limited("198.51.100.1", " 'user' /admin")


def test_withholding_the_body_does_not_hide_failed_logins() -> None:
    """The permission times out because of the client, so a wrong credential must count and the right one must not show."""
    app = _app(SECURITY_FAILURE_RATE_LIMIT=5, REQUEST_READ_TIMEOUT_SECONDS=0.01)

    async def may_edit(request: Request, user: User) -> bool:
        await request.json()
        return user.is_authenticated

    app.add_route("/", app.authorize(may_edit, backend="bearer")(lambda: "ok"), methods={"POST"})

    async def guess(token: str) -> int:
        statuses: list[int] = []

        async def receive() -> dict[str, Any]:
            await asyncio.Event().wait()
            raise AssertionError

        async def send(message: dict[str, Any]) -> None:
            if message["type"] == "http.response.start":
                statuses.append(message["status"])

        headers = [(b"host", b"localhost"), (b"authorization", b"Bearer " + token.encode())]
        await app(
            {"type": "http", "method": "POST", "path": "/", "query_string": b"", "headers": headers, "client": ("192.0.2.1", 1)},
            receive,
            send,
        )
        return statuses[0]

    async def main() -> list[int]:
        return [await guess(f"wrong-{index}") for index in range(5)] + [await guess("alice")]

    assert asyncio.run(main()) == [401] * 5 + [429]


def _throttle(max_clients: int, limit: int = 3) -> SecurityFailureThrottle:
    return SecurityFailureThrottle(SecurityConfig(secret_key="x" * 40, security_failure_rate_limit=limit), max_clients=max_clients)


def test_throttle_counts_an_ipv6_network_as_one_client() -> None:
    throttle = _throttle(100)
    for index in range(3):
        throttle.register(f"2001:db8:0:1::{index:x}")
    assert throttle.is_limited("2001:db8:0:1:ffff::1")
    assert not throttle.is_limited("2001:db8:0:2::1")


def test_full_throttle_still_limits_new_clients_without_locking_everyone_out() -> None:
    throttle = _throttle(4)
    for index in range(4):
        throttle.register(f"2001:db8:0:{index:x}::1")
    for index in range(3):
        throttle.register(f"2001:db8:0:{index + 100:x}::1")
    assert throttle.is_limited("2001:db8:0:ffff::1")  # The same /48 filled the table.
    assert not throttle.is_limited("198.51.100.7")
    for _ in range(3):
        throttle.register("198.51.100.7")
    assert throttle.is_limited("198.51.100.7")


def test_throttle_fails_closed_when_both_tables_are_full() -> None:
    throttle = _throttle(2)
    for index in range(4):
        throttle.register(f"10.0.{index}.1")
    assert throttle.is_limited("10.9.9.9")
    assert throttle.register("10.9.9.9") is True


@pytest.mark.parametrize(
    ("address", "key", "network"),
    [
        ("192.0.2.7", "192.0.2.7", "192.0.2.0/24"),
        ("::ffff:192.0.2.7", "192.0.2.7", "192.0.2.0/24"),
        ("64:ff9b::192.0.2.7", "192.0.2.7", "192.0.2.0/24"),
        ("2001:db8:1:2:3::4", "2001:db8:1:2::/64", "2001:db8:1::/48"),
        ("testclient", "testclient", None),
    ],
)
def test_client_keys(address: str, key: str, network: str | None) -> None:
    assert client_key(address) == key
    assert wider_client_key(key) == network


def test_link_local_clients_are_counted_separately() -> None:
    assert client_key("fe80::1%eth0") != client_key("fe80::2%eth0")


def test_waiting_attempts_resume_when_the_window_ends() -> None:
    throttle = SecurityFailureThrottle(
        SecurityConfig(secret_key="x" * 40, security_failure_rate_limit=2, security_failure_window_seconds=1)
    )

    async def attempt() -> None:
        async with throttle.attempt("client"):
            pass

    async def hang() -> None:
        async with throttle.attempt("client"):
            await asyncio.sleep(60)

    async def main() -> float:
        throttle.register("client")
        hung = asyncio.create_task(hang())
        await asyncio.sleep(0.01)
        started = time.perf_counter()
        await asyncio.wait_for(asyncio.gather(*(attempt() for _ in range(3))), 5)
        hung.cancel()
        return time.perf_counter() - started

    assert 0.5 < asyncio.run(main()) < 2


def test_backend_may_call_another_protected_route_on_its_last_attempt() -> None:
    app = _app(SECURITY_FAILURE_RATE_LIMIT=1)

    @app.get("/inner")
    @app.authorize(backend="bearer")
    async def inner() -> str:
        return "ok"

    async def allowed_inside(request: Request, user: User) -> bool:
        return (await app.test_client().arequest("GET", "/inner", headers=_bearer("alice"))).status_code == 200

    @app.get("/outer")
    @app.authorize(allowed_inside, backend="bearer")
    async def outer() -> str:
        return "ok"

    async def main() -> int:
        return (await asyncio.wait_for(app.test_client().arequest("GET", "/outer", headers=_bearer("alice")), 5)).status_code

    assert asyncio.run(main()) == 200


def test_a_task_started_by_a_finished_attempt_gets_no_exemption() -> None:
    throttle = _throttle(100, limit=1)
    entered: list[str] = []

    async def later(name: str, go: asyncio.Event) -> None:
        await go.wait()
        async with throttle.attempt("client"):
            entered.append(name)
            await asyncio.sleep(0.05)

    async def main() -> None:
        go = asyncio.Event()
        async with throttle.attempt("client"):
            tasks = [asyncio.create_task(later(name, go)) for name in ("first", "second")]
            await asyncio.sleep(0)
        go.set()
        await asyncio.sleep(0.02)
        assert entered == ["first"]
        await asyncio.gather(*tasks)

    asyncio.run(main())
    assert entered == ["first", "second"]


def test_a_network_is_released_when_its_window_ends_despite_an_unfinished_attempt(monkeypatch: pytest.MonkeyPatch) -> None:
    now = 0.0
    throttle = _throttle(1)
    throttle.register("192.0.2.1")
    monkeypatch.setattr("flasgo.security.time.monotonic", lambda: now)
    throttle._clients["192.0.2.1"] = (1_000.0, 1)  # Keeps the table full.

    async def main() -> None:
        nonlocal now
        async with throttle.attempt("198.51.100.1"):
            for _ in range(3):
                throttle.register("198.51.100.1")
            assert throttle.is_limited("198.51.100.1")
            now = 61.0
            assert not throttle.is_limited("198.51.100.1")

    asyncio.run(main())


def test_table_filling_up_does_not_split_or_stall_a_client_with_attempts() -> None:
    throttle = _throttle(2, limit=3)
    tested = 0

    async def guess(valid: bool, index: int = 0) -> None:
        nonlocal tested
        async with throttle.attempt("192.0.2.1"):
            if not throttle.is_limited("192.0.2.1"):
                tested += 1
                await asyncio.sleep(0.02 + index * 0.005)
                if not valid:
                    throttle.register("192.0.2.1")

    async def main() -> None:
        valid = [asyncio.create_task(guess(True)) for _ in range(9)]
        await asyncio.sleep(0.01)
        for index in range(2):
            throttle.register(f"198.51.{index}.1")
        await asyncio.wait_for(asyncio.gather(*valid), 5)
        throttle._clients.clear()
        invalid = [asyncio.create_task(guess(False, index)) for index in range(9)]
        await asyncio.sleep(0.01)
        for index in range(2):
            throttle.register(f"198.51.{index}.1")
        await asyncio.wait_for(asyncio.gather(*invalid), 5)

    asyncio.run(main())
    assert tested == 9 + 3
    assert not throttle._places


def test_parallel_attempts_are_held_back_by_network_when_the_table_is_full() -> None:
    throttle = _throttle(1, limit=3)
    throttle.register("192.0.2.1")
    tested = 0

    async def guess(client: str) -> None:
        nonlocal tested
        async with throttle.attempt(client):
            if not throttle.is_limited(client):
                tested += 1
                await asyncio.sleep(0.001)
                throttle.register(client)

    async def main() -> None:
        await asyncio.gather(*(guess(f"2001:db8:0:{index:x}::1") for index in range(50)))

    asyncio.run(main())
    assert tested == 3


def test_parallel_attempts_cannot_overfill_the_failure_tables() -> None:
    throttle = _throttle(2)
    rejected: list[str] = []

    async def fail(client: str, go: asyncio.Event) -> None:
        async with throttle.attempt(client):
            if throttle.is_limited(client):
                rejected.append(client)
                return
            await go.wait()
            throttle.register(client)

    async def main() -> None:
        go = asyncio.Event()
        tasks = [asyncio.create_task(fail(f"10.0.{index}.1", go)) for index in range(10)]
        await asyncio.sleep(0.01)
        go.set()
        await asyncio.gather(*tasks)

    asyncio.run(main())
    assert (len(throttle._clients), len(throttle._networks)) == (2, 2)
    assert rejected == [f"10.0.{index}.1" for index in range(4, 10)]
    assert not throttle._held


def test_successful_attempts_leave_room_for_other_clients() -> None:
    throttle = _throttle(2)

    async def main() -> None:
        for index in range(10):
            async with throttle.attempt(f"10.0.{index}.1"), throttle.attempt(f"10.0.{index}.1"):
                assert not throttle.is_limited(f"10.0.{index}.1")

    asyncio.run(main())
    assert not throttle._clients
    assert not throttle._networks
    assert not throttle._held


def test_an_attempt_keeps_its_place_after_the_window_ends(monkeypatch: pytest.MonkeyPatch) -> None:
    now = 0.0
    throttle = _throttle(1)
    monkeypatch.setattr("flasgo.security.time.monotonic", lambda: now)

    async def main() -> None:
        nonlocal now
        async with throttle.attempt("192.0.2.1"):
            now = 61.0
            throttle.register("198.51.100.1")
            assert list(throttle._clients) == ["192.0.2.1"]

    asyncio.run(main())
    assert not throttle._clients


def test_a_slow_attempt_does_not_shorten_the_window_of_its_failure(monkeypatch: pytest.MonkeyPatch) -> None:
    now = 1.0
    throttle = _throttle(3, limit=1)
    monkeypatch.setattr("flasgo.security.time.monotonic", lambda: now)

    async def main() -> None:
        nonlocal now
        async with throttle.attempt("192.0.2.1"):
            now = 10.0
            throttle.register("198.51.100.1")
            now = 30.0
            throttle.register("192.0.2.1")

    asyncio.run(main())
    now = 75.0
    assert throttle.is_limited("192.0.2.1")
    assert not throttle.is_limited("198.51.100.1")
    assert list(throttle._clients) == ["192.0.2.1"]  # The entry that expired first does not wait for the other one.


@pytest.mark.parametrize("window", [60, 0.02])
def test_abandoned_waits_are_not_kept(window: float) -> None:
    """Waits end early when the client leaves, or start again whenever the window ends."""
    config = SecurityConfig(secret_key="x" * 40, security_failure_rate_limit=1)
    config.security_failure_window_seconds = window  # ty: ignore[invalid-assignment]
    throttle = SecurityFailureThrottle(config)
    entered: list[str] = []

    async def attempt(name: str, go: asyncio.Event) -> None:
        async with throttle.attempt("client"):
            entered.append(name)
            await go.wait()

    async def main() -> None:
        go = asyncio.Event()
        holder = asyncio.create_task(attempt("holder", go))
        await asyncio.sleep(0)
        leaving = [asyncio.create_task(attempt("leaving", asyncio.Event())) for _ in range(20)]
        staying = asyncio.create_task(attempt("staying", go))
        await asyncio.sleep(0.001 if window == 60 else 0.05)
        assert not any(waiter.cancelled() for waiting in throttle._waiting.values() for waiter in waiting)
        for task in leaving:
            task.cancel()
        await asyncio.gather(*leaving, return_exceptions=True)
        assert sum(map(len, throttle._waiting.values())) <= 1
        go.set()
        await asyncio.wait_for(asyncio.gather(holder, staying), 5)

    asyncio.run(main())
    assert {"holder", "staying"} <= set(entered)
    assert not throttle._waiting


# Rate limiting


def test_one_ipv6_network_cannot_fill_the_rate_limit_table() -> None:
    app = Flasgo(rate_limiter=RateLimiter(max_keys=5))

    @app.get("/search")
    @app.ratelimit(100, per=3600)
    async def search() -> str:
        return "ok"

    async def main() -> list[int]:
        for index in range(20):
            await _get(app, "/search", f"2001:db8:0:1::{index:x}")
        return [await _get(app, "/search", "198.51.100.7")]

    assert asyncio.run(main()) == [200]


def test_one_large_network_cannot_shut_new_clients_out_of_a_route() -> None:
    app = Flasgo(rate_limiter=RateLimiter(max_keys=5))

    @app.get("/login")
    @app.ratelimit(2, per=60)
    async def login() -> str:
        return "ok"

    @app.get("/user")
    @app.ratelimit(2, per=60, scope="user", key_func=lambda request: request.headers.get("x-user"))
    async def user() -> str:
        return "ok"

    async def main() -> None:
        # One /48 fills the table and then uses up the quota it shares.
        assert [await _get(app, "/login", f"2001:db8:0:{index:x}::1") for index in range(9)] == [200] * 7 + [429] * 2
        assert [await _get(app, "/login", "198.51.100.7") for _ in range(3)] == [200, 200, 429]
        assert await _get(app, "/login", "2001:db8:0:1::1") == 200  # Keeps its own bucket.
        # Identities from a key function have no network, even if they look like an address.
        assert [await _get(app, "/user", "192.0.2.1", (b"x-user", b"10.0.0.%d" % index)) for index in range(7)] == [200] * 5 + [429] * 2
        assert await _get(app, "/user", "192.0.2.1") == 200

    asyncio.run(main())


def test_room_for_a_new_bucket_does_not_give_a_client_a_second_quota(monkeypatch: pytest.MonkeyPatch) -> None:
    now = 0.0
    monkeypatch.setattr("flasgo.ratelimit.time.monotonic", lambda: now)
    limiter = RateLimiter(max_keys=1)
    short, login = RateLimitRule(5, 10, scope="login"), RateLimitRule(3, 60, scope="login")

    async def check(client: str, rule: RateLimitRule = login) -> tuple[bool, int, int]:
        decision = await limiter.check(rule, _request(client), endpoint_id="unused")
        return decision.allowed, decision.remaining, decision.reset_after

    async def main() -> None:
        nonlocal now
        await check("192.0.2.1", short)  # Fills the table for ten seconds.
        now = 5.0
        assert await check("198.51.100.7") == (True, 2, 60)
        now = 9.0
        assert await check("198.51.100.7") == (True, 1, 56)
        now = 11.0
        assert await check("198.51.100.7") == (True, 0, 54)  # Has its own bucket now.
        assert await check("198.51.100.7") == (False, 0, 54)
        now = 66.0
        assert await check("198.51.100.7") == (True, 0, 3)
        now = 70.0
        assert await check("198.51.100.7") == (True, 0, 1)

    asyncio.run(main())


def test_neighbours_cannot_use_up_the_quota_of_a_client_with_its_own_bucket(monkeypatch: pytest.MonkeyPatch) -> None:
    now = 0.0
    monkeypatch.setattr("flasgo.ratelimit.time.monotonic", lambda: now)
    limiter = RateLimiter(max_keys=1)

    async def check(client: str, scope: str = "login") -> tuple[bool, int]:
        decision = await limiter.check(RateLimitRule(3, 60, scope=scope), _request(client), endpoint_id="unused")
        return decision.allowed, decision.remaining

    async def main() -> None:
        nonlocal now
        assert await check("198.51.100.1") == (True, 2)
        # At the same moment, and later: the scope is full, so the network of both is counted.
        assert await check("198.51.100.2") == (True, 2)
        now = 20.0
        assert await check("198.51.100.1") == (True, 1)
        now = 61.0
        assert [await check("198.51.100.3") for _ in range(3)] == [(True, 2), (True, 1), (True, 0)]
        assert await check("198.51.100.1") == (True, 1)
        now = 81.0  # Of its own requests, only the one at 61 seconds is left.
        assert await check("198.51.100.1") == (True, 1)

        # This client takes over what its network used before, but nothing from after that.
        now = 200.0
        await limiter.check(RateLimitRule(3, 10, scope="short"), _request("192.0.2.1"), endpoint_id="unused")
        now = 205.0
        assert await check("203.0.113.1", "short") == (True, 2)
        now = 211.0
        assert await check("203.0.113.1", "short") == (True, 1)
        assert [await check("203.0.113.2", "short") for _ in range(2)] == [(True, 1), (True, 0)]
        assert await check("203.0.113.1", "short") == (True, 0)

    asyncio.run(main())


def test_neighbours_cannot_push_out_requests_that_still_count_for_a_client(monkeypatch: pytest.MonkeyPatch) -> None:
    now = 0.0
    monkeypatch.setattr("flasgo.ratelimit.time.monotonic", lambda: now)
    limiter = RateLimiter(max_keys=1)
    login, search = RateLimitRule(3, 60, scope="api"), RateLimitRule(3, 5, scope="api")

    async def check(second: float, client: str, rule: RateLimitRule = login) -> tuple[bool, int]:
        nonlocal now
        now = second
        request = _request(client)
        request.scope[SHARED_SCOPES_KEY] = {"api": SharedScope(60, 3)}
        decision = await limiter.check(rule, request, endpoint_id="unused")
        return decision.allowed, decision.remaining

    async def main() -> None:
        await check(0, "192.0.2.1")  # Fills the scope for a minute.
        assert [await check(second, "198.51.100.1") for second in (55, 56)] == [(True, 2), (True, 1)]
        assert await check(61, "198.51.100.1") == (True, 0)  # Has its own bucket now.
        assert [await check(62, "198.51.100.2", search) for _ in range(4)] == [(True, 2), (True, 1), (True, 0), (False, 0)]
        assert await check(63, "198.51.100.1") == (False, 0)
        # Besides those that it handed over, the network keeps no more than its quota.
        for second in range(68, 110, 6):
            assert [await check(second, "198.51.100.2", search) for _ in range(3)] == [(True, 2), (True, 1), (True, 0)]
            assert sorted(len(times) for times in limiter._buckets.values()) == [1, 5]
        assert await check(115.5, "198.51.100.1") == (True, 0)
        # Once those have expired, it keeps no more than its quota.
        for second in range(120, 180, 6):
            assert [await check(second, "198.51.100.2", search) for _ in range(3)] == [(True, 2), (True, 1), (True, 0)]
        assert {len(times) for times in limiter._buckets.values()} <= {1, 2, 3}

    asyncio.run(main())


def test_a_neighbour_does_not_count_for_a_client_even_if_the_clock_has_not_moved(monkeypatch: pytest.MonkeyPatch) -> None:
    now = 0.0
    monkeypatch.setattr("flasgo.ratelimit.time.monotonic", lambda: now)
    limiter = RateLimiter(max_keys=1)
    login, short = RateLimitRule(3, 60, scope="login"), RateLimitRule(3, 10, scope="login")

    async def check(client: str, rule: RateLimitRule = login) -> tuple[bool, int]:
        decision = await limiter.check(rule, _request(client), endpoint_id="unused")
        return decision.allowed, decision.remaining

    async def main() -> None:
        nonlocal now
        await check("192.0.2.1", short)
        now = 9.0
        assert await check("198.51.100.1") == (True, 2)
        limiter._remove_bucket(("login", "192.0.2.1"))  # There is room now.
        assert await check("198.51.100.1") == (True, 1)
        assert [await check("198.51.100.2") for _ in range(2)] == [(True, 1), (True, 0)]
        assert await check("198.51.100.1") == (True, 0)
        assert await check("198.51.100.1") == (False, 0)

    asyncio.run(main())


def test_clients_of_a_network_get_quotas_of_their_own_again(monkeypatch: pytest.MonkeyPatch) -> None:
    """Requests that keep arriving after a scope was full must not keep a network on one shared quota."""
    now = 0.0
    monkeypatch.setattr("flasgo.ratelimit.time.monotonic", lambda: now)
    limiter = RateLimiter(max_keys=3)
    rule = RateLimitRule(2, 60, scope="login")

    async def allowed(client: str) -> bool:
        return (await limiter.check(rule, _request(client), endpoint_id="unused")).allowed

    async def main() -> None:
        nonlocal now
        for index in range(3):
            assert await allowed(f"192.0.{index}.1")
        now = 30.0
        assert [await allowed(f"198.51.100.{index}") for index in range(3)] == [True, True, False]
        now = 61.0
        assert [await allowed(f"198.51.100.{index}") for index in range(3)] == [False] * 3
        now = 91.0
        assert [await allowed(f"198.51.100.{index}") for index in range(3)] == [True] * 3
        assert [await allowed(f"198.51.100.{index}") for index in range(3)] == [True] * 3
        assert not limiter._scope_sizes["login" + ratelimit_module._NETWORKS]

    asyncio.run(main())


def test_room_for_a_new_entry_does_not_allow_a_client_twice_the_failures(monkeypatch: pytest.MonkeyPatch) -> None:
    now = 1.0
    monkeypatch.setattr("flasgo.security.time.monotonic", lambda: now)
    throttle = _throttle(max_clients=1)
    throttle.register("192.0.2.1")
    now = 50.0
    for _ in range(3):
        throttle.register("198.51.100.7")
    now = 62.0  # The first client's window has ended.
    assert throttle.is_limited("198.51.100.7")
    assert not throttle.is_limited("203.0.113.1")
    now = 111.0
    assert not throttle.is_limited("198.51.100.7")
    throttle.register("198.51.100.7")
    assert list(throttle._clients) == ["198.51.100.7"]
    assert not throttle._networks


def test_an_unfinished_attempt_does_not_keep_its_neighbours_on_a_shared_entry(monkeypatch: pytest.MonkeyPatch) -> None:
    now = 1.0
    monkeypatch.setattr("flasgo.security.time.monotonic", lambda: now)
    throttle = _throttle(max_clients=1)
    throttle.register("192.0.2.1")

    async def main() -> None:
        nonlocal now
        async with throttle.attempt("198.51.100.1"):  # Counted by network, without a failure.
            now = 62.0
            throttle.register("198.51.100.2")
            assert list(throttle._clients) == ["198.51.100.2"]

    asyncio.run(main())


def test_filling_one_scope_does_not_block_another() -> None:
    app = Flasgo(rate_limiter=RateLimiter(max_keys=5))

    @app.get("/search")
    @app.ratelimit(100, per=3600)
    async def search() -> str:
        return "ok"

    @app.get("/login")
    @app.ratelimit(100, per=60)
    async def login() -> str:
        return "ok"

    async def main() -> tuple[list[int], int]:
        searches = [await _get(app, "/search", f"10.0.{index}.1") for index in range(12)]
        return searches, await _get(app, "/login", "198.51.100.7")

    assert asyncio.run(main()) == ([200] * 10 + [429] * 2, 200)  # Five clients, then five networks.


def test_rate_limiter_frees_capacity_of_expired_buckets_per_scope(monkeypatch: pytest.MonkeyPatch) -> None:
    now = 0.0
    monkeypatch.setattr("flasgo.ratelimit.time.monotonic", lambda: now)
    limiter = RateLimiter(max_keys=2)
    short, long = RateLimitRule(5, 10, scope="short"), RateLimitRule(5, 1000, scope="long")

    async def check(rule: RateLimitRule, client: str) -> tuple[bool, int]:
        decision = await limiter.check(rule, _request(client), endpoint_id="unused")
        return decision.allowed, decision.retry_after

    async def main() -> None:
        nonlocal now
        for rule in (short, long):
            for client in ("10.0.0.1", "10.0.0.2"):
                assert (await check(rule, client))[0]
        # Not addresses, so they cannot be counted by their network instead.
        assert await check(short, "peer") == (False, 10)
        assert await check(long, "peer") == (False, 1000)
        now = 11.0
        assert (await check(short, "peer"))[0]
        assert await check(long, "peer") == (False, 989)

    asyncio.run(main())


def test_rate_limit_applies_in_every_decorator_order_and_to_callables() -> None:
    app = _app()

    @app.ratelimit(1, per=60)
    @_wrap
    @app.get("/limit-wrapper-route")
    async def outermost() -> str:
        return "ok"

    @app.get("/route-wrapper-limit")
    @_wrap
    @app.ratelimit(1, per=60)
    async def innermost() -> str:
        return "ok"

    class Limited:
        @rate_limit(1, per=60)
        async def __call__(self) -> str:
            return "ok"

    @rate_limit(1, per=60)
    async def limited() -> str:
        return "ok"

    app.add_route("/callable", Limited(), methods={"GET"}, name="callable")
    app.add_route("/partial", functools.partial(limited), methods={"GET"}, name="partial")
    client = app.test_client()
    for path in ("/limit-wrapper-route", "/route-wrapper-limit", "/callable", "/partial"):
        assert [client.get(path).status_code for _ in range(2)] == [200, 429], path


def test_rate_limit_on_a_wrapper_leaves_other_routes_alone() -> None:
    app = _app()

    class Items:
        async def list(self) -> str:
            return "ok"

    first, second = Items(), Items()

    async def view() -> str:
        return "ok"

    endpoints = {
        "/strict": app.ratelimit(1, per=60)(_wrap(view)),
        "/loose": app.ratelimit(3, per=60)(_wrap(view)),
        "/free": _wrap(view),
        "/first": app.ratelimit(1, per=60)(_wrap(first.list)),
        "/second": app.ratelimit(3, per=60)(_wrap(second.list)),
        "/third": Items().list,
        "/inner": view,
    }
    for path, endpoint in endpoints.items():
        app.add_route(path, endpoint, methods={"GET"}, name=path[1:])
    client = app.test_client()
    allowed = {path: [client.get(path).status_code for _ in range(4)].count(200) for path in endpoints}
    assert allowed == {"/strict": 1, "/loose": 3, "/free": 4, "/first": 1, "/second": 3, "/third": 4, "/inner": 4}


def test_rate_limits_do_not_leak_between_apps_sharing_a_view() -> None:
    view = _bare_view()

    def create() -> Flasgo:
        app = _app()
        app.add_route("/free", view, methods={"GET"}, name="free")
        app.add_route("/strict", app.ratelimit(1, per=60)(_wrap(view)), methods={"GET"}, name="strict")
        return app

    def allowed(app: Flasgo, path: str) -> int:
        client = app.test_client()
        return [client.get(path).status_code for _ in range(3)].count(200)

    for _ in range(3):
        app = create()
        assert (allowed(app, "/free"), allowed(app, "/strict")) == (3, 1)
        del app
        gc.collect()

    # Unrouted wrappers limit only the route they were stacked on, however often the factory runs.
    limited = [_app() for _ in range(3)]
    for app in limited:
        app.ratelimit(1, per=60)(_wrap(app.get("/")(view)))
    bare = _app()
    bare.get("/")(view)
    assert [allowed(app, "/") for app in (*limited, bare)] == [1, 1, 1, 3]
    assert [len(app._rate_limits_for(view)) for app in limited] == [1, 1, 1]


def test_limited_wrapper_in_one_app_does_not_limit_another_app() -> None:
    view = _bare_view()

    def create() -> Flasgo:
        app = _app()
        app.add_route("/strict", app.ratelimit(1, per=60)(_wrap(view)), methods={"GET"}, name="strict")
        app.add_route("/free", view, methods={"GET"}, name="free")
        return app

    first, _second = create(), create()
    client = first.test_client()
    assert [client.get("/free").status_code for _ in range(3)] == [200] * 3
    assert [client.get("/strict").status_code for _ in range(2)] == [200, 429]


def test_limit_stacked_after_a_failed_registration_stays_with_the_blueprint() -> None:
    broken, app, blueprint = _app(), _app(), Blueprint("items")
    broken.add_route("/", _bare_view(), methods={"GET"}, name="taken")
    view = blueprint.get("/")(_bare_view())
    with pytest.raises(ValueError, match="conflicts"):
        broken.register_blueprint(blueprint)
    app.ratelimit(1, per=60)(_wrap(view))
    app.register_blueprint(blueprint)
    client = app.test_client()
    assert [client.get("/").status_code for _ in range(2)] == [200, 429]


def test_limit_stacked_on_a_blueprint_route_does_not_reach_the_same_view_on_the_app() -> None:
    app, blueprint, view = _app(), Blueprint("items"), _bare_view()
    app.add_route("/free", view, methods={"GET"}, name="free")
    blueprint.add_route("/items", view, name="items")
    app.register_blueprint(blueprint)
    app.ratelimit(1, per=60)(_wrap(view))
    client = app.test_client()
    assert [client.get("/free").status_code for _ in range(3)] == [200] * 3


def test_rate_limit_above_a_blueprint_route_applies_to_it() -> None:
    app, blueprint = _app(), Blueprint("items")

    @app.ratelimit(1, per=60)
    @_wrap
    @blueprint.get("/")
    async def endpoint() -> str:
        return "ok"

    app.register_blueprint(blueprint)
    client = app.test_client()
    assert [client.get("/").status_code for _ in range(2)] == [200, 429]
    assert "429" in app.openapi_spec()["paths"]["/"]["get"]["responses"]


def test_rate_limit_accepts_a_wrapper_of_a_class() -> None:
    app = _app()

    class View:
        async def get(self) -> str:
            return "ok"

    async def view() -> str:
        return await View().get()

    app.add_route("/", app.ratelimit(1, per=60)(functools.update_wrapper(view, View, updated=())), methods={"GET"}, name="view")
    client = app.test_client()
    assert [client.get("/").status_code for _ in range(2)] == [200, 429]


def test_blueprint_rate_limits_do_not_change_the_original_function() -> None:
    app = _app()

    @app.get("/free")
    @app.ratelimit(3, per=60)
    async def view() -> str:
        return "ok"

    blueprint = Blueprint("limited", url_prefix="/limited", rate_limits=(RateLimitRule(1, 60),))
    blueprint.add_route("/view", view)
    app.register_blueprint(blueprint)
    client = app.test_client()
    assert [client.get("/limited/view").status_code for _ in range(2)] == [200, 429]
    assert [client.get("/free").status_code for _ in range(4)] == [200, 200, 200, 429]


# Blueprints and shared responses


def test_async_blueprint_endpoints_run_on_the_event_loop() -> None:
    app = _app()
    blueprint = Blueprint("api")
    threads: dict[str, int] = {}

    @blueprint.get("/async")
    async def async_view() -> str:
        threads["async"] = threading.get_ident()
        return "ok"

    @blueprint.get("/sync")
    def sync_view() -> str:
        threads["sync"] = threading.get_ident()
        return "ok"

    app.register_blueprint(blueprint)

    async def main() -> None:
        client = app.test_client()
        assert (await client.arequest("GET", "/async")).text == "ok"
        assert (await client.arequest("GET", "/sync")).text == "ok"
        assert threads["async"] == threading.get_ident()
        assert threads["sync"] != threading.get_ident()

    asyncio.run(main())


def test_async_blueprint_endpoints_do_not_wait_for_worker_threads() -> None:
    app = _app(SYNC_WORKER_THREADS=1)
    blueprint = Blueprint("api")
    started, release = threading.Event(), threading.Event()

    @blueprint.get("/busy")
    def busy() -> str:
        started.set()
        release.wait(10)
        return "ok"

    @blueprint.get("/async")
    async def async_view() -> str:
        return "ok"

    app.register_blueprint(blueprint)

    async def main() -> None:
        client = app.test_client()
        task = asyncio.create_task(client.arequest("GET", "/busy"))
        try:
            assert await asyncio.to_thread(started.wait, 5)
            assert (await asyncio.wait_for(client.arequest("GET", "/async"), 2)).text == "ok"
        finally:
            release.set()
        assert (await task).text == "ok"

    asyncio.run(main())


def test_reused_response_does_not_carry_cookies_to_the_next_client() -> None:
    app = Flasgo(settings={"SESSION_COOKIE_SECURE": False})
    shared = Response.text("welcome", headers={"x-app": "1"})
    finished: list[str] = []
    shared.add_task(finished.append, "task")

    @app.get("/")
    async def endpoint(request: Request) -> Response:
        if request.query_params.get("user"):
            session["user"] = request.query_params["user"][0]
        return shared

    victim = app.test_client().get("/?user=victim")
    visitor = app.test_client().get("/")
    assert "flasgo-session=" in victim.headers["set-cookie"]
    assert "flasgo-session=" not in visitor.headers["set-cookie"]
    assert victim.headers["x-request-id"] != visitor.headers["x-request-id"]
    assert (shared.cookies, "x-request-id" in shared.headers, visitor.headers["x-app"]) == ([], False, "1")
    assert finished == ["task", "task"]


def test_dependency_teardown_may_still_change_a_rate_limited_response() -> None:
    app = _app()
    returned: list[Response] = []
    ran: list[str] = []

    async def adds_header() -> AsyncGenerator[None]:
        yield
        returned[0].headers["x-took"] = "5"

    async def adds_task() -> AsyncGenerator[None]:
        yield
        returned[0].add_task(ran.append, "task")

    @app.get("/")
    @app.ratelimit(5, per=60)
    async def endpoint(
        header: Annotated[None, Depends(adds_header, scope="function")], task: Annotated[None, Depends(adds_task)]
    ) -> Response:
        returned.append(Response.text("ok"))
        return returned[0]

    assert (app.test_client().get("/").headers["x-took"], ran) == ("5", ["task"])


@pytest.mark.parametrize(
    ("headers", "error"),
    [
        ({"x-a": "ok", "x-b": "a\r\nset-cookie: x=1"}, "Invalid header value for 'x-b'"),
        ({"x-a": "a\x00"}, "Invalid header value for 'x-a'"),
        ({"x-a": "\N{EURO SIGN}"}, "'x-a' is not Latin-1 encodable"),
        ({"x a": "ok"}, "Invalid header name: 'x a'"),
        ({"": "ok"}, "Invalid header name: ''"),
        ({"set-cookie": "a=\tb"}, "Invalid Set-Cookie value"),
        ({"x-a": 1}, "Header 'x-a' must be a string, not int"),
    ],
)
def test_invalid_response_headers_are_named(headers: Any, error: str) -> None:
    """All headers are checked at once, so each kind of mistake must still be found and reported."""
    with pytest.raises((ValueError, TypeError), match=re.escape(error)):
        Response(b"", headers=headers)
    assert Response(b"", headers={"x-tab": "a\tb", "x-latin": "\xe9"}).headers["x-latin"] == "\xe9"


def test_response_headers_may_be_any_mapping_type() -> None:
    app = _app()

    @app.get("/")
    async def endpoint() -> str:
        return "ok"

    @app.after_request
    def replace_headers(request: Request, response: Response) -> Response:
        response.headers = defaultdict(str, {**response.headers, "x-app": "1"})
        return response

    response = app.test_client().get("/")
    assert (response.status_code, response.headers["x-app"]) == (200, "1")


def test_response_class_with_its_own_send_keeps_its_state() -> None:
    app = _app()
    seen: list[bool] = []

    class Audited(Response):
        sent = False

        async def send(self, send: Any, *, head_only: bool = False) -> None:
            await super().send(send, head_only=head_only)
            self.sent = True

    @app.get("/")
    async def endpoint() -> Response:
        response = Audited(b"ok")
        response.add_task(lambda: seen.append(response.sent))
        return response

    assert app.test_client().get("/").status_code == 200
    assert seen == [True]


def test_ssrf_reports_an_unpaired_surrogate_as_a_violation() -> None:
    with pytest.raises(SSRFViolation):
        SSRFGuard(SSRFConfig(allow_userinfo=True)).resolve_url("http://a\ud800@1.1.1.1/")


def test_objects_with_many_optional_unknown_fields_are_accepted() -> None:
    row = {"name": "x", "day": "2026-12-23", **{f"extra{index}": index for index in range(25)}}
    elapsed, code = _validation_cost(list[_Leaf | _Wide], [row] * 300)
    assert (code, elapsed < 1) == ("valid", True)


def _guards(app: Flasgo) -> dict[str, Callable[..., Any]]:
    """Dependencies that authorize() was applied to, in every way that protects an endpoint."""
    admin_only = app.authorize(HasScope("admin"), backend="bearer")

    @admin_only
    def function() -> str:
        return "secret"

    @admin_only
    async def async_function() -> str:
        return "secret"

    @admin_only
    def generator() -> Any:
        yield "secret"

    @functools.wraps(function)
    def wrapper() -> str:
        return function()

    @admin_only
    class OnClass:
        def method(self) -> str:
            return "secret"

    class OnMethod:
        @admin_only
        def method(self) -> str:
            return "secret"

        @admin_only
        def __call__(self) -> str:
            return "secret"

    @dataclass
    class Unhashable:
        @admin_only
        def __call__(self) -> str:
            return "secret"

    def outer(value: Annotated[str, Depends(function)]) -> str:
        return value

    return {
        "function": function,
        "async": async_function,
        "generator": generator,
        "wrapper": wrapper,
        "partial": functools.partial(function),
        "class": OnClass,
        "method": OnMethod().method,
        "callable_object": OnMethod(),
        "unhashable": Unhashable(),
        "nested": outer,
    }


def _use_guard(app: Flasgo, guard: Callable[..., Any], where: str, protect: Callable[..., Any] = lambda endpoint: endpoint) -> None:
    if where == "parameter":

        @app.get("/")
        @protect
        def parameter(value: Annotated[Any, Depends(guard)]) -> str:
            return "secret"

    elif where == "route":

        @protect  # Applied after the route is registered.
        @app.get("/", dependencies=[Depends(guard)])
        def route() -> str:
            return "secret"

    else:
        inner = Blueprint("inner", dependencies=[Depends(guard)])
        outer = Blueprint("outer")

        @inner.get("/")
        @protect
        def in_blueprint() -> str:
            return "secret"

        outer.register_blueprint(inner)
        app.register_blueprint(outer)


@pytest.mark.parametrize("where", ["parameter", "route", "blueprint"])
@pytest.mark.parametrize("name", list(_guards(_app())))
def test_authorize_on_a_dependency_stops_the_application(name: str, where: str) -> None:
    app = _app()
    _use_guard(app, _guards(app)[name], where)
    for _ in range(2):  # It must not start serving after the first refusal.
        with pytest.raises(TypeError, match=r"authorize\(\) on the dependency .* does not protect route '/'"):
            app.test_client().get("/")
    with pytest.raises(RuntimeError, match="startup failed"), app.test_client():
        pass


@pytest.mark.parametrize("where", ["parameter", "route", "blueprint"])
@pytest.mark.parametrize("name", list(_guards(_app())))
def test_authorized_dependency_of_an_endpoint_with_the_same_permission_works(name: str, where: str) -> None:
    app = _app()
    _use_guard(app, _guards(app)[name], where, app.authorize(IsAuthenticated(), HasScope("admin"), backend="bearer"))
    with app.test_client() as client:
        assert [client.get("/", headers=headers).status_code for headers in ({}, _bearer("alice"), _bearer("admin"))] == [401, 403, 200]


def test_a_dependency_may_be_authorized_by_the_blueprint_or_with_equal_permissions() -> None:
    app = _app()

    @app.authorize(backend="bearer")
    def account() -> str:
        return "account"

    @app.authorize(AllowAny())
    def anyone() -> str:
        return "anyone"

    private = Blueprint("private", permissions=[IsAuthenticated()], backend="bearer")
    private.get("/private", dependencies=[Depends(account)])(lambda: "secret")
    app.register_blueprint(private)
    app.get("/public")(lambda: "public")
    app.get("/anyone", dependencies=[Depends(anyone)])(lambda: "anyone")
    client = app.test_client()
    assert [client.get(path).status_code for path in ("/private", "/public", "/anyone")] == [401, 200, 200]
    assert client.get("/private", headers=_bearer("alice")).status_code == 200


@pytest.mark.parametrize("reason", ["weaker", "backend", "public", "added_later", "authorized_later"])
def test_an_endpoint_must_require_everything_that_its_dependency_declares(reason: str) -> None:
    app = _app()
    app.register_auth_backend("other", bearer_token_backend(_user))

    def guard() -> None:
        return None

    guard_auth = app.authorize(HasScope("admin"), backend="bearer")
    if reason != "authorized_later":
        guard_auth(guard)
    endpoint_auth = {
        "weaker": app.authorize(IsAuthenticated(), backend="bearer"),
        "backend": app.authorize(HasScope("admin"), backend="other"),
    }.get(reason, lambda endpoint: endpoint)
    client = app.test_client()
    if reason in {"added_later", "authorized_later"}:
        app.get("/ready")(lambda: "ready")
        if reason == "authorized_later":
            app.get("/", dependencies=[Depends(guard)])(lambda: "secret")
        assert client.get("/ready").status_code == 200
    if reason == "authorized_later":
        guard_auth(guard)
    else:
        view = _bare_view()
        app.get("/", public=reason == "public", dependencies=[Depends(guard)])(endpoint_auth(view))
        if reason == "public":
            guard_auth(_wrap(view))  # Does not apply to a route that is declared public.
    with pytest.raises(TypeError, match="does not protect route"):
        client.get("/", headers=_bearer("alice"))


def _wrap_hook(hook: Callable[..., Any]) -> Callable[..., Any]:
    @functools.wraps(hook)
    async def wrapper(request: Request) -> Any:
        return await hook(request)

    return wrapper


@pytest.mark.parametrize("order", ["below", "above", "above_wrapper", "partial", "method", "after_start"])
def test_authorize_on_a_before_request_hook_stops_the_application(order: str) -> None:
    app = _app()
    login = app.authorize(backend="bearer")

    async def hook(request: Request) -> None:
        return None

    class Hooks:
        @login
        async def method(self, request: Request) -> None:
            return None

    app.get("/")(lambda: "secret")
    client = app.test_client()
    if order == "after_start":
        login(hook)
        assert client.get("/").status_code == 200
        app.before_request(hook)
    elif order in {"above", "above_wrapper"}:
        registered = app.before_request(hook)
        login(registered if order == "above" else _wrap_hook(registered))
    else:
        app.before_request({"partial": functools.partial(login(hook)), "method": Hooks().method}.get(order, login(hook)))
    for _ in range(2):
        with pytest.raises(TypeError, match=r"authorize\(\) on the before_request hook .* protects nothing"):
            client.get("/")
    with pytest.raises(RuntimeError, match="startup failed"), app.test_client():
        pass


def test_before_request_hooks_work_beside_authorized_endpoints() -> None:
    app = _app()
    login = app.authorize(backend="bearer")
    calls: list[str] = []

    @app.before_request
    async def plain(request: Request) -> None:
        calls.append(request.path)

    @app.before_request
    @app.authorize(AllowAny())
    async def anyone(request: Request) -> None:
        return None

    # The hook is also used by an endpoint that wraps it.
    app.get("/wrapped")(login(_wrap_hook(plain)))
    app.get("/private")(login(lambda: "secret"))
    app.get("/")(lambda: "open")
    with app.test_client() as client:
        assert [client.get(path).status_code for path in ("/", "/private", "/wrapped")] == [200, 401, 401]
        assert client.get("/private", headers=_bearer("alice")).status_code == 200
    assert calls == ["/", "/private", "/wrapped", "/private"]


def test_websockets_are_refused_too_if_a_dependency_is_authorized_in_vain() -> None:
    app = _app()

    @app.websocket("/ws")
    async def feed(websocket: WebSocket) -> None:
        await websocket.accept()

    async def unused(*_: object) -> Any:
        raise AssertionError("The connection was handled.")

    app.get("/", dependencies=[Depends(_guards(app)["function"])])(lambda: "secret")
    with pytest.raises(TypeError, match="does not protect route"):  # A server without a startup event.
        asyncio.run(app({"type": "websocket", "path": "/ws", "headers": [(b"host", b"localhost")]}, unused, unused))


def _named_backend(kind: str) -> tuple[Blueprint, Blueprint]:
    """Return a blueprint to register, and the one in it that gets the routes."""
    if kind == "own":
        blueprint = Blueprint("api", url_prefix="/api", backend="bearer")
        return blueprint, blueprint
    if kind == "default":
        blueprint = Blueprint("api", url_prefix="/api", backend="default")
        return blueprint, blueprint
    parent = Blueprint("api", url_prefix="/api", backend="bearer" if kind == "parent" else None)
    child = Blueprint("child", backend="bearer" if kind == "child" else None)
    return parent, child


@pytest.mark.parametrize("kind", ["own", "default", "parent", "child"])
def test_blueprint_with_a_backend_but_no_permissions_is_rejected(kind: str) -> None:
    app = _app()
    blueprint, routes = _named_backend(kind)
    routes.get("/open", name="open", public=True)(lambda: "open")
    routes.get("/items", name="items")(lambda: "secret")
    if routes is not blueprint:
        blueprint.register_blueprint(routes)
    with pytest.raises(ValueError, match=r"have the backend '(bearer|default)' but no permissions, so anyone could call '/api/items'"):
        app.register_blueprint(blueprint)
    client = app.test_client()
    assert [client.get(path).status_code for path in ("/api/open", "/api/items")] == [404, 404]  # Nothing is left behind.


@pytest.mark.parametrize("kind", ["own", "parent", "child"])
def test_blueprint_with_a_backend_and_declared_access_works(kind: str) -> None:
    app = _app()
    blueprint, routes = _named_backend(kind)
    login = app.authorize(backend="bearer")
    routes.get("/open", name="open", public=True)(lambda: "open")
    routes.get("/below", name="below")(login(lambda: "secret"))
    login(routes.get("/above", name="above")(lambda: "secret"))
    login(_wrap(routes.get("/wrapper", name="wrapper")(_bare_view())))
    group = Blueprint("group", url_prefix="/group", permissions=[IsAuthenticated()], backend="bearer")
    group.get("/items")(lambda: "secret")
    routes.register_blueprint(group)
    if routes is not blueprint:
        blueprint.register_blueprint(routes)
    app.register_blueprint(blueprint)
    client = app.test_client()
    assert client.get("/api/open").status_code == 200
    for path in ("/api/below", "/api/above", "/api/wrapper", "/api/group/items"):
        assert [client.get(path, headers=headers).status_code for headers in ({}, _bearer("alice"))] == [401, 200], path


def test_blueprint_without_a_backend_may_have_open_routes() -> None:
    app, blueprint = _app(), Blueprint("pages")
    blueprint.get("/")(lambda: "open")
    app.register_blueprint(blueprint)
    assert blueprint.backend == "default"
    assert app.test_client().get("/").status_code == 200
