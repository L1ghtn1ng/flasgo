"""Regression tests for the last bug hunt before 0.13: each fix with the misuse and the legitimate use."""

import asyncio
import dataclasses
import functools
import inspect
import logging
import math
import signal
from abc import ABC
from collections.abc import AsyncGenerator, AsyncIterator, Callable, Generator, Iterator
from dataclasses import dataclass, field
from http import HTTPStatus
from pathlib import Path
from typing import Annotated, Any, ClassVar, Protocol

import pytest
import uvicorn

import flasgo.server as server_module
import flasgo.staticfiles as staticfiles_module
from flasgo import (
    AllowAny,
    Blueprint,
    Body,
    Depends,
    Flasgo,
    Form,
    HasScope,
    HTTPException,
    IsAuthenticated,
    Query,
    Request,
    Response,
    StreamingResponse,
    User,
    WebSocket,
    WebSocketDisconnect,
    abort,
    redirect,
)
from flasgo.policy import deployment_issues
from flasgo.ratelimit import RateLimitRule
from flasgo.security import SecurityConfig
from flasgo.server import run_dev_server
from flasgo.testing import WebSocketHandshakeError


def _user(request: Request) -> User | None:
    name = request.headers.get("x-user")
    return User(id=name, is_authenticated=True, scopes=frozenset({"admin"} if name == "admin" else ())) if name else None


def _app(**settings: Any) -> Flasgo:
    app = Flasgo(settings={"SECRET_KEY": "k" * 40, "CSRF_ENABLED": False, **settings})
    app.register_auth_backend("default", _user)
    app.register_auth_backend("other", _user)
    return app


def _statuses(app: Flasgo, path: str = "/") -> list[int]:
    client = app.test_client()
    return [client.get(path, headers=headers).status_code for headers in ({}, {"x-user": "bob"}, {"x-user": "admin"})]


def _wrap(function: Callable[..., Any]) -> Callable[..., Any]:
    @functools.wraps(function)
    def wrapper(*args: Any, **kwargs: Any) -> Any:
        return function(*args, **kwargs)

    return wrapper


# --- Several applications in one process ---


class _InTenant:
    def __init__(self, tenant: str) -> None:
        self.tenant = tenant

    def has_permission(self, request: Request, user: User) -> bool:
        return user.id == self.tenant


def test_applications_can_protect_shared_functions_with_their_own_permissions() -> None:
    def profile() -> str:
        return "profile"

    def orders(owner: Annotated[str, Depends(profile)]) -> str:
        return owner

    def create(tenant: str) -> Flasgo:
        app, allowed = _app(), _InTenant(tenant)
        app.get("/profile")(app.authorize(allowed)(profile))
        app.get("/orders")(app.authorize(allowed)(orders))
        return app

    apps = {name: create(name) for name in ("acme", "globex")}
    for _ in range(2):
        for name, app in apps.items():
            client = app.test_client()
            assert [client.get("/orders", headers={"x-user": user}).status_code for user in apps] == [
                200 if user == name else 403 for user in apps
            ]


def test_a_dependency_that_only_another_application_protects_is_still_refused() -> None:
    def secret() -> str:
        return "secret"

    first, second = _app(), _app()
    first.authorize(HasScope("admin"))(secret)

    @second.get("/leak")
    def leak(value: Annotated[str, Depends(secret)]) -> str:
        return value

    with pytest.raises(TypeError, match="authorize"):
        second.test_client().get("/leak")
    assert first is not second


# --- Streams that release something in aclose() ---


def test_an_overridden_aclose_runs_for_every_stream() -> None:
    active: list[object] = []
    peak: list[int] = []

    class Export(StreamingResponse):
        async def aclose(self) -> None:
            try:
                await super().aclose()
            finally:
                if self in active:
                    active.remove(self)

    app = _app()

    @app.get("/")
    async def export() -> Response:
        async def rows() -> AsyncIterator[bytes]:
            yield b"row"

        response = Export(rows())
        active.append(response)
        peak.append(len(active))
        return response

    client = app.test_client()
    assert [client.get("/").body for _ in range(4)] == [b"row"] * 4
    assert (active, peak) == ([], [1, 1, 1, 1])


# --- Settings that always worked ---


def test_a_bytes_secret_key_keeps_the_sessions_it_always_signed() -> None:
    key = b"0123456789abcdef0123456789abcdef"

    def create(secret: object) -> Flasgo:
        app = _app(SECRET_KEY=secret, SESSION_COOKIE_SECURE=False)

        @app.get("/set")
        def login(request: Request) -> str:
            assert request.session is not None
            request.session["user"] = "bob"
            return "ok"

        app.get("/")(lambda request: request.session.get("user", "nobody"))
        return app

    cookie = create(key).test_client().get("/set").headers["set-cookie"].split(";")[0]
    # 0.12.0 signed with the text form of the key.
    seen = [create(secret).test_client().get("/", headers={"cookie": cookie}).text for secret in (key, str(key), key.decode())]
    assert seen == ["bob", "bob", "nobody"]


def test_a_bytes_key_in_a_security_config_works_too() -> None:
    key: Any = b"0123456789abcdef0123456789abcdef"
    app = Flasgo(security=SecurityConfig(secret_key=key))
    app.get("/")(lambda: "ok")
    assert app.test_client().get("/").text == "ok"
    assert app.security.secret_key == str(key)
    app = Flasgo(settings={"SECRET_KEY": key})  # The application may sign its own data with it.
    assert (app.settings.SECRET_KEY, app.security.secret_key) == (key, str(key))


@pytest.mark.parametrize("key", [b"", b"short", b"x" * 31])
def test_a_short_bytes_secret_key_is_refused(key: bytes) -> None:
    # Its text form has 34 characters.
    with pytest.raises(ValueError, match="at least 32 bytes"):
        _app(SECRET_KEY=key)


@pytest.mark.parametrize(("version", "description", "shown"), [(2, None, ("2", "")), (1.5, 7, ("1.5", "7")), ("3", "Shop", ("3", "Shop"))])
def test_api_texts_may_be_numbers_or_none(version: Any, description: Any, shown: tuple[str, str]) -> None:
    app = _app(API_VERSION=version, API_DESCRIPTION=description, ENABLE_DOCS=True)
    info = app.test_client().get("/openapi.json").json()["info"]
    assert (info["version"], info.get("description", "")) == shown


def test_other_texts_of_the_wrong_type_are_still_refused() -> None:
    with pytest.raises(TypeError, match="LOG_LEVEL must be a string"):
        _app(LOG_LEVEL=20)


# --- Attributes that a constructor sets under another name ---


def _database() -> str:
    return "main"


def _replica() -> str:
    return "replica"


class _PrivateRepo:
    _db: Annotated[str, Depends(_database)]

    def __init__(self, db: Annotated[str, Depends(_database)]) -> None:
        self._db = db


class _MangledRepo:
    __db: Annotated[str, Depends(_database)]

    def __init__(self, db: Annotated[str, Depends(_database)]) -> None:
        self.__db = db
        self._db = db


@pytest.mark.parametrize("base", [_PrivateRepo, _MangledRepo])
def test_a_subclass_may_supply_a_private_attribute_of_its_base(base: Any) -> None:
    class Reports(base):
        def __init__(self, replica: Annotated[str, Depends(_replica)]) -> None:
            super().__init__(replica)

    app = _app()
    app.get("/")(_endpoint_for(Reports))
    assert app.test_client().get("/").text == "replica"


def _endpoint_for(kind: Any) -> Callable[..., str]:
    def endpoint(repo: Any) -> str:
        return repo._db

    endpoint.__annotations__ = {"repo": Annotated[kind, Depends(kind)], "return": str}
    return endpoint


def test_a_private_attribute_that_nothing_supplies_is_still_refused() -> None:
    class Base:
        _guard: Annotated[None, Depends(_database)]

        def __init__(self, name: str = "x") -> None:
            self.name = name

    class Child(Base):
        def __init__(self) -> None:
            super().__init__("child")

    with pytest.raises(TypeError, match="declares '_guard' with Depends"):
        _app().get("/")(_endpoint_for(Child))


# --- Checks that return a refusal ---


@pytest.mark.parametrize(
    "refusal",
    [
        Response.text("no", status_code=403),
        Response.text("no"),
        redirect("/login"),
        ("no", 403),
        ("no", 403, {"x-reason": "owner"}),
        ("no", HTTPStatus.FORBIDDEN),
        ("no", "403"),
        HTTPException(403),
        PermissionError("no"),
    ],
    ids=["response", "response-200", "redirect", "tuple", "tuple-headers", "tuple-enum", "tuple-text", "http-exception", "exception"],
)
@pytest.mark.parametrize("is_async", [False, True])
def test_a_permission_that_returns_a_refusal_denies(refusal: object, is_async: bool, caplog: pytest.LogCaptureFixture) -> None:
    app = _app()

    def check(request: Request, user: User) -> Any:
        return True if user.id == "admin" else refusal

    async def async_check(request: Request, user: User) -> Any:
        return check(request, user)

    permission = async_check if is_async else check
    app.get("/")(app.authorize(permission)(lambda: "secret"))

    async def feed(websocket: WebSocket) -> None:
        await websocket.accept()
        await websocket.close()

    app.websocket("/ws")(app.authorize(permission)(feed))
    with caplog.at_level(logging.ERROR, logger="flasgo"):
        assert _statuses(app)[1:] == [403, 200]
    assert "permission-check-error" in caplog.text
    with app.test_client() as client:
        with pytest.raises(WebSocketHandshakeError), client.websocket_connect("/ws", headers={"x-user": "bob"}):
            pass
        with client.websocket_connect("/ws", headers={"x-user": "admin"}):
            pass


@pytest.mark.parametrize("answer", ["yes", 1, ("admin",), ("admin", "owner"), ("admin", True), ("admin", 7), ("a", "7000"), ["admin"]])
def test_a_permission_may_return_any_other_true_value(answer: object) -> None:
    app = _app()

    def check(request: Request, user: User) -> Any:
        return answer

    app.get("/")(app.authorize(check)(lambda: "ok"))
    assert _statuses(app)[1] == 200


class _Account(ABC):
    name: str


class _HasStatus(Protocol):
    status_code: int


@pytest.mark.parametrize(("refusal", "status"), [(redirect("/login"), 500), (("no", 403), 500), (HTTPException(403, "no"), 403)])
@pytest.mark.parametrize("place", ["listed", "none", "class", "abstract", "optional", "blueprint", "nested", "cached"])
def test_a_dependency_that_returns_a_refusal_stops_the_request(refusal: Any, status: int, place: str) -> None:
    ran: list[str] = []

    def guard(request: Request) -> Any:
        return None if request.headers.get("x-user") == "admin" else refusal

    def outer(checked: Annotated[None, Depends(guard)]) -> str:
        return "outer"

    def accepts(checked: Annotated[Any, Depends(guard)]) -> str:
        return "seen"

    def plain() -> str:
        ran.append("ran")
        return "secret"

    def none(checked: Annotated[None, Depends(guard)]) -> str:
        return plain()

    def user(checked: Annotated[User, Depends(guard)]) -> str:
        return plain()

    def abstract(checked: Annotated[_Account, Depends(guard)]) -> str:
        return plain()

    def optional(checked: Annotated[User | None, Depends(guard)]) -> str:
        return plain()

    def nested(checked: Annotated[str, Depends(outer)]) -> str:
        return plain()

    app = _app()
    if place == "blueprint":
        blueprint = Blueprint("api", dependencies=[Depends(guard)])
        blueprint.get("/")(plain)
        app.register_blueprint(blueprint)
    elif place in {"listed", "cached"}:
        app.get("/", dependencies=[*([Depends(accepts)] if place == "cached" else []), Depends(guard)])(plain)
    else:
        app.get("/")({"none": none, "class": user, "abstract": abstract, "optional": optional, "nested": nested}[place])
    client = app.test_client()
    assert (client.get("/").status_code, ran) == (status, [])
    assert client.get("/", headers={"x-user": "admin"}).text == "secret"


def test_a_dependency_may_provide_a_response_that_the_endpoint_uses() -> None:
    def fallback() -> Response:
        return Response.text("gone", status_code=410)

    def error() -> tuple[str, int]:
        return "gone", 410

    app = _app()

    @app.get("/typed")
    def typed(response: Annotated[Response, Depends(fallback)]) -> Response:
        return response

    @app.get("/any")
    def untyped(response: Annotated[Any, Depends(fallback)], pair: Annotated[tuple[str, int], Depends(error)]) -> Response:
        assert pair == ("gone", 410)
        return response

    @app.get("/optional")
    def optional(response: Annotated[Response | None, Depends(fallback)], same: Annotated[_HasStatus, Depends(fallback)]) -> Response:
        assert response is same
        return Response.text("", status_code=same.status_code)

    # Its status is a success, so it is no refusal.
    app.get("/listed", dependencies=[Depends(lambda: Response.text("warm"))])(lambda: "ok")
    client = app.test_client()
    assert [client.get(path).status_code for path in ("/typed", "/any", "/optional", "/listed")] == [410, 410, 410, 200]


# --- Depends() where nothing runs it ---


def _current_user() -> str:
    abort(401)


type _CurrentUser = Annotated[str, Depends(_current_user)]


@dataclass
class _Post:
    title: str
    author: Annotated[str, Depends(_current_user)] = "nobody"


@dataclass
class _Alias:
    author: _CurrentUser


@dataclass
class _Nested:
    posts: list[_Post] | None = None


@dataclass
class _Generic[T]:
    items: list[T]


@dataclass
class _Page:
    items: list[_Tree]


@dataclass
class _Tree:
    name: str
    children: list[_Tree] = dataclasses.field(default_factory=list)


@dataclass
class _Forward:
    author: Annotated[str, Depends(not_defined_anywhere)]  # noqa: F821  # ty: ignore[unresolved-reference]


@pytest.mark.parametrize("model", [_Post, _Alias, _Nested, _Generic[_Post], list[_Post], _Forward])
def test_depends_in_a_request_model_is_refused(model: Any) -> None:
    def create(data: Any) -> str:
        return "ok"

    create.__annotations__ = {"data": Annotated[model, Body()]}
    with pytest.raises(TypeError, match=r"uses Depends\(\), which has no effect in a request body"):
        _app().post("/")(create)


def test_depends_in_a_form_model_is_refused() -> None:
    def create(data: Annotated[_Post, Form()]) -> str:
        return "ok"

    with pytest.raises(TypeError, match="The field 'author' of '_Post'"):
        _app().post("/")(create)


def test_ordinary_request_models_still_work() -> None:
    app = _app()

    @app.post("/")
    def create(tree: Annotated[_Tree, Body()]) -> str:
        return str(len(tree.children))

    @app.post("/page")
    def page(data: Annotated[_Page, Body()], user: Annotated[str, Depends(_database)]) -> str:
        return f"{len(data.items)} {user}"

    client = app.test_client()
    assert client.post("/", json={"name": "a", "children": [{"name": "b"}]}).text == "1"
    assert client.post("/page", json={"items": [{"name": "a"}]}).text == "1 main"


@dataclass
class _Documented:
    plan: Annotated[str, "Depends on the price. Depends(x) is code in a text."]
    price: Annotated[float, "Depends on the plan"] = 0.0
    source: ClassVar[Annotated[str, Depends(_database)]] = "class"
    tags: list[str] = field(default_factory=list)


def test_text_about_depends_is_not_a_dependency() -> None:
    app = _app()

    @app.post("/")
    def create(order: Annotated[_Documented, Body()]) -> str:
        return f"{order.plan} {order.price}"

    @app.before_request
    def hook(request: Annotated[Request, "Depends on nothing"], level: Annotated[int, "Depends(x)"] = 1) -> None: ...

    assert app.test_client().post("/", json={"plan": "a"}).text == "a 0.0"


def test_a_dependency_class_may_also_use_depends() -> None:
    app = _app()

    @app.get("/")
    def endpoint(post: Annotated[_Nested, Depends(_Nested)], service: Annotated[_Service, Depends(_Service)]) -> str:
        return service.db

    assert app.test_client().get("/").text == "main"


@dataclass
class _Service:
    db: Annotated[str, Depends(_database)]


@pytest.mark.parametrize("kind", ["before", "after", "error", "backend", "permission", "permission-object"])
def test_depends_on_a_function_that_is_not_injected_is_refused(kind: str) -> None:
    app = _app()

    def one(first: Any, guard: Annotated[None, Depends(_current_user)] = None) -> None: ...

    def two(first: Any, second: Any, guard: Annotated[None, Depends(_current_user)] = None) -> Any: ...

    class Check:
        def has_permission(self, request: Request, user: User, db: Annotated[str, Depends(_database)] = "") -> bool:
            return True

    register: dict[str, Callable[[], object]] = {
        "before": lambda: app.before_request(one),
        "after": lambda: app.after_request(two),
        "error": lambda: app.errorhandler(KeyError)(two),
        "backend": lambda: app.register_auth_backend("x", one),
        "permission": lambda: app.authorize(two),
        "permission-object": lambda: app.authorize(Check()),
    }
    with pytest.raises(TypeError, match=r"uses Depends\(\), which only works in endpoints"):
        register[kind]()


def test_a_hook_may_be_given_what_it_needs() -> None:
    def hook(request: Request, db: Annotated[str, Depends(_database)]) -> None:
        request.scope["db"] = db

    app = _app()
    app.before_request(functools.partial(hook, db="test"))
    app.get("/")(lambda request: request.scope["db"])
    assert app.test_client().get("/").text == "test"


def test_a_decorator_may_supply_what_a_hook_or_permission_declares() -> None:
    def with_db(function: Callable[..., Any]) -> Callable[..., Any]:
        @functools.wraps(function)
        def call(request: Request) -> Any:
            return function(request, db=_database())

        return call

    def with_db_for_user(function: Callable[..., Any]) -> Callable[..., Any]:
        @functools.wraps(function)
        def call(request: Request, user: User) -> Any:
            return function(request, user, db=_database())

        return call

    app, seen = _app(), list[str]()

    def hook(request: Request, db: Annotated[str, Depends(_database)] = "") -> None:
        seen.append(db)

    def permission(request: Request, user: User, db: Annotated[str, Depends(_database)]) -> bool:
        return db == "main"

    app.before_request(with_db(hook))
    app.get("/")(app.authorize(with_db_for_user(permission))(lambda: "ok"))
    assert (_statuses(app)[1:], seen) == ([200, 200], ["main"] * 3)


@pytest.mark.parametrize("decorate", [lambda function: function, _wrap])
def test_authorize_without_parentheses_is_still_noticed(decorate: Any) -> None:
    with pytest.raises(TypeError, match=r"write @app.authorize\(\) with parentheses"):
        _app().authorize(decorate(lambda: "secret"))


def test_a_decorator_that_only_forwards_does_not_hide_an_ignored_default() -> None:
    def hook(request: Request, guard: Annotated[None, Depends(_current_user)] = None) -> None: ...

    with pytest.raises(TypeError, match="which only works in endpoints"):
        _app().before_request(_wrap(hook))


# --- Blueprints ---


def test_blueprint_guards_given_as_an_iterator_run() -> None:
    def guard(request: Request) -> None:
        if request.headers.get("x-user") != "admin":
            abort(403)

    def rules() -> Iterator[RateLimitRule]:
        yield RateLimitRule(1, 60)

    app = _app()
    blueprint = Blueprint("api", dependencies=map(Depends, [guard]), rate_limits=rules())  # ty: ignore[invalid-argument-type]
    blueprint.get("/")(lambda: "ok")
    app.register_blueprint(blueprint)
    assert app.test_client().get("/").status_code == 403
    assert app.test_client().get("/", headers={"x-user": "admin"}).status_code == 429


@pytest.mark.parametrize("wrapped", [False, True])
def test_authorizing_a_blueprint_function_after_registration_is_refused(wrapped: bool) -> None:
    def view() -> str:
        return "secret"

    @functools.wraps(view)
    def wrapper() -> str:
        return view()

    app, blueprint = _app(), Blueprint("api")
    blueprint.get("/")(view)
    app.register_blueprint(blueprint)
    app.authorize(HasScope("admin"))(wrapper if wrapped else view)
    with pytest.raises(TypeError, match="applied after the blueprint was registered"):
        app.test_client().get("/")


def test_authorizing_a_blueprint_function_before_registration_works() -> None:
    def view() -> str:
        return "secret"

    app, blueprint = _app(), Blueprint("api")
    blueprint.get("/")(view)
    app.authorize(HasScope("admin"))(view)
    app.register_blueprint(blueprint)
    app.authorize(HasScope("admin"))(view)  # The same again changes nothing.
    assert _statuses(app) == [401, 403, 200]


def test_a_public_blueprint_route_and_a_protected_route_may_share_a_function() -> None:
    def view() -> str:
        return "ok"

    app, blueprint = _app(), Blueprint("api")
    blueprint.get("/open", public=True)(view)
    app.register_blueprint(blueprint)
    app.authorize(IsAuthenticated())(view)
    assert _statuses(app, "/open") == [200, 200, 200]


# --- Rules of a wrapper ---


def _hide(function: Callable[..., Any]) -> Callable[..., Any]:
    def replacement() -> Any:
        return function()

    return replacement


@pytest.mark.parametrize("wrapper_first", [False, True])
def test_a_rule_with_another_backend_is_never_dropped_silently(wrapper_first: bool) -> None:
    def view() -> str:
        return "secret"

    app = _app()
    app.get("/")(view)
    wrapper = _wrap(view)
    steps = [lambda: app.authorize(HasScope("admin"), backend="other")(wrapper), lambda: app.authorize(IsAuthenticated())(view)]

    def serve() -> None:
        for step in steps if wrapper_first else steps[::-1]:
            step()
        app.test_client().get("/")

    with pytest.raises((TypeError, ValueError), match="backend"):
        serve()


def test_allow_any_on_a_wrapper_needs_no_backend() -> None:
    def view() -> str:
        return "ok"

    app = _app()
    app.get("/")(view)
    app.authorize(AllowAny(), backend="other")(_wrap(view))
    app.authorize(IsAuthenticated())(view)
    assert _statuses(app) == [401, 200, 200]


@pytest.mark.parametrize("route_first", [False, True])
def test_authorization_that_no_route_runs_is_reported(route_first: bool, caplog: pytest.LogCaptureFixture) -> None:
    def view() -> str:
        return "secret"

    app = _app()
    if route_first:
        app.authorize(HasScope("admin"))(_hide(app.get("/")(view)))
    else:
        app.get("/")(_hide(app.authorize(HasScope("admin"))(view)))
    assert "FG014" in {issue.code for issue in deployment_issues(app)}
    with caplog.at_level(logging.WARNING, logger="flasgo"):
        for _ in range(3):
            _app().authorize()(_hide(view))  # Any new authorization causes another check.
            app.test_client().get("/")
    assert [record.message for record in caplog.records].count("authorize-without-route") == 1


def test_authorization_that_works_is_not_reported() -> None:
    app = _app()

    class Views:
        @app.authorize(HasScope("admin"))
        def method(self) -> str:
            return "ok"

    @app.authorize(HasScope("admin"))
    class Page:
        def show(self) -> str:
            return "ok"

    def function() -> str:
        return "ok"

    def shared() -> str:
        return "ok"

    def provider() -> str:
        return "ok"

    def uses(value: Annotated[str, Depends(provider)]) -> str:
        return value

    class Plain:
        def show(self) -> str:
            return "ok"

    plain, other = Plain(), Plain()
    app.authorize(HasScope("admin"))(plain.show)
    app.get("/bound")(plain.show)
    app.authorize(HasScope("admin"))(other.show)
    bound = Blueprint("bound")
    bound.get("/bound-copy")(other.show)
    app.register_blueprint(bound)
    app.get("/method")(Views().method)
    app.get("/page")(Page().show)
    app.authorize(HasScope("admin"))(_wrap(app.get("/outer")(function)))
    app.get("/partial")(app.authorize(HasScope("admin"))(functools.partial(shared)))
    app.authorize(HasScope("admin"))(provider)
    app.get("/uses")(app.authorize(HasScope("admin"))(uses))
    blueprint = Blueprint("api", permissions=[HasScope("admin")])
    blueprint.get("/blueprint")(app.authorize(HasScope("admin"))(lambda: "ok"))
    app.register_blueprint(blueprint)

    @app.websocket("/ws")
    @app.authorize(HasScope("admin"))
    async def feed(websocket: WebSocket) -> None:
        await websocket.accept()

    assert app._unused_authorizations() == []
    assert _statuses(app, "/blueprint") == [401, 403, 200]


# --- WebSockets ---


def test_a_refusal_with_its_own_content_type_sends_each_header_once() -> None:
    app = _app()

    @app.websocket("/ws")
    async def feed(websocket: WebSocket) -> None:
        abort(
            404,
            '{"title":"é"}',
            headers={"Content-Type": "application/problem+json", "Content-Length": "1", "Cache-Control": "max-age=5", "X-A": "b"},
        )

    sent: list[Any] = []

    async def run() -> None:
        async def receive() -> dict[str, Any]:
            return {"type": "websocket.connect"}

        async def send(message: Any) -> None:
            sent.append(message)

        await app(_websocket_scope(), receive, send)

    asyncio.run(run())
    names = [name for name, _value in sent[0]["headers"]]
    headers = dict(sent[0]["headers"])
    assert (sent[0]["status"], len(names)) == (404, len(set(names)))
    assert (headers[b"content-type"], headers[b"cache-control"], headers[b"x-a"]) == (b"application/problem+json", b"max-age=5", b"b")
    assert headers[b"content-length"] == str(len(sent[1]["body"])).encode()


def _websocket_scope() -> dict[str, Any]:
    return {
        "type": "websocket",
        "path": "/ws",
        "raw_path": b"/ws",
        "query_string": b"",
        "scheme": "ws",
        "headers": [(b"host", b"localhost"), (b"origin", b"http://localhost")],
        "client": ("127.0.0.1", 5),
        "subprotocols": [],
        "extensions": {"websocket.http.response": {}},
    }


def test_a_client_that_stops_reading_cannot_hold_up_a_broadcast() -> None:
    app = _app(WEBSOCKET_SEND_TIMEOUT_SECONDS=0.1)
    clients: list[WebSocket] = []
    ended: list[str] = []

    @app.websocket("/ws")
    async def feed(websocket: WebSocket) -> None:
        await websocket.accept()
        clients.append(websocket)
        try:
            await websocket.receive_text()
        except WebSocketDisconnect as exc:
            ended.append(f"{websocket.scope['name']} {exc.code}")

    async def run() -> tuple[list[str], list[str]]:
        messages: list[str] = []

        def connect(name: str, *, reads: bool) -> tuple[asyncio.Task[None], asyncio.Queue[dict[str, Any]]]:
            incoming: asyncio.Queue[dict[str, Any]] = asyncio.Queue()
            incoming.put_nowait({"type": "websocket.connect"})

            async def send(message: Any) -> None:
                if message["type"] == "websocket.send":
                    if not reads:
                        await asyncio.Event().wait()  # As a server does while the client's buffers are full.
                    messages.append(f"{name} {message['text']}")

            return asyncio.create_task(app({**_websocket_scope(), "name": name}, incoming.get, send)), incoming

        stalled, _ = connect("stalled", reads=False)
        good, incoming = connect("good", reads=True)
        async with asyncio.timeout(5):
            while len(clients) < 2:  # noqa: ASYNC110 - the handlers add themselves
                await asyncio.sleep(0)
        for number in range(3):
            for client in clients:
                try:
                    await client.send_text(str(number))
                except WebSocketDisconnect as exc:
                    messages.append(f"gone {exc.code}")
        await asyncio.wait_for(stalled, 5)  # Its handler ends too, although the server reports nothing.
        incoming.put_nowait({"type": "websocket.disconnect", "code": 1000})
        await asyncio.wait_for(good, 5)
        return messages, ended

    messages, finished = asyncio.run(asyncio.wait_for(run(), 10))
    assert messages == ["gone 1006", "good 0", "gone 1006", "good 1", "gone 1006", "good 2"]
    assert finished == ["stalled 1006", "good 1000"]


def test_a_receiver_that_replaces_a_cancelled_one_still_learns_that_the_client_is_gone() -> None:
    async def run() -> str:
        async def receive() -> dict[str, Any]:
            if first:
                return first.pop()
            await asyncio.Event().wait()
            raise AssertionError

        async def send(message: Any) -> None:
            if message["type"] == "websocket.send":
                await asyncio.Event().wait()

        first = [{"type": "websocket.connect"}]
        websocket = WebSocket(_websocket_scope(), receive, send, max_message_bytes=100, max_messages_per_minute=100, send_timeout=0.05)
        await websocket.receive_connect()
        await websocket.accept()
        old = asyncio.create_task(websocket.receive_text())
        await asyncio.sleep(0)
        await asyncio.sleep(0)
        old.cancel()
        sender = asyncio.create_task(websocket.send_text("x"))
        try:
            async with asyncio.timeout(3):
                await websocket.receive_text()
        except WebSocketDisconnect:
            result = "disconnected"
        except TimeoutError:
            result = "hung"
        await asyncio.gather(sender, old, return_exceptions=True)
        return result

    assert asyncio.run(run()) == "disconnected"


def test_the_websocket_send_limit_can_be_lifted_and_must_be_positive() -> None:
    app = _app(WEBSOCKET_SEND_TIMEOUT_SECONDS=math.inf)

    @app.websocket("/ws")
    async def echo(websocket: WebSocket) -> None:
        await websocket.accept()
        await websocket.send_text(await websocket.receive_text())

    with app.test_client() as client, client.websocket_connect("/ws") as connection:
        connection.send_text("hi")
        assert connection.receive_text() == "hi"
    with pytest.raises(ValueError, match="WEBSOCKET_SEND_TIMEOUT_SECONDS must be greater than 0"):
        _app(WEBSOCKET_SEND_TIMEOUT_SECONDS=0)


def test_a_handler_that_only_sends_ends_when_the_test_client_leaves() -> None:
    app = _app()
    ended: list[str] = []

    @app.websocket("/ws")
    async def ticker(websocket: WebSocket) -> None:
        await websocket.accept()
        try:
            while True:
                await websocket.send_text("tick")
                await asyncio.sleep(0.05)
        except WebSocketDisconnect:
            ended.append("disconnected")
            raise

    with app.test_client() as client, client.websocket_connect("/ws") as connection:
        assert connection.receive_text() == "tick"
    assert ended == ["disconnected"]


def test_a_handler_may_answer_after_the_test_client_has_left() -> None:
    app = _app()
    saved: list[str] = []

    @app.websocket("/ws")
    async def store(websocket: WebSocket) -> None:
        await websocket.accept()
        text = await websocket.receive_text()
        await asyncio.sleep(0.1)
        await websocket.send_text("saving")
        saved.append(text)

    with app.test_client() as client, client.websocket_connect("/ws") as connection:
        connection.send_text("hi")
    assert saved == ["hi"]


# --- Static files, statuses, and paths ---


@pytest.mark.parametrize(("change", "complete"), [(-1, False), (0, True), (5, True)])
def test_a_static_file_that_changes_its_size_never_ends_as_complete_with_the_wrong_length(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, change: int, complete: bool
) -> None:
    size = staticfiles_module._STREAM_CHUNK_SIZE * 2 + 10
    file = tmp_path / "file.bin"
    file.write_bytes(b"a" * size)
    app = Flasgo(settings={"SECRET_KEY": "k" * 40}, static_folder=tmp_path)
    sent: list[Any] = []
    read = staticfiles_module._read_static_chunk

    def overwrite(handle: Any, limit: int) -> bytes:
        chunk = read(handle, limit)
        with file.open("r+b") as writer:
            writer.truncate(size + change)
        return chunk

    monkeypatch.setattr(staticfiles_module, "_read_static_chunk", overwrite)

    async def run() -> None:
        async def receive() -> dict[str, Any]:
            return {"type": "http.request", "body": b"", "more_body": False}

        async def send(message: Any) -> None:
            sent.append(message)

        scope = {"type": "http", "method": "GET", "path": "/static/file.bin", "query_string": b"", "headers": [(b"host", b"localhost")]}
        await app({**scope, "client": ("127.0.0.1", 5), "scheme": "http"}, receive, send)

    asyncio.run(run())
    announced = int(dict(sent[0]["headers"])[b"content-length"])
    delivered = sum(len(message["body"]) for message in sent[1:])
    assert announced == size
    assert (delivered == size, sent[-1]["more_body"] is False) == (complete, complete)
    assert delivered <= size


@pytest.mark.parametrize("status", [100, 101, 103, 199])
def test_a_status_without_a_response_is_refused(status: int) -> None:
    app = _app()
    app.get("/")(lambda: ("", status))
    assert app.test_client().get("/").status_code == 500
    with pytest.raises(ValueError, match="between 200 and 599"):
        Response(b"", status_code=status)


@pytest.mark.parametrize(("number", "status"), [("9" * 400, 404), ("9" * 400 + ".5", 404), ("9" * 308, 200), ("1.5", 200)])
def test_a_path_number_out_of_range_does_not_match(number: str, status: int) -> None:
    app = _app()
    app.get("/price/<float:amount>")(lambda amount: {"amount": amount})
    assert app.test_client().get(f"/price/{number}").status_code == status


# --- Rate limits ---


async def _async_key(request: Request) -> str:
    return "key"


class _AsyncKey:
    async def __call__(self, request: Request) -> str:
        return "key"


def _generator_key(request: Request) -> Generator[str]:
    yield "key"


@pytest.mark.parametrize("key_func", [_async_key, _AsyncKey(), functools.partial(_async_key), _generator_key])
def test_an_async_rate_limit_key_is_refused_at_registration(key_func: Any) -> None:
    with pytest.raises(TypeError, match="key_func must be a plain function"):
        _app().ratelimit(1, per=60, key_func=key_func)


def test_an_awaitable_rate_limit_key_is_never_used_as_a_key() -> None:
    app = _app()

    def hidden(request: Request) -> Any:
        return _async_key(request)

    app.get("/hidden")(app.ratelimit(1, per=60, key_func=hidden)(lambda: "ok"))
    app.get("/plain")(app.ratelimit(1, per=60, key_func=lambda request: request.headers.get("x-user"))(lambda: "ok"))
    client = app.test_client()
    assert client.get("/hidden").status_code == 500
    assert [client.get("/plain", headers={"x-user": user}).status_code for user in "aab"] == [200, 429, 200]


@pytest.mark.parametrize("with_hook", [False, True])
def test_a_shared_response_never_carries_what_belongs_to_one_client(with_hook: bool) -> None:
    app, shared = _app(), Response.text("shared")
    seen: list[str | None] = []
    if with_hook:

        @app.after_request
        def remember(request: Request, response: Response) -> None:
            seen.append(response.headers.get("ratelimit-remaining"))

    app.get("/limited")(app.ratelimit(5, per=60)(lambda: shared))
    app.get("/free")(lambda: shared)
    client = app.test_client()
    limited = [client.get("/limited").headers["ratelimit-remaining"] for _ in range(3)]
    free = client.get("/free", headers={"x-user": "bob"})
    assert limited == ["4", "3", "2"]
    assert "ratelimit-remaining" not in free.headers
    assert (dict(shared.headers).keys(), shared.cookies) == ({"content-type", "content-length"}, [])
    assert seen == ([*limited, None] if with_hook else [])


def test_hooks_get_the_returned_object_and_teardown_may_still_change_it() -> None:
    app, shared = _app(), Response.text("closed", status_code=503)
    same: list[bool] = []
    ran: list[str] = []

    @app.after_request
    def check(request: Request, response: Response) -> None:
        same.append(response is shared)

    async def reply() -> AsyncGenerator[Response]:
        response = Response.text("ok")
        yield response
        response.headers["server-timing"] = "db;dur=5"
        response.add_task(ran.append, "mail")

    @app.get("/")
    @app.ratelimit(5, per=60)
    def endpoint(response: Annotated[Response, Depends(reply, scope="function")]) -> Response:
        return response

    app.get("/closed")(lambda: shared)
    app.before_request(lambda request: shared if request.path == "/early" else None)
    client = app.test_client()
    response = client.get("/")
    assert (response.headers["server-timing"], response.headers["ratelimit-remaining"], ran) == ("db;dur=5", "4", ["mail"])
    assert [client.get(path).status_code for path in ("/closed", "/early")] == [503, 503]
    assert same == [False, True, True]


def test_a_failing_hook_leaves_no_rate_limit_on_a_shared_response() -> None:
    app, shared = _app(), Response.text("shared")

    @app.after_request
    def fail(request: Request, response: Response) -> None:
        raise RuntimeError("hook failed")

    app.get("/")(app.ratelimit(5, per=60)(lambda: shared))
    assert app.test_client().get("/").status_code == 500
    assert "ratelimit-remaining" not in shared.headers


def test_hooks_see_the_rate_limit_and_errors_do_not_carry_it() -> None:
    app = _app()
    seen: list[str | None] = []

    @app.after_request
    def read(request: Request, response: Response) -> None:
        seen.append(response.headers.get("ratelimit-remaining"))

    app.get("/")(app.ratelimit(5, per=60)(lambda: "ok"))
    assert app.test_client().get("/").headers["ratelimit-remaining"] == "4"
    assert seen == ["4"]

    failing = _app()

    async def breaks() -> AsyncGenerator[None]:
        yield
        abort(418)

    @failing.get("/")
    @failing.ratelimit(5, per=60)
    def endpoint(value: Annotated[None, Depends(breaks, scope="function")]) -> str:
        return "ok"

    response = failing.test_client().get("/")
    assert (response.status_code, "ratelimit-remaining" in response.headers) == (418, False)


# --- Logs ---


def test_security_logs_name_the_route_and_not_the_secret_in_its_path(caplog: pytest.LogCaptureFixture) -> None:
    app = _app(CSRF_ENABLED=True, METRICS_ENABLED=True, METRICS_BEARER_TOKEN="m" * 32)

    @app.before_request
    def fail(request: Request) -> None:
        if request.method == "GET":
            raise RuntimeError("hook failed")

    app.route("/reset/<token>", methods=["GET", "POST"])(lambda token: "ok")
    client = app.test_client()
    with caplog.at_level(logging.WARNING, logger="flasgo"):
        client.post("/reset/SECRET-TOKEN")
        client.get("/reset/SECRET-TOKEN")
        client.post("/unknown/SECRET-TOKEN")
        client.get("/metrics")
    routes = [getattr(record, "route", None) for record in caplog.records]
    assert routes == ["/reset/<token>", "/reset/<token>", "<unmatched>", "/metrics"]
    assert "SECRET-TOKEN" not in repr([record.__dict__ for record in caplog.records])


# --- Messages ---


def _wrong_query(value: Annotated[int, Query(ge=1)]) -> str:  # ty: ignore[unknown-argument]
    return "ok"


def _wrong_depends(value: Annotated[str, Depends(_database, cache=False)]) -> str:  # ty: ignore[unknown-argument]
    return "ok"


@pytest.mark.parametrize("endpoint", [_wrong_query, _wrong_depends])
def test_a_wrong_marker_argument_is_named(endpoint: Callable[..., str]) -> None:
    with pytest.raises(TypeError, match=r"Could not evaluate the annotations of .*unexpected keyword argument"):
        _app().get("/")(endpoint)


# --- Development server ---


def test_the_reloader_gives_its_child_time_to_end_streams_before_a_second_signal(monkeypatch: pytest.MonkeyPatch) -> None:
    waited: list[float] = []

    class Child:
        def poll(self) -> None: ...

        def wait(self, timeout: float) -> None:
            waited.append(timeout)

    child: Any = Child()
    server_module._stop_reload_child(child, signalled=True)
    assert waited[0] > server_module._INTERRUPT_GRACE_SECONDS + 1
    assert inspect.signature(server_module._stop_reload_child).parameters["grace_seconds"].default > server_module._INTERRUPT_GRACE_SECONDS


@pytest.mark.parametrize(("sig", "grace"), [(signal.SIGINT, 3), (signal.SIGTERM, None)])
def test_only_ctrl_c_limits_how_long_open_streams_keep_the_server(monkeypatch: pytest.MonkeyPatch, sig: int, grace: int | None) -> None:
    seen: list[object] = []

    async def serve(self: uvicorn.Server, sockets: object = None) -> None:
        self.handle_exit(sig, None)
        seen.extend([self.should_exit, self.config.timeout_graceful_shutdown])

    monkeypatch.setattr(uvicorn.Server, "serve", serve)
    asyncio.run(run_dev_server(_app(), "127.0.0.1", 0))
    assert seen == [True, grace]
