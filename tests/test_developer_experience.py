"""Mistakes that used to pass without an error, and behaviour that surprised people who came from other frameworks."""

import io
import json
import logging
import os
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Annotated, Any, cast
from uuid import UUID

import pytest

from flasgo import (
    Blueprint,
    Body,
    Depends,
    Flasgo,
    Form,
    HasScope,
    HTTPException,
    JinjaTemplates,
    Request,
    Response,
    ServerSideSessions,
    UploadedFile,
    User,
    WebSocket,
    abort,
    bearer_token_backend,
    cli,
    session,
)
from flasgo import app as app_module
from flasgo.logging import configure_logging
from flasgo.policy import deployment_issues
from flasgo.security import SecurityConfig
from flasgo.settings import Settings
from flasgo.stores import MemoryStore
from flasgo.testing import WebSocketHandshakeError


def _app(**settings: Any) -> Flasgo:
    return Flasgo(settings={"SECRET_KEY": "k" * 40, "CSRF_ENABLED": False, "SESSION_COOKIE_SECURE": False, **settings})


@pytest.fixture
def log() -> Any:
    output = io.StringIO()
    logger = configure_logging(stream=output)
    yield output
    logger.handlers.clear()


# Access checks


@pytest.mark.parametrize("owner", ["app", "blueprint"])
def test_authorize_without_parentheses_is_rejected_in_both_orders(owner: str) -> None:
    app = _app()
    routes = app if owner == "app" else Blueprint("pages")

    def edit(request: Request, id: str) -> str:
        return "secret " + id

    routes.get("/above/<id>")(edit)
    with pytest.raises(TypeError, match=r"'edit' is an endpoint.*@app.authorize\(\) with parentheses"):
        app.authorize(cast(Any, edit))

    def other(request: Request, id: str) -> str:
        return "secret " + id

    unapplied = cast(Any, app.authorize(cast(Any, other)))
    with pytest.raises(TypeError, match=r"serve a decorator.*@app.authorize\(\) with parentheses"):
        routes.get("/below/<id>")(unapplied)


def test_a_function_may_still_be_a_permission() -> None:
    app = _app()

    @app.get("/")
    @app.authorize(lambda request, user: request.query_params.get("key") == ["1"])
    def endpoint() -> str:
        return "ok"

    client = app.test_client()
    assert [client.get("/").status_code, client.get("/?key=1").status_code] == [401, 200]


def test_returned_http_exceptions_keep_their_status() -> None:
    app = _app()
    app.before_request(lambda request: HTTPException(401, "login") if request.path == "/hook" else None)
    app.get("/")(lambda: HTTPException(403, "no", {"x-reason": "a"}))
    app.get("/hook")(lambda: "secret")
    client = app.test_client()
    denied = client.get("/")
    assert (denied.status_code, denied.text, denied.headers["x-reason"]) == (403, "no", "a")
    assert (client.get("/hook").status_code, client.get("/hook").text) == (401, "login")


@pytest.mark.parametrize("server_side", [False, True])
def test_logout_before_abort_is_kept_but_other_changes_are_not(server_side: bool) -> None:
    app = Flasgo(
        settings={"CSRF_ENABLED": False, "SESSION_COOKIE_SECURE": False},
        session_backend=ServerSideSessions(MemoryStore()) if server_side else None,
    )

    @app.get("/login")
    def login() -> str:
        session()["user"] = "alice"
        return "ok"

    @app.get("/logout")
    def logout() -> None:
        session().clear()
        abort(401, "signed out")

    @app.get("/raise-role")
    def raise_role() -> None:
        session()["user"] = "admin"
        abort(400)

    @app.get("/crash")
    def crash() -> None:
        session().clear()
        raise RuntimeError("bug")

    @app.get("/me")
    def me() -> str:
        return session().get("user", "nobody")

    client = app.test_client()
    client.get("/login")
    stolen = client.cookies
    assert client.get("/raise-role").status_code == 400
    assert client.get("/crash").status_code == 500
    assert client.get("/me").text == "alice"
    assert client.get("/logout").status_code == 401
    assert client.get("/me").text == "nobody"
    if server_side:
        cookie = "; ".join(f"{name}={value}" for name, value in stolen.items())
        assert app.test_client().get("/me", headers={"cookie": cookie}).text == "nobody"


def test_abort_denies_a_websocket_handshake_with_its_status() -> None:
    app = _app(WEBSOCKET_ALLOW_MISSING_ORIGIN=True)

    @app.websocket("/room")
    async def room(websocket: WebSocket) -> None:
        if websocket.query_params.get("key") != ["1"]:
            abort(404, "no such room")
        await websocket.accept()
        await websocket.send_text("hello")

    @app.websocket("/odd")
    async def odd(websocket: WebSocket) -> None:
        abort(200)

    with app.test_client() as client:
        for path, status in (("/room", 404), ("/odd", 500)):
            with pytest.raises(WebSocketHandshakeError) as denied, client.websocket_connect(path):
                pass
            assert denied.value.status_code == status
        with client.websocket_connect("/room?key=1") as websocket:
            assert websocket.receive_text() == "hello"


# Mistakes that are reported when the application starts


@pytest.mark.parametrize("wrong", [404, lambda request, error: None, int])
def test_errorhandler_needs_an_exception_class(wrong: Any) -> None:
    with pytest.raises(TypeError, match="needs an exception class"):
        _app().errorhandler(wrong)


def test_route_decorators_need_a_path() -> None:
    app = _app()
    for decorator in (app.get, app.route, app.websocket, Blueprint("b").post):
        with pytest.raises(TypeError, match="needs a path"):
            decorator(cast(Any, lambda: "ok"))


@dataclass
class _Item:
    name: str = "a"
    file: UploadedFile | None = None


@pytest.mark.parametrize("annotation", [_Item, _Item | None, UploadedFile, dict, dict[str, int], Mapping[str, Any]], ids=str)
def test_types_that_only_a_body_can_hold_need_a_marker(annotation: Any) -> None:
    def endpoint(item: Any) -> str:
        return "ok"

    endpoint.__annotations__["item"] = annotation
    with pytest.raises(TypeError, match=r"'item' on 'endpoint' would be read from the query.*Annotated\[T, Body\(\)\]"):
        _app().post("/")(endpoint)


def test_marked_and_optional_models_are_still_accepted() -> None:
    app = _app()

    @app.post("/body")
    def body(item: Annotated[dict[str, int], Body()]) -> dict[str, int]:
        return item

    @app.post("/form")
    def form(item: Annotated[_Item, Form()]) -> str:
        return item.name

    @app.get("/optional")
    def optional(item: _Item | None = None) -> str:
        return str(item)

    client = app.test_client()
    assert client.post("/body", json={"a": 1}).json() == {"a": 1}
    assert client.post("/form", data={"name": "b"}).text == "b"
    assert client.get("/optional").text == "None"


def test_routes_added_to_a_registered_blueprint_cause_a_warning() -> None:
    app, pages = _app(), Blueprint("pages")
    pages.get("/a")(lambda: "a")
    app.register_blueprint(pages)
    with pytest.warns(RuntimeWarning, match="'pages' is already registered.*'/b'"):
        pages.get("/b", name="b")(lambda: "b")


def test_unknown_settings_and_a_missing_key_are_reported(log: io.StringIO) -> None:
    app = Flasgo(settings={"SESSION_COOKIE_SAMESITE": "Strict", "MAX_CONTENT_LENGTH": 5, "ALOWED_HOSTS": {"a"}, "MY_SETTING": 1})
    app.get("/", public=True)(lambda: "ok")
    issues = {issue.code: issue.message for issue in deployment_issues(app)}
    assert set(issues) == {"FG012", "FG013"}
    messages = [issue.message for issue in deployment_issues(app) if issue.code == "FG013"]
    assert [message.split("use ")[1] for message in messages] == [
        "SESSION_COOKIE_SAME_SITE.",
        "MAX_REQUEST_BODY_BYTES.",
        "ALLOWED_HOSTS.",
    ]
    assert app.settings.get("MY_SETTING") == 1
    with app.test_client():
        pass
    assert "secret-key-not-configured" in log.getvalue()
    assert log.getvalue().count("event=unknown-setting") == 3
    assert app.security.secret_key not in log.getvalue()

    configured = _app(MY_SETTING=1)
    configured.get("/", public=True)(lambda: "ok")
    assert {issue.code for issue in deployment_issues(configured)} == {"FG003", "FG004"}


# URLs


def test_one_function_for_several_methods_has_one_url() -> None:
    app, auth = _app(), Blueprint("auth", url_prefix="/auth")

    for routes in (app, auth):

        @routes.get("/login")
        @routes.post("/login")
        def login() -> str:
            return "ok"

    app.register_blueprint(auth)
    assert (app.url_for("login"), app.url_for("auth.login")) == ("/login", "/auth/login")
    assert app.test_client().post("/auth/login").text == "ok"
    with pytest.raises(ValueError, match="No route is named 'logn'"):
        app.url_for("logn")
    app.get("/other")(login)
    with pytest.raises(ValueError, match=r"exactly one path.*'/login', '/other'"):
        app.url_for("login")
    with pytest.raises(ValueError, match=r"'auth\.login' is a duplicate"):
        app.get("/elsewhere", name="auth.login")(lambda: "x")


def test_a_blueprint_can_serve_its_prefix() -> None:
    app, users = _app(), Blueprint("users", url_prefix="/users")
    users.get("", name="index")(lambda: "all")
    app.register_blueprint(users)
    assert app.test_client().get("/users").text == "all"
    with pytest.raises(ValueError, match="must start with '/'"):
        Blueprint("root").get("", name="index")(lambda: "all")


# Logs


def test_the_log_says_what_went_wrong(log: io.StringIO) -> None:
    app = _app(DEBUG=True, CSRF_ENABLED=True)

    @app.get("/items/<int:id>")
    def item(id: int) -> str:
        raise RuntimeError("bug")

    @app.get("/big")
    def big() -> str:
        session()["cart"] = "x" * 5_000
        return "ok"

    @app.get("/small")
    def small() -> str:
        session()["cart"] = "x"
        return "ok"

    client = app.test_client()
    client.get("/items/1")
    assert "RuntimeError: bug" in log.getvalue()
    assert "route=/items/<int:id>" in log.getvalue()
    client.get("/small")
    assert "session-cookie-too-large" not in log.getvalue()
    client.get("/big")
    assert "session-cookie-too-large" in log.getvalue()
    client.post("/big", headers={"origin": "https://localhost"})
    assert "outcome=origin" in log.getvalue()
    client.post("/big", headers={"origin": "http://localhost"})
    assert "outcome=token" in log.getvalue()


def test_template_errors_are_logged_in_debug_mode(log: io.StringIO, tmp_path: Path) -> None:
    (tmp_path / "page.html").write_text("{{ missing }}")
    app = _app(DEBUG=True)
    app.configure_templates(tmp_path)
    app.get("/")(lambda: app.render_template("page.html"))
    assert app.test_client().get("/").status_code == 500
    assert "UndefinedError" in log.getvalue()


def test_clients_cannot_add_text_to_the_route_field(log: io.StringIO) -> None:
    app = _app()
    app.get("/")(lambda: "ok")
    logging.getLogger("flasgo").setLevel("DEBUG")
    app.test_client().get("/", headers={"host": "evil.example"})
    app.test_client().get("/<script>alert(1)</script>%0ainfo", headers={"host": "evil.example"})
    assert "invalid" in log.getvalue() or "host" in log.getvalue()
    assert "alert(1)" not in log.getvalue()
    assert "\ninfo" not in log.getvalue().replace("\ninfo ", "")


# Responses, templates, and the test client


def test_common_values_inside_a_dictionary_can_be_sent() -> None:
    app = _app()
    app.get("/")(lambda: {"at": datetime(2026, 1, 2, tzinfo=UTC), "id": UUID(int=1), "tags": {"a"}})
    app.get("/bad")(lambda: {"x": object()})
    client = app.test_client()
    assert client.get("/").json() == {"at": "2026-01-02T00:00:00+00:00", "id": str(UUID(int=1)), "tags": ["a"]}
    assert client.get("/bad").status_code == 500


def test_templates_reload_only_in_debug_mode(tmp_path: Path) -> None:
    page = tmp_path / "page.html"
    for debug, expected in ((True, "new"), (False, "old")):
        page.write_text("old")
        app = _app(DEBUG=debug)
        app.configure_templates(tmp_path)
        assert app.render_template("page.html") == "old"
        page.write_text("new")
        page.touch()
        os.utime(page, (1, 1))
        assert app.render_template("page.html") == expected


def test_templates_given_to_the_constructor_have_url_for(tmp_path: Path) -> None:
    (tmp_path / "page.html").write_text("{{ url_for('home') }}")
    app = Flasgo(templates=JinjaTemplates(tmp_path))
    app.get("/home", name="home")(lambda: "x")
    assert app.render_template("page.html") == "/home"
    own = Flasgo(templates=JinjaTemplates(tmp_path, globals={"url_for": cast(Callable[..., Any], lambda name: "own")}))
    assert own.render_template("page.html") == "own"


def test_test_client_headers_are_found_in_any_case() -> None:
    app = _app()
    app.get("/")(lambda: Response.json({}, headers={"X-Internal": "1"}))
    headers = app.test_client().get("/").headers
    assert "X-Internal" in headers
    assert headers.get("X-INTERNAL") == "1"
    assert json.dumps(dict(headers))


@pytest.mark.parametrize("name", ["bob ", "\tbob", " bob \t"])
def test_spaces_around_a_header_value_are_removed(name: str) -> None:
    """Servers refuse them after the handler has finished, and close the connection without an answer."""
    app = _app()
    app.get("/")(lambda: Response.text("hi", headers={"x-name": name, "x-empty": "", "x-inner": "a b"}))
    headers = app.test_client().get("/").headers
    assert (headers["x-name"], headers["x-empty"], headers["x-inner"]) == ("bob", "", "a b")


def test_test_client_keeps_every_cookie_that_a_browser_keeps() -> None:
    app = _app()

    @app.get("/")
    def page(request: Request) -> Response:
        response = Response.json(request.cookies)
        if "a" not in request.cookies:
            response.set_cookie("prefs", '{"a":1}')
            response.set_cookie("a", "1", max_age=60)
            response.set_cookie("gone", "1", max_age=0)
        return response

    client = app.test_client()
    client.get("/")
    assert client.cookies["prefs"] == '{"a":1}'
    assert client.get("/").json()["prefs"] == '{"a":1}'
    assert set(client.cookies) >= {"prefs", "a"}
    assert "gone" not in client.cookies


# Scopes and sessions


def test_scopes_given_as_one_string_are_compared_as_words() -> None:
    app = _app()
    users = {"reader": "read non-admin", "admin": "read admin"}
    app.register_auth_backend("text", bearer_token_backend(lambda token: User(token, True, scopes=cast(Any, users[token]))))
    app.get("/")(app.authorize(HasScope("admin"), backend="text")(lambda: "secret"))
    client = app.test_client()
    assert client.get("/", headers={"authorization": "Bearer reader"}).status_code == 403
    assert client.get("/", headers={"authorization": "Bearer admin"}).status_code == 200


def test_server_side_sessions_name_the_problem(log: io.StringIO) -> None:
    app = Flasgo(settings={"CSRF_ENABLED": False}, session_backend=ServerSideSessions(MemoryStore()))

    @app.get("/")
    def page() -> str:
        session()["at"] = datetime.now(UTC)
        return "ok"

    assert app.test_client().get("/").status_code == 500
    assert "TypeError: Session data must be JSON data" in log.getvalue()


# Settings


@pytest.mark.parametrize(
    ("name", "value", "error"),
    [
        ("SECURITY_FAILURE_RATE_LIMIT", "10", TypeError),
        ("SECURITY_FAILURE_RATE_LIMIT", None, TypeError),
        ("MAX_REQUEST_BODY_BYTES", "1000", TypeError),
        ("REQUEST_READ_TIMEOUT_SECONDS", float("nan"), ValueError),
        ("ALLOWED_HOSTS", "localhost", TypeError),
        ("API_SERVERS", "https://a.example", TypeError),
        ("DOCS_PATH", None, TypeError),
    ],
)
def test_settings_with_a_wrong_type_are_named(name: str, value: Any, error: type[Exception]) -> None:
    with pytest.raises(error, match=f"^{name} must be"):
        _app(**{name: value})


@pytest.mark.parametrize(
    ("name", "value", "error"),
    [
        ("security_failure_rate_limit", float("nan"), ValueError),  # Requests to protected routes waited forever.
        ("security_failure_window_seconds", float("-inf"), ValueError),
        ("security_failure_rate_limit", "10", TypeError),
        ("allowed_hosts", "localhost", TypeError),
        ("csrf_safe_methods", "GET", TypeError),
    ],
)
def test_security_config_is_checked_like_settings(name: str, value: Any, error: type[Exception]) -> None:
    with pytest.raises(error, match=f"^{name} must be"):
        Flasgo(security=SecurityConfig(**{name: value}))


def test_security_config_still_accepts_valid_values() -> None:
    config = SecurityConfig(
        security_failure_rate_limit=2,
        request_read_timeout_seconds=5,
        allowed_hosts=cast(Any, ["localhost"]),
        csrf_safe_methods=cast(Any, ("GET", "HEAD")),
    )
    app = Flasgo(security=config)
    app.get("/")(app.authorize()(lambda: "secret"))
    client = app.test_client()
    assert [client.get("/", headers={"host": "localhost"}).status_code for _ in range(3)] == [401, 401, 429]


def test_other_collections_and_numbers_are_still_accepted() -> None:
    app = _app(ALLOWED_HOSTS=["localhost"], CSRF_TRUSTED_ORIGINS=("https://a.example",), REQUEST_READ_TIMEOUT_SECONDS=5)
    app.get("/")(lambda: "ok")
    assert app.test_client().get("/", headers={"host": "localhost"}).status_code == 200


def test_settings_classes_that_would_be_ignored_are_rejected() -> None:
    class Production(Settings):
        SECRET_KEY = "p" * 40

    @dataclass
    class Declared(Settings):
        SECRET_KEY: str = "d" * 40

    with pytest.raises(TypeError, match=r"Production sets \['SECRET_KEY'\].*Pass the class itself"):
        Flasgo(settings=Production())
    assert Flasgo(settings=Production).security.secret_key == "p" * 40
    assert Flasgo(settings=Declared()).security.secret_key == "d" * 40


def test_routes_with_braces_cause_a_warning() -> None:
    app = _app()
    with pytest.warns(RuntimeWarning, match=r"'/items/\{id\}' matches the braces literally"):
        app.get("/items/{id}")(lambda: "ok")


# API documentation


def test_documented_responses_match_the_real_ones() -> None:
    app = _app(ENABLE_DOCS=True)

    def mixed() -> Response | dict[str, int]:
        return {"a": 1}

    def text_or_data() -> str | tuple[dict[str, int], int]:
        return {"a": 1}, 201

    def optional() -> dict[str, int] | None:
        return None

    app.get("/mixed")(mixed)
    app.get("/text")(text_or_data)
    app.get("/optional")(optional)
    app.get("/model", response_model=str)(lambda: "hi")
    paths = app.openapi_spec()["paths"]
    content = {path: item["get"]["responses"]["200"]["content"] for path, item in paths.items()}
    assert content["/mixed"] == {"application/json": {"schema": {"type": "object", "additionalProperties": {"type": "integer"}}}}
    assert set(content["/text"]) == {"application/json", "text/plain"}
    assert content["/text"]["application/json"] == content["/mixed"]["application/json"]
    assert set(content["/optional"]) == {"application/json"}
    assert set(content["/model"]) == {"application/json"}
    assert app.test_client().get("/model").headers["content-type"].startswith("application/json")


def test_check_reports_documentation_that_cannot_be_served(capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch) -> None:
    def page(limit: int = 20) -> int:
        return limit

    def items(size: Annotated[int, Depends(page)], limit: int | None = None) -> str:
        return "ok"

    def check(app: Flasgo) -> tuple[int, str]:
        monkeypatch.setattr(cli, "load_app", lambda *args, **kwargs: app)
        code = cli.main(["check", "unused"])
        captured = capsys.readouterr()
        return code, captured.out + captured.err

    conflicting = _app(ENABLE_DOCS=True)
    conflicting.get("/items", public=True)(items)
    code, output = check(conflicting)
    assert code == 1
    assert "duplicate query parameter 'limit' of '/items'" in output
    code, output = check(_app(ENABLE_DOCS=True, DOCS_AUTH_BACKEND="nope"))
    assert code == 1
    assert "missing authentication backend: nope" in output

    fine = _app(ENABLE_DOCS=True)
    fine.get("/login", public=True, name="login")(lambda: "ok")
    fine.post("/login", public=True, name="login")(lambda: "ok")
    assert check(fine)[0] == 0


def test_output_to_an_unusable_path_is_one_line(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(cli, "load_app", lambda *args, **kwargs: _app())
    with pytest.raises(SystemExit, match="Cannot write"):
        cli.main(["openapi", "unused", "-o", str(tmp_path)])


# Development server


def test_ctrl_c_ends_the_development_server_quietly(monkeypatch: pytest.MonkeyPatch) -> None:
    async def interrupted(*args: Any, **kwargs: Any) -> None:
        raise KeyboardInterrupt

    async def broken(*args: Any, **kwargs: Any) -> None:
        raise OSError("port in use")

    monkeypatch.setattr(app_module, "run_dev_server", interrupted)
    _app().run()
    monkeypatch.setattr(app_module, "run_dev_server", broken)
    with pytest.raises(OSError, match="port in use"):
        _app().run()
