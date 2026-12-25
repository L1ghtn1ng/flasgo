import json
from pathlib import Path

import pytest

from flasgo import Blueprint, Depends, Flasgo, HasScope, IsAuthenticated, RateLimitRule, User, cli
from flasgo.policy import compare_policy, deployment_issues


def test_nested_blueprints_preserve_auth_dependencies_and_url_generation() -> None:
    calls = []

    def audit() -> None:
        calls.append("audit")

    app = Flasgo(settings={"CSRF_ENABLED": False})
    app.register_auth_backend("users", lambda req: User(id="u", is_authenticated=True, scopes=frozenset({"read"})))
    api = Blueprint("api", url_prefix="/api", permissions=[IsAuthenticated()], backend="users")
    reports = Blueprint(
        "reports",
        url_prefix="/reports",
        permissions=[HasScope("read")],
        backend="users",
        dependencies=[Depends(audit)],
        rate_limits=[RateLimitRule(2, 60)],
    )

    @reports.get("/<int:report_id>", name="detail")
    def report(report_id: int) -> dict:
        """Return a report object containing the specified identifier.

        Parameters:
                report_id (int): The report identifier

        Returns:
                dict: A mapping containing the report identifier
        """
        return {"id": report_id}

    api.register_blueprint(reports)
    app.register_blueprint(api)
    assert app.url_for("api.reports.detail", report_id=3, q="a&b") == "/api/reports/3?q=a%26b"
    client = app.test_client()
    assert client.get("/api/reports/3").json() == {"id": 3}
    assert calls == ["audit"]
    app.register_auth_backend("users", lambda req: User(id="u", is_authenticated=True))
    assert client.get("/api/reports/3").status_code == 403
    assert calls == ["audit"]
    policy = app.policy_snapshot()["routes"][0]
    assert policy["permissions"] == [{"kind": "authenticated"}, {"kind": "scope", "scope": "read"}]


def test_blueprint_registration_is_atomic_and_does_not_modify_original_endpoint() -> None:
    app = Flasgo()
    group = Blueprint("private", permissions=[IsAuthenticated()], rate_limits=[RateLimitRule(2, 60)])

    @group.get("/first")
    def first() -> str:
        """Provide the string "first".

        Returns:
            str: The string "first".
        """
        return "first"

    @group.get("/second", public=True)
    def second() -> str:
        """Return the string "second"."""
        return "second"

    with pytest.raises(ValueError, match="public"):
        app.register_blueprint(group)
    assert app._routes == []
    assert app._route_auth == {}
    assert not hasattr(first, "__flasgo_rate_limits__")


def test_blueprint_cycles_and_duplicates_fail_without_partial_registration() -> None:
    group = Blueprint("api")
    child = Blueprint("child")
    group.register_blueprint(child)
    with pytest.raises(ValueError, match="cycles"):
        child.register_blueprint(group)
    group.get("/", public=True)(lambda: "ok")
    app = Flasgo()
    app.register_blueprint(group)
    before = app.policy_snapshot()
    with pytest.raises(ValueError, match="duplicate"):
        app.register_blueprint(group)
    assert app.policy_snapshot() == before


@pytest.mark.parametrize("value", ["../secret", "//evil.test", "a\\b", ".", "a/../b"])
def test_url_for_rejects_ambiguous_path_values(value: str) -> None:
    app = Flasgo()
    app.get("/<path:value>", name="file")(lambda value: value)
    with pytest.raises(ValueError, match=r"Unsafe URL parameter|safe relative URL"):
        app.url_for("file", value=value)


def test_policy_omits_secrets_and_detects_permission_change() -> None:
    """
    Verify that policy snapshots omit secrets and detect authorization changes.

    The test also confirms that unsupported policy snapshot schemas raise a `ValueError`.
    """
    app = Flasgo(settings={"SECRET_KEY": "do-not-export-this-secret-value-123456789"})

    @app.get("/private")
    @app.authorize(IsAuthenticated(), HasScope("read"))
    def private() -> str:
        """
        Provide the private route response.

        Returns:
                str: The string "ok".
        """
        return "ok"

    before = app.policy_snapshot()
    assert app.security.secret_key not in json.dumps(before)
    app.authorize(IsAuthenticated())(private)
    assert compare_policy(before, app.policy_snapshot())[0]["section"] == "routes"
    with pytest.raises(ValueError, match="schema_version=1"):
        compare_policy({"schema_version": 2}, app.policy_snapshot())


def test_deployment_check_distinguishes_declared_public_routes() -> None:
    app = Flasgo(settings={"SECRET_KEY": "k" * 32})
    app.get("/public", public=True)(lambda: "ok")
    assert deployment_issues(app) == []
    app.get("/implicit")(lambda: "ok")
    assert [issue.code for issue in deployment_issues(app)] == ["FG011"]


def test_cli_policy_snapshot_and_comparison(tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch) -> None:
    app = Flasgo(settings={"SECRET_KEY": "k" * 32})
    app.get("/", public=True)(lambda: "ok")
    monkeypatch.setattr(cli, "load_app", lambda *args, **kwargs: app)
    assert cli.main(["routes", "unused", "--json"]) == 0
    snapshot = capsys.readouterr().out
    file = tmp_path / "policy.json"
    file.write_text(snapshot)
    assert cli.main(["check", "unused", "--deploy", "--against", str(file), "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["passed"]
    app.security.csrf_enabled = False
    assert cli.main(["check", "unused", "--against", str(file), "--json"]) == 1
    assert json.loads(capsys.readouterr().out)["changes"]


@pytest.mark.parametrize("target", ["app", "blueprint"])
def test_single_string_methods_are_rejected(target: str) -> None:
    """``methods="POST"`` would otherwise register the methods P, O, S and T."""
    owner = Flasgo() if target == "app" else Blueprint("api")

    with pytest.raises(TypeError, match=r"sequence of method names such as \('POST',\)"):

        @owner.route("/submit", methods="POST")
        def submit() -> str:
            return "ok"


def test_duplicate_route_names_are_rejected_at_registration() -> None:
    """Duplicates used to register fine and then break the next, unrelated blueprint registration."""
    app = Flasgo()
    app.add_route("/a", lambda: "a", name="dup")

    with pytest.raises(ValueError, match="'dup' is a duplicate"):
        app.add_route("/b", lambda: "b", name="dup")
    with pytest.raises(ValueError, match="'dup' is a duplicate"):
        app.add_websocket_route("/ws", lambda websocket: None, name="dup")

    unrelated = Blueprint("other", url_prefix="/other")
    unrelated.add_route("/c", lambda: "c", name="c")
    app.register_blueprint(unrelated)
    assert app.url_for("other.c") == "/other/c"


def test_url_for_encodes_literal_segments_and_skips_none_query_values() -> None:
    app = Flasgo()

    @app.get("/café/<int:item_id>", name="item")
    def item(item_id: int) -> str:
        return str(item_id)

    assert app.url_for("item", item_id=3, q=None, sort="a b") == "/caf%C3%A9/3?sort=a+b"


@pytest.mark.parametrize(
    ("path", "message"),
    [
        ("/<a>/<int:a>", "repeats a parameter name"),
        ("/items/<int: id>", "malformed"),
        ("/items/<id", "malformed"),
        ("/items/<bogus:id>", "Unknown route converter"),
    ],
)
def test_malformed_route_placeholders_are_rejected(path: str, message: str) -> None:
    app = Flasgo()
    with pytest.raises(ValueError, match=message):
        app.get(path)(lambda **_: "ok")
