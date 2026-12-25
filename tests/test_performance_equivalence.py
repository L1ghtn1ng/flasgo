"""Fast paths must accept and reject exactly what the straightforward implementations do."""

import asyncio
from collections.abc import Callable
from dataclasses import dataclass
from enum import IntEnum, StrEnum
from typing import Annotated

import pytest

from benchmarks import requests as request_benchmark
from flasgo import Flasgo, Response
from flasgo.response import _validate_header, _validate_set_cookie
from flasgo.security import host_is_allowed
from flasgo.validation import RequestValidationError, ValidationBudget, validate_text_values, validate_value


def _rejected(check: Callable[..., object], *args: str) -> bool:
    try:
        check(*args)
    except ValueError:
        return True
    return False


def test_header_and_cookie_values_reject_exactly_the_unsafe_characters() -> None:
    """Every control character and unencodable character is refused wherever it appears in the value."""
    for code in [*range(0x180), 0x2028, 0xD800, 0x1F600]:
        char = chr(code)
        control = code < 0x20 or code == 0x7F
        for value in (char, f"{char}a", f"a{char}b", f"a{char}", f"{'a' * 5000}{char}"):
            assert _rejected(_validate_header, "x-test", value) is ((control and char != "\t") or code > 0xFF), hex(code)
            assert _rejected(_validate_header, "Set-Cookie", value) is (control or code > 0xFF), hex(code)
            assert _rejected(_validate_set_cookie, value) is (control or code > 0xFF), hex(code)


def test_header_injection_is_refused_after_construction() -> None:
    """Values set after the response was built are still checked before anything is sent."""
    response = Response.text("ok")
    response.headers["x-test"] = "a\r\nset-cookie: evil=1"
    with pytest.raises(ValueError, match="Invalid header value"):
        response.prepare()
    response = Response.text("ok")
    response.cookies.append("a=1\r\nx-evil: 1")
    with pytest.raises(ValueError, match="Invalid Set-Cookie value"):
        response.prepare()


def test_skipping_routes_by_literal_prefix_does_not_change_matching() -> None:
    """The prefix filter agrees with matching every route, for hits, 404s, and 405 method sets."""
    app = Flasgo()

    def endpoint(**_values: object) -> str:
        return "ok"

    for path, methods in (
        ("/", ["GET"]),
        ("/users", ["GET"]),
        ("/users", ["POST"]),
        ("/users/me", ["GET"]),
        ("/users/<int:user_id>", ["GET", "DELETE"]),
        ("/users/<user_id>", ["PATCH"]),
        ("/a.b+c/<name>", ["GET"]),
        ("/files/<path:rest>", ["GET"]),
        ("/v<int:major>.<int:minor>/x", ["GET"]),
        ("/x/<first>-<second>", ["GET"]),
        ("/<page>", ["PUT"]),
    ):
        app.add_route(path, endpoint, methods=methods)

    paths = ["", "/", "//", "/users", "/users/", "/users/me", "/users/mex", "/users/7", f"/users/{'9' * 5000}", "/Users", "/user"]
    paths += ["/a.b+c/z", "/aXb+c/z", "/files/", "/files/a/b", "/v1.2/x", "/v1.2", "/x/a-b-c", "/x/a", "/page", "/users\n", "users"]
    for path in paths:
        for method in ("GET", "get", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"):
            expected = next((found for route in app._routes if (found := route.match(path, method)) is not None), None)
            allowed = set() if expected else {name for route in app._routes if route.path_matches(path) for name in route.methods}
            assert app._match_route(path, method) == (expected, allowed), (method, path)


class _Number(IntEnum):
    ONE = 1


class _Text(StrEnum):
    A = "a"


@pytest.mark.parametrize(
    ("annotation", "value", "valid"),
    [
        (str, "a", True),
        (str, _Text.A, True),
        (str, 1, False),
        (str, None, False),
        (int, 1, True),
        (int, _Number.ONE, True),
        (int, True, False),
        (int, 1.0, False),
        (int, "1", False),
        (float, 1, True),
        (float, True, False),
        (float, float("nan"), False),
        (float, float("inf"), False),
        (float, 10**400, False),
        (bool, True, True),
        (bool, 1, False),
        (bool, "true", False),
        (Annotated[int, "metadata"], 1, True),
        (Annotated[int, "metadata"], True, False),
        (_Number, 1, True),
        (_Number, True, False),
        (_Text, "a", True),
        (_Text, "b", False),
    ],
    ids=lambda item: repr(item)[:40],
)
def test_scalar_validation_stays_strict(annotation: object, value: object, valid: bool) -> None:
    """JSON values are never coerced between types, including bool and int, which Python treats as equal."""
    if valid:
        assert validate_value(annotation, value, location=("body",)) == value
    else:
        with pytest.raises(RequestValidationError):
            validate_value(annotation, value, location=("body",))


@pytest.mark.parametrize(
    ("annotation", "text"),
    [(int, "1_000"), (int, " 1"), (int, "\u0661"), (int, "9" * 5000), (float, "nan"), (bool, "yes")],
    ids=lambda item: ascii(item)[:40],
)
def test_text_scalars_stay_strict(annotation: object, text: str) -> None:
    """Query and form text accepts plain decimal numbers only."""
    with pytest.raises(RequestValidationError):
        validate_text_values(annotation, [text], location=("query", "value"))


def test_scalars_still_consume_the_validation_budget() -> None:
    """The work and depth limits that bound hostile payloads apply to the scalar fast path."""
    with pytest.raises(RequestValidationError) as work:
        validate_value(list[int], [1] * 10, location=("body",), budget=ValidationBudget(max_work=5))
    assert work.value.issues[0].code == "validation_limit"
    with pytest.raises(RequestValidationError) as depth:
        validate_value(list[list[int]], [[1]], location=("body",), budget=ValidationBudget(max_depth=1))
    assert depth.value.issues[0].code == "validation_limit"


def test_allowed_host_changes_apply_immediately() -> None:
    """Caching normalized patterns must not cache the decision for a host."""
    hosts = {"Example.com."}
    assert host_is_allowed("example.com", allowed_hosts=hosts)
    assert not host_is_allowed("api.example.com", allowed_hosts=hosts)
    hosts.add(".example.com")
    assert host_is_allowed("api.example.com", allowed_hosts=hosts)
    assert not host_is_allowed("evilexample.com", allowed_hosts=hosts)
    hosts.clear()
    assert not host_is_allowed("example.com", allowed_hosts=hosts)


@dataclass
class _Model:
    name: str
    count: int = 0


def test_model_errors_name_the_same_fields() -> None:
    """Field errors keep their location, code, and order."""
    with pytest.raises(RequestValidationError) as error:
        validate_value(list[_Model], [{"name": "a"}, {"name": 1, "count": "2", "extra": 1}], location=("body",))
    assert [(issue.location, issue.code) for issue in error.value.issues] == [
        (("body", 1, "extra"), "unknown_field"),
        (("body", 1, "name"), "type_error"),
        (("body", 1, "count"), "type_error"),
    ]


@pytest.mark.parametrize("name", request_benchmark.SCENARIOS)
def test_request_benchmark_scenarios_reach_their_handlers(name: str) -> None:
    """Each benchmark scenario passes the security checks and returns its expected status."""
    app = request_benchmark.build_app()
    assert asyncio.run(request_benchmark.measure(app, request_benchmark.SCENARIOS[name], seconds=0.001, rounds=1)) > 0
