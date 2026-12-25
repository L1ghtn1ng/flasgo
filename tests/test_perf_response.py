"""The fast acceptance paths for headers and cookies must never accept what the per-item checks reject."""

import asyncio
from collections.abc import Callable
from typing import Any

import pytest

from flasgo import Response
from flasgo.response import HTTP_TOKEN_RE, ResponseHeaders, _all_headers_plain, _validate_header
from flasgo.security import build_set_cookie

_CODES = [*range(0x180), 0x2028, 0xD800, 0xFF10, 0x1F600]


def _accepts(check: Callable[..., Any], *args: Any) -> bool:
    try:
        check(*args)
    except ValueError:
        return False
    return True


@pytest.mark.parametrize("template", ["{}", "a{}", "{}a", "a{}b"])
def test_fast_header_check_only_accepts_valid_headers(template: str) -> None:
    """Every character, at every position, in a value, a Set-Cookie value, and a name."""
    for code in _CODES:
        text = template.format(chr(code))
        for name, value in ((text.lower(), "ok"), ("x-test", text), ("set-cookie", text)):
            valid = _accepts(_validate_header, name, value)
            for headers in ({name: value}, {"x-first": "1", name: value, "x-last": "2"}):
                assert valid or not _all_headers_plain(ResponseHeaders(headers)), (name, value)
                response = Response(b"")
                response.headers.update(headers)
                # A space or tab at either end is removed before the check.
                assert _accepts(response.prepare) is _accepts(_validate_header, name, value.strip(" \t")), (name, value)


def test_empty_header_name_is_not_hidden_by_other_names() -> None:
    response = Response.text("ok")
    response.headers[""] = "value"
    with pytest.raises(ValueError, match="Invalid header name: ''"):
        response.prepare()


def test_first_invalid_header_is_reported() -> None:
    response = Response.text("ok")
    response.headers.update({"x-tab": "a\tb", "x-latin": "caf\xe9", "x-first": "a\r\nb", "bad name": "ok"})
    with pytest.raises(ValueError, match="Invalid header value for 'x-first'"):
        response.prepare()


@pytest.mark.parametrize("value", [1, None, b"bytes"])
def test_non_string_header_value_is_still_a_type_error(value: Any) -> None:
    response = Response.text("ok")
    response.headers["x-test"] = value
    with pytest.raises(TypeError, match="string"):
        response.prepare()


@pytest.mark.parametrize("method", ["dict_setitem", "dict_update", "replace", "cookie"])
def test_mutation_after_prepare_is_validated_before_sending(method: str) -> None:
    """No mutation path, including base-class dict methods, may skip validation at send time."""
    response = Response.text("ok")
    response.prepare()
    if method == "dict_setitem":
        dict.__setitem__(response.headers, "x-test", "a\r\nset-cookie: evil=1")
    elif method == "dict_update":
        dict.update(response.headers, {"x-test": "a\r\nset-cookie: evil=1"})
    elif method == "replace":
        response.headers = {"x-test": "a\r\nset-cookie: evil=1"}
    else:
        response.cookies.append("a=1\r\nset-cookie: evil=1")
    sent: list[Any] = []

    async def send(message: Any) -> None:
        sent.append(message)

    with pytest.raises(ValueError, match="Invalid"):
        asyncio.run(response.send(send))
    assert sent == []


def test_validation_covers_the_items_a_subclass_emits() -> None:
    class Extra(ResponseHeaders):
        def items(self) -> Any:
            return [*super().items(), ("x-extra", "a\r\nb")]

    response = Response.text("ok")
    response.headers = Extra(response.headers)
    with pytest.raises(ValueError, match="Invalid header value for 'x-extra'"):
        response.prepare()


@pytest.mark.parametrize("template", ["{}", "a{}", "{}a", "a{}b"])
def test_cookie_parts_accept_exactly_the_documented_characters(template: str) -> None:
    for code in _CODES:
        char = chr(code)
        text = template.format(char)
        control = code < 0x20 or code == 0x7F
        assert _accepts(build_set_cookie, text, "v") is (HTTP_TOKEN_RE.fullmatch(char) is not None), hex(code)
        assert _accepts(build_set_cookie, "n", text) is not (control or char in ";, "), hex(code)
        assert _accepts(lambda path: build_set_cookie("n", "v", path=path), text) is not (control or char == ";" or code > 0xFF), hex(code)


def test_empty_cookie_parts() -> None:
    assert build_set_cookie("n", "") == "n=; Path=/; SameSite=Lax; Secure; HttpOnly"
    with pytest.raises(ValueError, match="Invalid cookie name"):
        build_set_cookie("", "v")
    with pytest.raises(ValueError, match="must not be empty"):
        build_set_cookie("n", "v", path="")
