"""Request parsing details that the faster cookie, header, and multipart code paths must keep exactly."""

import itertools
from typing import Any

import pytest

from flasgo import HTTPException, Request
from flasgo._request import (
    MAX_MULTIPART_PART_HEADER_BYTES,
    _parse_cookie_values,
    _parse_header_params,
    _parse_multipart_form,
    _sanitize_filename,
)


async def _receive() -> dict[str, Any]:
    return {"type": "http.request", "body": b"", "more_body": False}


def _request(*headers: tuple[bytes, bytes]) -> Request:
    return Request({"type": "http", "headers": list(headers)}, _receive)


@pytest.mark.parametrize(
    ("cookie", "expected"),
    [
        (b"s=1; s=2", ("1", "2")),
        (b" s = 1 ;\ts=2", ("1", "2")),
        (b"xs=1; sx=2; S=3; x=s; x=s=4", ()),
        (b"s; s=; s=a=b", ("", "a=b")),
        (b"=s; ;;", ()),
        (b'"s"=1; s="1"', ('"1"',)),
        # Not whitespace to a browser, so this is another cookie than "s", such as one without its __Host- protection.
        (b"\xa0s\x85=1; \xa0s=2; s\x1f=3", ()),
        (b"s=\xa01\x85", ("\xa01\x85",)),
    ],
)
def test_cookie_values_match_names_exactly_and_keep_duplicates(cookie: bytes, expected: tuple[str, ...]) -> None:
    assert _request((b"cookie", cookie)).cookie_values("s") == expected
    assert tuple(_parse_cookie_values([cookie.decode("latin-1")]).get("s", ())) == expected


def test_cookie_values_span_header_lines_and_follow_scope_changes() -> None:
    request = _request((b"cookie", b"s=1"), (b"x-cookie", b"s=no"), (b"Cookie", b"s=2"))
    assert request.cookie_values("s") == ("1", "2")
    request.scope["headers"] = [(b"cookie", b"s=3")]
    assert request.cookie_values("s") == ("3",)
    assert request.cookies == {"s": "3"}


@pytest.mark.parametrize("name", ["", " s", "s ", "s=", "s;s"])
def test_cookie_values_never_match_impossible_names(name: str) -> None:
    assert _request((b"cookie", b"=x; s=1; s;s=2; s==3")).cookie_values(name) == ()


def test_header_values_ignore_ascii_case_only_and_keep_duplicates() -> None:
    request = _request((b"Origin", b"a"), (b"origins", b"b"), (b"ORIGIN", b"c"), (b"x-\xc9", b"d"), (b"x-\xe9", b"e"))
    assert request.header_values("Origin") == ("a", "c")
    assert request.header_values("x-\xe9") == ("e",)


@pytest.mark.parametrize(
    ("header", "params"),
    [
        (r'form-data; name="a;b=c"; filename="C:\dir\x.txt"', {"name": "a;b=c", "filename": r"C:\dir\x.txt"}),
        (r'form-data; name="a\"b\\"; x=1', {"name": 'a"b\\', "x": "1"}),
        (r'form-data; name="a"junk="z\"; x=1', {"name": "a", "x": "1"}),
        ('form-data; name="open; x=1', {"name": "open; x=1"}),
        ('form-data; name="open\\"; x=1', {"name": 'open"; x=1'}),
        ('form-data; flag; =v; name = "a" ; name=b; tail', {"name": "a"}),
        ('form-data; name="', {"name": ""}),
    ],
)
def test_header_params_quoting(header: str, params: dict[str, str]) -> None:
    assert _parse_header_params(header) == ("form-data", params)


@pytest.mark.parametrize(
    ("separator", "payload", "expected"),
    [
        (b"\r\n\r\n", b"one\n\ntwo\r\n\r\nthree", "one\n\ntwo\r\n\r\nthree"),
        (b"\n\n", b"one\r\n\r\ntwo", "one\r\n\r\ntwo"),
        (b"\r\n\r\n", b"\n\n", "\n\n"),
        (b"\r\n", b"", ""),
        (b"", b"", ""),
    ],
)
def test_first_blank_line_ends_part_headers(separator: bytes, payload: bytes, expected: str) -> None:
    part = b'Content-Disposition: form-data; name="a"' + separator + payload
    # The second part must never supply a blank line for the first.
    body = b"--B\r\n" + part + b'\r\n--B\r\nContent-Disposition: form-data; name="b"\r\n\r\nother\r\n--B--\r\n'
    form = _parse_multipart_form(body, "B", max_parts=10, max_fields=10)
    assert (form["a"], form["b"]) == (expected, "other")


@pytest.mark.parametrize("separator", [b"\r\n\r\n", b"\n\n", b"\r\n"])
def test_part_header_limit_is_measured_from_the_part_start(separator: bytes) -> None:
    def body(size: int) -> bytes:
        header = b'Content-Disposition: form-data; name="a"; pad='.ljust(size, b"p")
        first = b'--B\r\nContent-Disposition: form-data; name="first"\r\n\r\n1\r\n'
        return first + b"--B\r\n" + header + separator + b"\r\n--B--\r\n"

    assert "a" in _parse_multipart_form(body(MAX_MULTIPART_PART_HEADER_BYTES), "B", max_parts=10, max_fields=10)
    with pytest.raises(HTTPException) as caught:
        _parse_multipart_form(body(MAX_MULTIPART_PART_HEADER_BYTES + 1), "B", max_parts=10, max_fields=10)
    assert caught.value.status_code == 413


def test_filename_edges_are_stripped_like_repeated_strip_calls() -> None:
    """Spaces and dots are removed from both ends in any mixture, and nothing inside the name changes."""
    for length in range(6):
        for characters in itertools.product("a. \u3000\xa0", repeat=length):
            name = "".join(characters)
            expected, previous = name, None
            while expected != previous:
                previous, expected = expected, expected.strip().strip(".")
            assert _sanitize_filename(name) == expected
