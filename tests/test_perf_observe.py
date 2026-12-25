"""Shortcuts in route registration, route lookup, and CORS origins must not change any decision."""

import itertools

import pytest

from flasgo import CORSConfig, Flasgo
from flasgo.cors import _canonical_origin
from flasgo.routing import routes_overlap

_SEGMENTS = ("a", "ab", "<x>", "<int:x>", "<float:x>", "a<x>", "<x>a", "<path:x>")
_PATHS = [f"/{first}{second}" for first in _SEGMENTS for second in ("", "/", "/b", "/bc", "-b")]


def _matches(route: str, path: str) -> bool:
    app = Flasgo(settings={"SECRET_KEY": "x" * 48})

    async def endpoint(x: str = "") -> str:
        return x

    app.add_route(route, endpoint)
    return app._routes[0].path_matches(path)


def test_overlap_prefix_shortcut_never_hides_a_shared_path() -> None:
    probes = ("/", "/a", "/ab", "/1", "/1.5", "/a1", "/1a", "/a/b", "/ab/b", "/a/bc", "/1/b", "/1.5/bc", "/a-b", "/ab-b", "/a1/", "/a/b/c")
    accepted = {route: {path for path in probes if _matches(route, path)} for route in _PATHS}
    for left, right in itertools.product(_PATHS, repeat=2):
        assert routes_overlap(left, right) == routes_overlap(right, left)
        if accepted[left] & accepted[right]:
            assert routes_overlap(left, right), (left, right)


def test_conflicting_routes_with_different_prefix_lengths_are_still_rejected() -> None:
    app = Flasgo(settings={"SECRET_KEY": "x" * 48})

    async def endpoint(x: str) -> str:
        return x

    app.add_route("/ab<x>", endpoint)
    with pytest.raises(ValueError, match="duplicates or conflicts"):
        app.add_route("/a<x>b", endpoint)
    app.add_route("/c<x>b", endpoint)


def test_template_and_cors_lookup_agree_with_an_unfiltered_scan() -> None:
    app = Flasgo(settings={"SECRET_KEY": "x" * 48, "OTEL_EXCLUDED_PATHS": ("/<path:x>",)})

    async def endpoint(x: str = "") -> str:
        return x

    cors = CORSConfig(allow_origins={"https://app.example"})
    for index, path in enumerate(("/", "/a", "/a/<int:x>", "/a/<x>/c", "/b/<x>", "/b/<int:x>/c", "/<path:x>")):
        app.add_route(path, endpoint, cors=cors if index % 3 == 1 else False)
        for probe in ("", "/", "/a", "/a\n", "/A", "/a/", "/a/1", "/a/1/c", "/a/" + "9" * 5000, "/b/x", "/b/1/c", "//", "/\ud800", "x"):
            matching = [route for route in app._routes if route.path_matches(probe)]
            excluded = [route.raw_path for route in matching if route.raw_path in app.settings.OTEL_EXCLUDED_PATHS]
            assert app._otel_route_template(probe) == next(iter(excluded + [route.raw_path for route in matching]), None)
            assert app._path_has_cors(probe) is any(route.cors is not None for route in matching)


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("https://App.Example.com:443", "https://app.example.com"),
        ("https://app.example.com.", "https://app.example.com."),
        ("https://1.2.3.4:8443", "https://1.2.3.4:8443"),
        ("http://[0:0::1]:80", "http://[::1]"),
        ("http://[::ffff:1.2.3.4]", "http://[::ffff:1.2.3.4]"),
        # Not addresses, but accepted as DNS names before and after.
        ("https://host1", "https://host1"),
        ("https://1.2.3", "https://1.2.3"),
        ("https://1.2.3.4.", "https://1.2.3.4."),
        ("https://0x7f.0.0.0x1", "https://0x7f.0.0.0x1"),
        ("https://bad_host.example", None),
        ("https://-bad.example", None),
        ("https://a b.example", None),
        ("https://[::1%25eth0]", None),
        ("https://[app.example]", None),
        ("https://app.example/", None),
        ("https://user@app.example", None),
    ],
)
def test_canonical_origin_is_unchanged_for_names_and_addresses(value: str, expected: str | None) -> None:
    assert _canonical_origin(value) == expected
