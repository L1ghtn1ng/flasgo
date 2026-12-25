"""Local ASGI request benchmark with default security settings: python -m benchmarks.requests.

Requests carry browser-like headers and cookies and run in process, without sockets, so results
measure framework overhead rather than production capacity. Run the same script from a baseline
checkout to compare two versions, alternating between them to cancel out machine noise. The access log, which is on
by default in production, is only included with --access-log.
"""

import argparse
import asyncio
import json
import logging
import os
import platform
import statistics
import time
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Annotated, Any

from flasgo import Body, Flasgo
from flasgo.logging import configure_logging

_ORIGIN = "https://localhost"
_BROWSER_HEADERS = [
    (b"host", b"localhost"),
    (b"user-agent", b"Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/140.0.0.0 Safari/537.36"),
    (b"accept", b"text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8"),
    (b"accept-language", b"en-GB,en;q=0.9"),
    (b"accept-encoding", b"gzip, deflate, br, zstd"),
    (b"connection", b"keep-alive"),
    (b"referer", b"https://localhost/previous"),
    (b"sec-fetch-dest", b"document"),
    (b"sec-fetch-mode", b"navigate"),
    (b"sec-fetch-site", b"same-origin"),
]


@dataclass
class Item:
    """One JSON object validated by the request-body scenarios."""

    name: str
    quantity: int
    price: float
    tags: list[str]


@dataclass(frozen=True)
class Scenario:
    """One request shape and the status that proves the intended code path ran."""

    method: str
    path: str
    status: int = 200
    cookies: bool = True
    body: bytes = b""
    content_type: bytes = b"application/json"


_UPLOAD = (
    b'--X\r\nContent-Disposition: form-data; name="title"\r\n\r\nreport\r\n'
    b'--X\r\nContent-Disposition: form-data; name="file"; filename="report.bin"\r\n'
    b"Content-Type: application/octet-stream\r\n\r\n" + b"x" * 500_000 + b"\r\n--X--\r\n"
)
_ITEM = {"name": "widget", "quantity": 3, "price": 1.5, "tags": ["a", "b"]}
SCENARIOS = {
    "json_first_visit": Scenario("GET", "/json", cookies=False),
    "json_with_session": Scenario("GET", "/json"),
    "path_parameter": Scenario("GET", "/users/42"),
    "session_write": Scenario("GET", "/session"),
    "post_json_model": Scenario("POST", "/items", body=json.dumps(_ITEM).encode()),
    "post_json_200_models": Scenario("POST", "/bulk", body=json.dumps([_ITEM] * 200).encode()),
    "response_model_200": Scenario("GET", "/model"),
    "upload_500kb": Scenario("POST", "/upload", body=_UPLOAD, content_type=b"multipart/form-data; boundary=X"),
    "static_file": Scenario("GET", "/static/requests.py"),
    "one_of_100_routes": Scenario("GET", "/r/99/zz"),
    "not_found_100_routes": Scenario("GET", "/missing", status=404),
}


def build_app() -> Flasgo:
    """Create the benchmark application: a handful of real handlers plus one hundred extra routes."""
    app = Flasgo(settings={"SECRET_KEY": "benchmark-only-" + "k" * 48}, static_folder=Path(__file__).parent)
    items = [Item("widget", 3, 1.5, ["a", "b"]) for _ in range(200)]

    @app.get("/json")
    async def json_route() -> dict[str, Any]:
        return {"message": "hello", "items": [1, 2, 3]}

    @app.get("/users/<int:user_id>")
    async def user_route(user_id: int) -> dict[str, Any]:
        return {"id": user_id}

    @app.get("/session")
    async def session_route(request: Any) -> dict[str, Any]:
        request.session["count"] = request.session.get("count", 0) + 1
        return {"ok": True}

    @app.post("/items")
    async def item_route(item: Annotated[Item, Body()]) -> dict[str, Any]:
        return {"name": item.name}

    @app.post("/bulk")
    async def bulk_route(items: Annotated[list[Item], Body()]) -> dict[str, Any]:
        return {"count": len(items)}

    @app.get("/model", response_model=list[Item])
    async def model_route() -> list[Item]:
        return items

    @app.post("/upload")
    async def upload_route(request: Any) -> dict[str, Any]:
        form = await request.form()
        return {"size": form.file("file").size}

    async def filler(name: str) -> str:
        return name

    for index in range(100):
        app.add_route(f"/r/{index}/<name>", filler)
    return app


async def invoke(app: Flasgo, scenario: Scenario, headers: list[tuple[bytes, bytes]]) -> list[bytes]:
    """Send one request in process, check its status, and return the Set-Cookie values."""
    status = 0
    cookies: list[bytes] = []

    async def receive() -> dict[str, Any]:
        return {"type": "http.request", "body": scenario.body, "more_body": False}

    async def send(message: dict[str, Any]) -> None:
        nonlocal status, cookies
        if message["type"] == "http.response.start":
            status = message["status"]
            cookies = [value for name, value in message["headers"] if name == b"set-cookie"]

    scope = {
        "type": "http",
        "asgi": {"version": "3.0"},
        "http_version": "1.1",
        "method": scenario.method,
        "scheme": "https",
        "path": scenario.path,
        "raw_path": scenario.path.encode(),
        "query_string": b"",
        "headers": headers,
        "client": ("127.0.0.1", 50000),
        "server": ("localhost", 443),
    }
    await app(scope, receive, send)
    if status != scenario.status:
        # Otherwise a rejected request would silently be benchmarked as a fast one.
        raise RuntimeError(f"{scenario.method} {scenario.path} returned {status}, expected {scenario.status}.")
    return cookies


async def measure(app: Flasgo, scenario: Scenario, *, seconds: float, rounds: int) -> float:
    """Return the median over ``rounds`` of the mean request time in microseconds."""
    headers = list(_BROWSER_HEADERS)
    if scenario.cookies:
        issued = await invoke(app, SCENARIOS["session_write"], headers)
        pairs = [cookie.split(b";", 1)[0] for cookie in issued]
        headers.append((b"cookie", b"; ".join(pairs)))
        token = next(pair.split(b"=", 1)[1] for pair in pairs if pair.startswith(b"flasgo-csrf="))
        if scenario.method == "POST":
            headers += [(b"origin", _ORIGIN.encode()), (b"x-csrf-token", token), (b"content-type", scenario.content_type)]
    started = time.perf_counter()
    for _ in range(20):
        await invoke(app, scenario, headers)
    count = max(5, int(seconds * 20 / (time.perf_counter() - started)))
    timings = []
    for _ in range(rounds):
        started = time.perf_counter()
        for _ in range(count):
            await invoke(app, scenario, headers)
        timings.append((time.perf_counter() - started) * 1_000_000 / count)
    return round(statistics.median(timings), 2)


async def main(names: list[str], *, seconds: float, rounds: int, factory: Callable[[], Flasgo] = build_app) -> None:
    """Measure the named scenarios and print JSON."""
    app = factory()
    results = {name: await measure(app, SCENARIOS[name], seconds=seconds, rounds=rounds) for name in names}
    print(json.dumps({"python": platform.python_version(), "request_us": results}, indent=2))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("scenarios", nargs="*", metavar="scenario", help=f"any of: {', '.join(SCENARIOS)} (default: all)")
    parser.add_argument("--seconds", type=float, default=0.1, help="approximate duration of each round")
    parser.add_argument("--rounds", type=int, default=5)
    parser.add_argument("--access-log", action="store_true", help="format the default access log, discarding the output")
    args = parser.parse_args()
    if args.seconds <= 0 or args.rounds <= 0:
        parser.error("seconds and rounds must be positive")
    if unknown := set(args.scenarios) - set(SCENARIOS):
        parser.error(f"unknown scenarios: {', '.join(sorted(unknown))}")
    with Path(os.devnull).open("w", encoding="utf-8") as null_stream:
        if args.access_log:
            configure_logging(stream=null_stream)
        else:
            logging.disable(logging.CRITICAL)
        asyncio.run(main(args.scenarios or list(SCENARIOS), seconds=args.seconds, rounds=args.rounds))
