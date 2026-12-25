# Flasgo
[![Ask DeepWiki](https://deepwiki.com/badge.svg)](https://deepwiki.com/L1ghtn1ng/flasgo) [![PyPI version](https://img.shields.io/pypi/v/flasgo.svg)](https://pypi.org/project/flasgo/)

Flasgo is an async-first Python web framework designed as a hybrid of:
- Flask ergonomics: decorator-based routing, minimal ceremony, quick iteration.
- Django security defaults: CSRF protection, host validation, secure headers, signed sessions.

The current framework release is `0.12.0`. See the [release notes and upgrade guidance](CHANGELOG.md#0120---2026-11-17).

## Project goals

- Fast request handling with an ASGI core.
- First-class async support.
- Type-safe APIs with strict tooling.
- Minimal moving parts and sensible defaults.

## Requirements

- Python `>=3.14`
- Tooling: `uv`, `ruff`, `ty`, `pytest`

## Install in your project

```bash
uv add flasgo
```

Or with `pip`:

```bash
pip install flasgo
```

## Quick start

```bash
uv venv
uv sync --all-groups
```

Create `app.py`:

```python
import os
import secrets

from flasgo import Flasgo, Request, Response, redirect

app = Flasgo(
    settings={
        "DEBUG": True,
        "SECRET_KEY": os.environ.get("FLASGO_SECRET_KEY", secrets.token_urlsafe(32)),
        "ALLOWED_HOSTS": {"127.0.0.1", "localhost"},
        "CSRF_ENABLED": True,
        "SESSION_COOKIE_SECURE": False,
        "CSRF_COOKIE_SECURE": False,
    },
)


@app.get("/")
async def home():
    return {"framework": "flasgo", "status": "ok"}


@app.post("/contact")
async def contact(request: Request) -> Response:
    form = await request.form()
    if form.get("email"):
        return redirect("/thanks")
    return Response.json({"error": "email is required"}, status_code=400)


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=8000, reload=True)
```

Run:

```bash
export FLASGO_SECRET_KEY="$(openssl rand -hex 32)"
uv run flasgo run app.py --reload
```

## Development run

Built-in dev server with automatic reload:

```bash
uv run flasgo run app.py --reload
```

Or explicitly:

```python
app.run(host="127.0.0.1", port=8000, reload=True)
```

The CLI accepts Python files, extensionless local file names, package files, package directories, and import
strings:

```bash
uv run flasgo run app
uv run flasgo run app.py:app
uv run flasgo run src/package/app.py:app
uv run flasgo run package.module:app --reload
```

File and package targets establish their project import root automatically, so sibling and package-relative imports
work when Flasgo is installed as a console script. An explicit `:attribute` takes precedence over `--app` and may be
dotted, such as `package.module:namespace.app`. With the default app name, Flasgo checks `app` and then `application`.
Each `--reload-dir` adds another watched directory without replacing the target's default directory. If one process
loads same-named app files from different roots, Flasgo replaces only modules previously loaded by the CLI from the
old root, including imported siblings; unrelated entries in `sys.modules` remain untouched, and a failed replacement
restores the previous CLI-owned modules.

Commands you run often can keep their options in a `[tool.flasgo]` table in the `pyproject.toml` of the directory you
run `flasgo` from. Every key is optional, and an option given on the command line always wins:

```toml
[tool.flasgo]
target = "src/package/app.py"  # used by run, routes, openapi, and check when no target is passed
app = "app"                    # same as --app

[tool.flasgo.run]
host = "127.0.0.1"
port = 8000
reload = true
reload_dirs = ["templates"]    # replaced, not extended, by --reload-dir

[tool.flasgo.db]
config = "db/alembic.ini"      # like flasgo db --config; pyproject = "..." is like --pyproject
directory = "migrations"       # same as flasgo db init --directory
template = "pyproject"         # same as flasgo db init --template
```

With a `target` configured, `uv run flasgo run` and `uv run flasgo check` need no arguments. Relative paths resolve
from the current directory. `db.config` and `db.pyproject` replace the default file locations and, like the defaults,
are used only when the file holds Alembic settings; a path passed as `--config` or `--pyproject` must exist. Flasgo
rejects unknown keys, empty strings, and values of the wrong type, so a typo fails every command except `--help` and
`--version` instead of being silently ignored.

`uv run flasgo config` prints every setting's value and whether it came from `pyproject.toml` or the built-in default,
plus which Alembic files `flasgo db` will read; add `--json` for scripts. `uv run flasgo --version` prints the installed
version.

A JSON Schema for the table ships with Flasgo at `flasgo/tool-flasgo.schema.json`, describing every key with its type,
default, and allowed values, for editors and linters that validate `pyproject.toml`. Its published URL is
`https://raw.githubusercontent.com/L1ghtn1ng/flasgo/main/flasgo/tool-flasgo.schema.json`.

You can still use `uvicorn` with reload:

```bash
uv run uvicorn app:app --reload --host 127.0.0.1 --port 8000
```

`app.run(...)` and `flasgo run` use Uvicorn's H11 implementation with proxy-header trust disabled, bounded HTTP
request heads and WebSocket queues/messages, lifespan enabled, per-message compression disabled, no `Server` header,
and concurrent connections capped by `SERVER_LIMIT_CONCURRENCY` (default 1000). Flasgo also enforces
`MAX_REQUEST_BODY_BYTES` (1 MiB), `MAX_REQUEST_HEAD_BYTES` (16 KiB), and `REQUEST_READ_TIMEOUT_SECONDS` (10 seconds)
inside the app so those limits remain active under another ASGI server. `Flasgo.__call__` answers oversized HTTP
request heads with `431` directly, so they bypass OpenTelemetry tracing, routing, middleware, and session storage. When
metrics are enabled, they still increment `http_rejections` and record the HTTP observation. Oversized WebSocket
upgrades are rejected before OpenTelemetry tracing, routing, or session storage. The built-in runner is intended for
local development; configure a production ASGI process explicitly for deployment.

`float("inf")` turns one of these limits off, and so it does for the `WEBSOCKET_MAX_*`, `SECURITY_FAILURE_RATE_LIMIT`, and
`SSRF_RESOLUTION_TIMEOUT_SECONDS` settings. `SECURITY_FAILURE_WINDOW_SECONDS=float("inf")` does the opposite: failures never
expire, so a client that reaches the limit stays blocked until the application restarts. To turn that limit off, set
`SECURITY_FAILURE_RATE_LIMIT=0`. All other numbers must be finite.

## Errors and logs

An exception that no error handler deals with is logged at `ERROR` with its traceback, on the `flasgo` loggers. This covers
handlers, hooks, dependencies, streams, WebSockets, background tasks, startup, and shutdown. Exception messages can contain
request data, so treat these logs as sensitive. `LOG_SECURITY_EVENTS=False` turns off request failures as well.

When the application starts, Flasgo gives the `flasgo` logger its own handler and stops passing its records to the root
logger. To send them to your own log file or service too, add your handler to `logging.getLogger("flasgo")`.

An `after_request` hook can change the response it receives, return a new one, or return nothing to keep it. These hooks run
for normal responses, including `404` and `405` for unknown routes, but not for responses made from an exception, such as
`abort()`. Use `@app.errorhandler(HTTPException)` for those. If a handler returns the same `Response` object for several
requests, return a new one from the hook instead of changing it, or cookies set for one client reach the next.

If a handler raises, its session changes are dropped, also with `abort()`. The one exception is a logout: a session that is
empty when `abort()` is called is saved. To keep other changes, return a response with an error status instead.

## Sync and async handlers

Route handlers can be `async def` or plain `def`. Flasgo awaits `async def` handlers on the event loop and runs plain
`def` handlers in a worker thread, so a blocking call such as a synchronous database query does not hold up other
requests:

```python
import time

from flasgo import Flasgo

app = Flasgo()


@app.get("/report")
def report():
    time.sleep(1)  # blocks one worker thread, not the server
    return {"ready": True}
```

The same rule applies to dependencies (including the setup and teardown of generator providers), `before_request` and
`after_request` hooks, error handlers, authentication backends, bearer-token validators, and custom permission
functions. Rate-limit `key_func` callables and `response_model` projection run on the event loop, so keep key functions
fast. Never make blocking calls inside `async def` code: it runs on the event loop, and nothing moves it to a thread.

- All sync code in one request runs on the same thread, so `threading.local` data and sqlite3 connections opened by a
  `def` hook or dependency work in a `def` handler and in teardown. Threads are reused: a later request, possibly of another
  user, still sees `threading.local` data that you do not clear. Use a `ContextVar` or `request.scope` for data of one request.
- An `async def` handler runs on another thread than a `def` dependency. A sqlite3 connection refuses that with
  `sqlite3.ProgrammingError`, and so it does in a `def` handler if it was opened when the application started. Open one
  connection per request, and in a `def` dependency for `async def` handlers pass `check_same_thread=False`. That is safe as
  long as the requests do not share it. An `async def` dependency needs that only for `def`
  handlers.
- `SYNC_WORKER_THREADS` (default `40`) limits how many requests in one app run sync code at the same time; others wait
  their turn. A request that is waiting for its body or for an async handler does not count, but it keeps its thread, so
  a process can have more threads than this limit. A request with an open sync generator dependency continues without
  waiting again, so it can always release what it holds.
- A sync generator dependency keeps its thread until teardown. For long-lived streams, prefer an async generator.
- Sync code may run at the same time as other requests. Protect module-level state with a lock.
- The `request`, `session`, and `current_user` globals work in sync code, and context variables set in sync code are
  visible in async code and the other way round. A `ContextVar` token can be reset only by the same kind of code that
  created it: a token from a sync hook cannot be reset in an async one.
- Code in a worker thread has no running event loop. Use `async def` for handlers that call `asyncio.create_task()` or
  `asyncio.get_running_loop()`.
- A dependency class is constructed in a worker thread, even if its instances have an `async def __call__`.
- A thread cannot be interrupted. When a request is cancelled, Flasgo waits for a sync call that already started before
  closing the request's dependencies, so give blocking calls their own timeouts.
- Moving a call to a thread costs about 0.1 ms, so a trivial `def` handler takes noticeably longer than the same handler
  with `async def`. Prefer `async def` for handlers that do not block.

## WebSockets, lifespan, and background tasks

WebSocket routes use the same path converters, authorization decorators, and `@app.ratelimit(...)` rules as HTTP
routes. Flasgo checks the `Host` and exact `Origin` before acceptance (`WEBSOCKET_ENFORCE_ORIGIN`), rejects missing
origins by default, limits messages to 64 KiB (`WEBSOCKET_MAX_MESSAGE_BYTES`) and 120 messages per minute per
connection (`WEBSOCKET_MAX_MESSAGES_PER_MINUTE`), and never writes modified sessions back through a
WebSocket handshake. If the server cannot take a message within 20 seconds (`WEBSOCKET_SEND_TIMEOUT_SECONDS`), the client counts
as disconnected, so it cannot hold up a broadcast for longer; `float("inf")` lifts that limit. Usually this means that the client
does not read and the buffers are full: a message that was sent has not necessarily been read. Host, Origin, and default per-IP route limits are enforced before session storage or an
authentication backend is accessed.

`before_request` and `after_request` hooks do not run for WebSockets, so a login check in a hook does not protect them. Use
`authorize()` on the route. Before `accept()`, `abort(404)` or `await websocket.deny(404, "No such room")` refuses the
connection with that status.

```python
from collections.abc import AsyncGenerator

from flasgo import Flasgo, Response, WebSocket

app = Flasgo()


async def record_audit_event(name: str) -> None: ...


@app.lifespan
async def lifespan(app: Flasgo) -> AsyncGenerator[None, None]:
    app.state.ready = True  # process-global; never store request data here
    yield
    app.state.ready = False


@app.websocket("/rooms/<int:room_id>")
async def room(websocket: WebSocket, room_id: int) -> None:
    await websocket.accept()
    async for message in websocket.iter_json():
        await websocket.send_json({"room": room_id, "echo": message})


@app.post("/jobs")
async def create_job() -> Response:
    response = Response.json({"accepted": True}, status_code=202)
    response.add_task(record_audit_event, "job-created")
    return response
```

Background tasks run sequentially after the complete response is sent successfully and request dependencies close. A task failure is logged
and does not stop later tasks. Tasks are in-process best effort work, so use a durable queue for critical jobs.

For cross-origin WebSockets, add exact origins such as `https://app.example.com` to
`WEBSOCKET_ALLOWED_ORIGINS`. Set `WEBSOCKET_ALLOW_MISSING_ORIGIN=True` only for non-browser clients whose
authentication model does not rely on ambient cookies.

## Production deployment

Use a production ASGI server process and configure secrets with environment variables:

```python
import os
from flasgo import Flasgo

app = Flasgo(
    settings={
        "DEBUG": False,
        "SECRET_KEY": os.environ["FLASGO_SECRET_KEY"],
        "ALLOWED_HOSTS": {"api.example.com"},
        "CSRF_ENABLED": True,
        "SESSION_COOKIE_SECURE": True,
        "CSRF_COOKIE_SECURE": True,
        "SESSION_COOKIE_HTTP_ONLY": True,
    }
)
```

`SECRET_KEY` must be at least 32 characters in every mode, including development. `SESSION_COOKIE_SAME_SITE` must
be `Lax`, `Strict`, or `None`; `None` additionally requires `SESSION_COOKIE_SECURE=True`, matching browser rules.

Run with workers:

```bash
export FLASGO_SECRET_KEY="$(openssl rand -hex 32)"
uv run uvicorn app:app --host 0.0.0.0 --port 8000 --workers 4
```

Put a reverse proxy/load balancer in front (Caddy, Cloudflare, etc.) for TLS termination and network controls. Uvicorn
trusts the forwarded headers only of a proxy on the same machine. If yours runs on another host or in another container, name
its address, for example `--forwarded-allow-ips=10.0.0.5`. Without it, Flasgo sees every request as plain HTTP from the
proxy: browser form posts fail with `403` (`csrf-check-failed` with `outcome=origin` in the log), and all visitors share
one rate limit. Never trust `*` if clients can reach the application directly.

Always set `SECRET_KEY`. A key given as `bytes` is used as its text form, `str(key)`. Without a key each process creates its own, so sessions end at every restart and fail with several
workers. `flasgo check --deploy` reports this, and settings that look misspelled.

## Cross-origin browser APIs

Cross-Origin Resource Sharing (CORS) is disabled by default. Use `CORSConfig` when browser JavaScript served from
another exact origin needs to read responses from registered HTTP routes:

```python
from flasgo import CORSConfig, Flasgo

browser_api = CORSConfig(
    allow_origins={"https://app.example.com"},
    allow_methods={"GET", "POST"},
    allow_headers={"authorization", "content-type", "x-csrf-token"},
    expose_headers={"x-request-id"},
    max_age=600,
)

app = Flasgo(cors=browser_api)


@app.get("/health", cors=False)
def health():
    return {"status": "ok"}


@app.post("/widgets")
def create_widget():
    return {"created": True}, 201
```

The application policy applies to registered HTTP routes only; framework-owned documentation and metrics endpoints
do not inherit it. Pass another `CORSConfig` to a route for a narrower partner-specific policy, or `cors=False` to
opt that route out. Policies are stored per route, so one callable can safely serve routes with different origins.

Flasgo validates origins, methods, header names, credential settings, and preflight cache duration when the policy is
created. Origins must be exact ASCII `http://` or `https://` origins without paths. The special opaque `null` origin
is rejected. `"*"` may be used as the only origin for a public non-credentialed API, but it cannot be combined with
`allow_credentials=True`; methods and header names must always be listed explicitly.

Valid preflight requests receive a route-aware `204` without running application middleware, authentication,
dependencies, or the endpoint. Normal responses, including validation, authorization, CSRF, and handled server
errors, receive CORS headers only when the origin and actual method are allowed. Flasgo also maintains the required
`Vary` fields and does not emit session or CSRF cookies on generated preflight responses.

CORS controls whether browser JavaScript may read a response. It is not authentication, authorization, or CSRF
protection, and a simple cross-origin request can still reach the server. `allow_origins` therefore does not modify
`CSRF_TRUSTED_ORIGINS`. Credentialed cookie requests additionally obey the session cookie's `SameSite`/`Secure`
settings, the framework CSRF cookie's `SameSite=Lax` policy, and browser third-party-cookie restrictions. Do not
disable CSRF merely to enable cross-site writes. Private Network Access response headers are intentionally
unsupported; enforce public-to-private network boundaries at a trusted proxy or edge.

## Security defaults

- Host header allowlist (`localhost`, `127.0.0.1` by default).
- HMAC-signed, session-bound CSRF double-submit cookie defense for unsafe methods: send the `flasgo-csrf` cookie
  value back in an `X-CSRF-Token` header (`CSRF_COOKIE_NAME` / `CSRF_HEADER_NAME`). There is no form-field token, so
  browser form posts must be sent by script.
- CSRF Origin/Referer checks (`CSRF_CHECK_ORIGIN`); with `CSRF_REQUIRE_ORIGIN=True` (the default), unsafe requests
  carrying neither header are rejected. `CSRF_TRUSTED_ORIGINS` accepts exact origins (`https://partner.example`),
  scheme-qualified wildcards (`https://*.example.com`), bare hosts (`partner.example`), and bare suffixes
  (`.example.com`). Bare entries only trust the request's own scheme, so an HTTPS app never trusts a plain-HTTP origin.
- Signed session cookies (HMAC-SHA256).
- No-store cache headers by default to reduce sensitive data caching (CWE-524 mitigation).
- Static file path traversal and symlink escape protections.
- Request body/head limits and read timeouts at the application boundary, with H11 head limits in the built-in
  development server.
- Bounded multipart part counts (`MAX_MULTIPART_PARTS`), form field counts (`MAX_FORM_FIELDS`), and 16 KiB of headers
  per part, enforced while a linear-time parser splits the body. Nested multipart parts are rejected unparsed.
- Sanitized upload filenames: directory components and control characters are removed, then surrounding whitespace
  and dots are stripped until neither can expose another dot prefix or suffix.
- Bounded validation depth, work, and returned issue counts.
- Per-client throttling for repeated security failures (`429`), on by default at 50 failures per 60 seconds
  (`SECURITY_FAILURE_RATE_LIMIT` / `SECURITY_FAILURE_WINDOW_SECONDS`; set the limit to `0` to disable it).
  Parallel authentication attempts from one client wait when the unfinished ones could use up its remaining failures.
  An IPv6 client is counted by its /64 network. If 10,000 clients are being tracked, new ones are counted by their wider
  network (/24 or /48) instead, and if 10,000 networks are being tracked too, new clients get `429`.
  Failures that the browser marks as coming from another site or subdomain (`Sec-Fetch-Site: cross-site` or `same-site`) are
  counted separately, with half the limit, so they do not lock visitors out of pages they open by typing the address or
  from your own pages. For requests that follow a link from elsewhere, failures without a credential are counted separately
  from those with one, and a permission denied to a user that an authentication backend has identified counts only against
  that user and route.
  A website that a visitor has open can still make such links answer `429` for up to a minute in these cases: the route denies the
  visitor anyway; the visitor is about to sign in and already has a session or another cookie of your application, which can affect the
  return from an external login page; or a permission function identifies users without an authentication backend. Opening
  the address directly works. Front ends listed by exact origin in the route's `CORSConfig` or in
  `WEBSOCKET_ALLOWED_ORIGINS` count like your own pages; others share the limits for requests from elsewhere. Browsers
  send the header only to HTTPS sites and `localhost`.
  Host-header and CSRF failures, which another site can trigger from a visitor's browser, use a separate bucket that
  throttles only further failing requests, so they cannot lock a client out of authentication. Denied requests to
  `authorize()` routes, including ones sent without credentials, still count toward the authentication bucket.
  If an authentication backend raises, the client gets `500` and the error counts as a failed login, because it may be how
  the backend reacts to a wrong credential. Connection errors and timeouts do not count, directly or as the cause of
  another error (`raise ... from`), so an outage does not lock out valid clients. In a permission check this applies only to
  users that the backend has authenticated, because a client can cause a timeout itself. Errors that a client can cause always
  count: a request body that does not arrive in time, and an outbound URL that the SSRF guard refuses, also because its host
  cannot be resolved. If a library reports outages differently, catch its error and raise `ConnectionError`.
- Per-route rate limiting with `@app.ratelimit(...)` / `@rate_limit(...)`, using the ASGI client IP by default.
- Fail-closed rate-limit key capacity that preserves active quota accounting rather than evicting it under churn.
- Failed metrics-endpoint authentication is throttled like every other security failure.
- Security event logging for host/CSRF/authz denials.
- Same-origin WebSocket handshakes, pre-accept auth, bounded messages, and connection-level message throttling.
- Locally generated request IDs by default; incoming IDs are ignored unless strict opt-in validation is enabled.
- Hardened headers (`CSP`, `HSTS`, `X-Frame-Options`, `Referrer-Policy`, `X-Content-Type-Options`,
  `Permissions-Policy`, and `X-XSS-Protection: 0`), configurable through `SECURITY_HEADERS`.
- Disabled-by-default, route-aware CORS with exact-origin validation and fail-closed preflight handling.

These defaults are intended to help teams avoid common OWASP Top 10 2025 failure modes around broken access control, cryptographic failures, security misconfiguration, software and data integrity issues, and SSRF.

## Rate limiting

Use `@app.ratelimit(requests, per=seconds)` on any route that needs abuse protection. Flasgo uses an in-process sliding-window counter keyed by the direct ASGI client IP address by default (the /64 network for IPv6 clients), returns `429 Too Many Requests` without running the endpoint body, and includes `Retry-After`, `RateLimit-*`, and `X-RateLimit-*` headers so clients know when to retry.

```python
from flasgo import Flasgo, rate_limit

app = Flasgo()


@app.post("/login")
@app.ratelimit(5, per=60)
def login():
    return {"ok": True}


@app.get("/reports")
@rate_limit(20, per=60, scope="expensive-reports")
def reports():
    return {"reports": []}


@app.get("/report-summary")
@rate_limit(20, per=60, scope="expensive-reports")
def report_summary():
    return {"summary": []}
```

Each scope tracks up to 10,000 clients (`RateLimiter(max_keys=...)`) without affecting other scopes. While it is full, new clients are counted by their wider network (/24 or /48) instead, so that one large network cannot shut everyone else out. Those requests still count for the client once there is room again. New clients are refused if 10,000 networks are tracked too, or if a `key_func` names the client. A limit above the route decorator, on a `functools.wraps` wrapper that has no route of its own, applies to the route decorator directly below that wrapper.

Routes with the same `scope` share one quota, also when their windows differ, which is useful when several endpoints perform the same expensive operation. For authenticated APIs, pass a `key_func` to limit by a stable user or API-key identity instead of only by IP:

```python
@app.get("/me")
@app.ratelimit(100, per=60, key_func=lambda req: req.user.id if req.user else req.client_ip)
def me():
    return {"ok": True}
```

For protected HTTP and WebSocket routes, default IP-based rules execute before authentication so abusive requests do
not repeatedly invoke a backend. Rules with a custom `key_func` execute after successful authentication so they can
use the authenticated identity. Repeated authentication failures are also subject to the security-failure limiter.

The built-in limiter intentionally does not trust `X-Forwarded-For` by default because that header is client-controlled unless a trusted reverse proxy has sanitized it. If the ASGI server provides no client identity, security-failure events are still logged but never throttle a shared "unknown" bucket, so one client cannot lock out the others; run behind a server that supplies peer addresses. In multi-process or multi-host production deployments, use an edge limiter or the optional `RedisRateLimiter` so all workers enforce the same decorated route quota.
See the [shared storage guide](https://flasgo.dev/guides/shared-storage/).

## Typed request data and dependencies

Use `typing.Annotated` markers to bind and validate request data. Models use standard-library dataclasses; no
validation package is required. Path parameters continue to be inferred from the route, and unmarked non-path
parameters remain query parameters for compatibility.

```python
from dataclasses import dataclass
from typing import Annotated

from flasgo import Body, Cookie, Depends, Flasgo, Header, Query


@dataclass
class CreateWidget:
    name: str
    quantity: int


def page_size(limit: Annotated[int, Query(alias="page-size")] = 20) -> int:
    return limit


app = Flasgo()


@app.post("/widgets")
def create_widget(
    payload: Annotated[CreateWidget, Body()],
    limit: Annotated[int, Depends(page_size)],
    client_version: Annotated[int, Header()] = 1,
    session_id: Annotated[str, Cookie(alias="session-id")] = "anonymous",
) -> dict[str, object]:
    return {
        "name": payload.name,
        "quantity": payload.quantity,
        "limit": limit,
        "client_version": client_version,
        "session_id": session_id,
    }
```

`Body()` accepts JSON and `Form()` accepts URL-encoded or multipart data. `Header()` maps underscores to hyphens by
default, while scalar `Cookie()` uses the exact parameter name; both accept explicit aliases. Duplicate scalar headers
and duplicate cookie names are rejected instead of silently selecting a value. Collection headers accept both repeated
fields and OpenAPI `simple` comma-separated values. Optional collection unions and integer/boolean-valued enums are
converted from query, header, cookie, and form text before validation. Invalid values return safe JSON with status
`422` and field locations. `FormValidationError` also retains the parsed `FormData` for an explicit error handler to
redisplay safe fields in an HTML form. `Header()` refuses the reserved `Accept`, `Authorization`, `Content-Type`, and
`Cookie` names. Dependencies may be sync or async, can depend on other providers, and are cached once per request by
default; use `Depends(provider, use_cache=False)` only when repeated execution is intentional. Generator providers
run their teardown after the request; `Depends(provider, scope="function")` tears down before the response is sent,
and a request-scoped provider cannot depend on a function-scoped one.
Declare providers at module scope when using postponed annotations so Python can resolve their names.

Some routes are rejected with `TypeError` when they are registered:

- A parameter whose annotation cannot be resolved, because it could hide a dependency such as a permission check. This
  includes classes from libraries that import names only for type checking, such as `sqlalchemy.orm.Session`: write a
  function that creates the object and use that as the provider. The only exception is `request: Request`, whose type may be
  imported only for type checking, under that name.
- A parameter that is annotated with two different dependencies, for example by a decorator that sets `__signature__`. A
  decorator can add a dependency this way, but it cannot remove one. Flasgo compares functions, their arguments, and the
  plain values they hold, so do not rely on this for dependencies that differ only in other ways.
- A `Depends()` that nothing would run, because a decorator's `__signature__` leaves the parameter out, or because it is on an
  attribute of a class whose constructor does not take it. Such a class usually lacks `@dataclass`. The same applies to the class
  of a view, if the route is one of its methods: Flasgo does not fill in attributes of objects that exist already.
- A WebSocket handler that uses `Depends()`, which is supported for HTTP routes only.
- A required parameter or model field whose type cannot be read from a request, such as `Decimal` or a `TypedDict`.

`authorize()` protects endpoints, not dependencies: `Depends()` only calls the function. If a dependency has `authorize()`,
each endpoint that uses it must require the same permissions with the same backend, itself or through its blueprint. Permission
objects are the same if they have the same type and values. If Flasgo cannot tell, use one object in both places.
Otherwise the application does not start, and `flasgo check` names the route. Move `authorize()` to the endpoint, or raise
`abort(403)` in the dependency. For the same reason, `authorize()` on a hook, error handler, authentication backend, or permission
function stops the application from starting. To protect a group of routes, use `Blueprint(permissions=[...])`.

A keyword argument that `functools.partial` binds, as in `Depends(partial(require_role, role="admin"))`, is fixed: clients
cannot set it, even if the parameter is marked with `Query()` or `Header()`. A `Depends()` on such a parameter still runs, and its
result replaces the bound value. The same applies to a `functools.wraps` wrapper around the partial, unless it sets its own
`__signature__`. For the endpoint itself, a parameter in the route's own path takes precedence.

Validation uses shared per-request budgets controlled by `MAX_VALIDATION_DEPTH`, `MAX_VALIDATION_WORK`, and
`MAX_VALIDATION_ISSUES`. When a limit is reached, Flasgo stops further recursive or union evaluation and returns one
bounded `validation_limit` or `too_many_errors` issue without reflecting rejected values. Field locations are
sanitized (printable ASCII, length-capped) because object keys are attacker-controlled; still treat them as data,
not markup. Non-finite floats (`NaN`, `Infinity`, `1e999`) are rejected on input, also in untyped JSON, and never emitted in
JSON responses. JSON nested more than 128 levels deep, or more than `MAX_VALIDATION_DEPTH` if that is higher, is rejected with
`400`. Responses with a `response_model` and stream items may contain 100 times as many values and nest four times as deep as
typed input, so that data one client sent does not fail the responses to others. An event or line longer than
`max_chunk_bytes` is sent in several chunks.

When a handler returns a dataclass instance, Flasgo recursively converts nested dataclasses to JSON and omits every
underscore-prefixed dataclass field before conversion. Ordinary mapping keys are application data and are not filtered.
Typed mapping models require `str` or `Any` keys; output keys must always be strings. Unsupported key types fail
at route registration or stream construction.

The same per-route endpoint plan drives runtime binding and OpenAPI generation, so request models, aliases, validation
responses, and dependency-provided query fields stay aligned. Duplicate wire parameters merge requiredness when their
schemas agree; conflicting schemas are rejected instead of producing an inaccurate contract.
Literal routes take precedence over routes with parameters. Routes that differ only in a converter, such as
`/users/<int:id>` and `/users/<name>`, are rejected, because an API document cannot tell them apart. Intersecting HTTP routes with equal
specificity and overlapping methods are rejected, as are intersecting WebSocket routes with equal specificity.
This includes differently shaped patterns such as `/<path:value>/bar` and `/foo/<path:value>`, so registration order
cannot choose between tied handlers. Equivalent patterns must reuse parameter names across disjoint HTTP methods.

Plain `def` handlers cannot await `request.json()`. Declare the body instead: `data: Annotated[dict[str, Any], Body()]` accepts any
JSON object. A model, dictionary, or uploaded file without a marker is rejected at registration.

## Developer commands

```bash
uv lock --check
uv sync --frozen --group dev
uv pip check
uv run --frozen ruff check .
uv run --frozen ruff format --check .
uv run --frozen ty check
uv run --frozen pytest
uv audit --frozen
uv build
git diff --check
```

## Operations and CLI

Set `LOG_FORMAT="json"` for bounded structured Flasgo logs, and `LOG_LEVEL` (default `"INFO"`) to any standard
logging level. Every HTTP request and WebSocket connection gets a
locally generated request ID; opt into a trusted upstream ID only with `TRUST_INCOMING_REQUEST_ID=True`.

Prometheus metrics are an optional extra and are disabled by default:

```bash
uv add 'flasgo[metrics]'
```

```python
import os

from flasgo import Flasgo

app = Flasgo(
    settings={
        "METRICS_ENABLED": True,
        "METRICS_BEARER_TOKEN": os.environ["FLASGO_METRICS_TOKEN"],  # 32+ bearer-safe ASCII characters
    }
)
```

The metrics endpoint (`METRICS_PATH`, default `/metrics`) requires that bearer token, answers only `GET` and `HEAD`
(other methods get `405`), does not instrument itself, and labels HTTP metrics with route
templates rather than user-controlled paths. The configured secret must use the standard bearer-token ASCII
character set; malformed or non-ASCII request credentials receive `401 Unauthorized`, and repeated failures are
throttled with `429` like other security failures. Metrics responses are `no-store` while `ENFORCE_NO_STORE_CACHE`
is enabled (the default) and do not create session or CSRF cookies.

Flasgo exposes request count, active requests, status-class-aware request duration, successfully sent response-body size,
and response-send failures. WebSocket metrics cover active and completed connections with route and outcome labels,
using duration buckets that remain useful for connections lasting up to 24 hours. Background-task and lifespan
outcomes are included alongside `flasgo_info` and the standard Python, garbage-collector, and process metrics. HTTP
methods use the bounded RFC method set and `_OTHER`; exact status codes are retained on counters, while duration and
response-size distributions use bounded `1xx` through `5xx` classes. Route templates remain bounded dimensions.
Pre-dispatch `431` rejections are counted under the `<unmatched>` route.

Prometheus requests OpenMetrics during normal content negotiation. When OpenTelemetry tracing is also enabled,
Flasgo attaches the active `trace_id` and `span_id` to request-duration, response-size, and request-counter exemplars,
allowing a dashboard to jump from an anomalous metric observation to its trace. Plain Prometheus text remains the
fallback for clients that do not request OpenMetrics.

Additional metrics cover event-loop lag, backend operation latency/outcomes, bounded rejection and internal-error
reasons, pending/running background tasks, and streaming response start/first-body timing, bytes, and outcomes.
`app.metrics_registry` exposes the application-local registry for custom Prometheus metrics and returns `None` when
metrics are disabled. See [the metrics reference](METRICS.md) for names, measurement boundaries, the lifespan-owned
sampler settings, custom metric examples, security considerations, and the local overhead benchmark.

The registry is per process. For multi-worker deployments, expose and scrape every worker as a distinct Prometheus
target or place a supported aggregation layer in front of them; scraping a load-balanced `/metrics` URL can sample a
different worker on each scrape.

OpenTelemetry tracing is a separate optional extra. It keeps Prometheus as the metrics implementation and exports
traces over OTLP/HTTP using standard OpenTelemetry environment variables:

```bash
uv add 'flasgo[otel]'
export OTEL_EXPORTER_OTLP_ENDPOINT="https://otel-collector.example.com"
export OTEL_EXPORTER_OTLP_HEADERS="authorization=Bearer%20${OTEL_TOKEN}"
```

```python
app = Flasgo(
    settings={
        "OTEL_ENABLED": True,
        "OTEL_SERVICE_NAME": "billing-api",
        "OTEL_SERVICE_VERSION": "1.4.0",
        "OTEL_TRACE_SAMPLE_RATIO": 0.25,
        "OTEL_EXCLUDED_PATHS": {"/health"},
    }
)
```

HTTP span names and `http.route` use bounded route templates. Known methods (including `QUERY`) appear in the span
name; unknown methods use the stable `HTTP` placeholder so trace-name cardinality stays bounded. HTTP URL attributes
contain the real request path so stable OpenTelemetry semantic conventions remain accurate, while every non-empty
query value is replaced with `REDACTED` before instrumentation. WebSocket URL attributes remain template-only. `OTEL_EXCLUDED_PATHS` accepts
either exact paths or route templates such as `/reset/<token>`; template exclusions also apply to `405 Method Not
Allowed` requests, and the configured `METRICS_PATH` (default `/metrics`) is always excluded. Export runs in the
SDK batch processor. At lifespan end Flasgo flushes, but does not shut down, tracer providers it creates, so later
lifespan cycles keep exporting; the SDK closes them at interpreter exit. A Flasgo-built provider is also registered
as the process-global tracer provider so other OpenTelemetry instrumentations share its sampler and exporter; set
`OTEL_SET_GLOBAL_PROVIDER` to `False` to keep it private. Pass
`tracer_provider=` to `Flasgo(...)` for tests or an application-owned provider; this enables tracing regardless of
`OTEL_ENABLED`, and the provider's lifecycle remains caller-owned.
Active trace and span IDs are added to Flasgo event logs automatically.
Rejected or ambiguous `Host` values are removed from the scope passed to instrumentation before a denial response is
traced, preventing invalid authority data from entering span URL attributes.

Inspect an app without starting a server:

```bash
uv run flasgo routes app.py
uv run flasgo openapi app.py --output openapi.json
uv run flasgo check app.py
```

Optional database migrations delegate to Alembic without adding an ORM to Flasgo:

```bash
uv add 'flasgo[db]'
uv run flasgo db init
uv run flasgo db migrate -m "create users"
uv run flasgo db upgrade
uv run flasgo db downgrade
```

`upgrade` defaults to `head` and `downgrade` to `-1`; pass a revision to target another one, or `--sql` to print the
SQL without changing the database. `flasgo db init --directory` sets the migration directory (default `migrations`).
After `init`, Flasgo prints the next steps: set `sqlalchemy.url` in `alembic.ini`, point `target_metadata` in
`env.py` at your models, then run `migrate` and `upgrade` (repeating any `--config` or `--pyproject` you passed).

The everyday Alembic commands are available too, so you rarely need to call `alembic` directly:

```bash
uv run flasgo db revision -m "backfill emails"   # empty migration to write by hand
uv run flasgo db current --check-heads           # fails unless the database is at the latest revision
uv run flasgo db history --indicate-current
uv run flasgo db stamp head                      # record a revision without running migrations
uv run flasgo db check                           # fails if models changed without a migration
```

`current --check-heads` and `check` exit with status 1 on failure, which makes them useful CI gates. Alembic errors,
such as running `init` in a directory that is not empty, print a one-line message instead of a traceback. So does a
missing, unparsable, or still-placeholder `sqlalchemy.url`, naming the file to fix. Other errors raised by `env.py`,
including a bad URL it reads from somewhere else such as an environment variable, keep their traceback.

Alembic settings can live in `alembic.ini`, in a `[tool.alembic]` table in `pyproject.toml`, or both, as with the
`alembic` command; when both hold settings, Alembic merges them. `flasgo db` reads whichever of `alembic.ini` and `pyproject.toml` in the current directory holds
Alembic settings, so a project that moved everything into `pyproject.toml` and deleted `alembic.ini` keeps working:

```toml
[tool.alembic]
script_location = "%(here)s/migrations"
prepend_sys_path = ["."]
```

`flasgo db init --template pyproject` (or `pyproject_async`) creates that table for a new project, recording a relative
`--directory` as `%(here)s/...` so the file works on every machine. Alembic still writes
an `alembic.ini` for the database URL and logging; you can delete it once `env.py` gets the URL another way. Use
`flasgo db --config` and `flasgo db --pyproject` to point at files elsewhere (defaults `alembic.ini` and
`pyproject.toml`); like Alembic, `--config` also accepts a path to a `pyproject.toml`. Unlike the `alembic` command,
`flasgo db` does not read the `ALEMBIC_CONFIG` environment variable.

## Codebase guide

Flasgo keeps each framework concern in a small module so new contributors can change one area without needing to understand the whole project at once:

- `flasgo/cli.py` and `flasgo/server.py`: the `flasgo` command and the Uvicorn development server.
- `flasgo/app.py`: ASGI entrypoint, request dispatch, middleware, routing integration, sessions, auth checks, rate-limit enforcement, and error handling.
- `flasgo/routing.py`: Flask-style path parsing and route matching.
- `flasgo/blueprints.py`: blueprints and their atomic registration.
- `flasgo/exceptions.py`: `HTTPException` and `abort`.
- `flasgo/globals.py`: the Flask-style `request`, `session`, and `current_user` proxies.
- `flasgo/_request.py`: request headers, cookies, query strings, body parsing, JSON, and forms.
- `flasgo/response.py`: response objects, response coercion, redirects, JSON, templates, and header validation.
- `flasgo/streaming.py`: `StreamingResponse`, server-sent events, and NDJSON streaming.
- `flasgo/contracts.py`: `response_model=` validation and public-field filtering.
- `flasgo/websockets.py`: WebSocket state, messages, close handling, and protocol limits.
- `flasgo/background.py`: post-response best-effort task execution.
- `flasgo/params.py`, `flasgo/validation.py`, and `flasgo/di.py`: endpoint plans, stdlib validation, and dependency resolution.
- `flasgo/openapi.py`: OpenAPI operations, request/response schemas, validation contracts, and auth requirements.
- `flasgo/docs.py`: the Swagger UI page for the optional docs endpoint.
- `flasgo/policy.py`: policy snapshots and `flasgo check --deploy` findings.
- `flasgo/jwt.py`: optional strict HS256 token encoding and authentication backend.
- `flasgo/logging.py`, `flasgo/metrics.py`, and `flasgo/telemetry.py`: request correlation and optional observability.
- `flasgo/security.py`: security configuration, CSRF, allowed hosts, secure cookies, and default security headers.
- `flasgo/cors.py`: validated route CORS policies, preflight handling, and response-header generation.
- `flasgo/ratelimit.py`: route decorator metadata and the in-process sliding-window limiter.
- `flasgo/stores.py`, `flasgo/redis_ratelimit.py`, and `flasgo/server_sessions.py`: shared storage, Redis-backed rate
  limiting, and server-side sessions.
- `flasgo/_threads.py`: worker threads that run sync handlers, dependencies, hooks, and auth code.
- `flasgo/auth.py`: users, auth backends, permissions, and bearer-token helpers.
- `flasgo/_session.py`: signed session serialization. `flasgo/request.py` and `flasgo/session.py` only re-export
  their public names so `from flasgo.request import Request` keeps working.
- `flasgo/staticfiles.py`: static file resolution and safe file serving.
- `flasgo/templating.py`: Jinja environment setup and template loading protections.
- `flasgo/testing.py` and `flasgo/testing_stream.py`: synchronous and async ASGI test client and stream helpers.
- `flasgo/debug.py`: the development error page.

When adding a feature, prefer the existing pattern: keep public decorators on `Flasgo`, keep standalone helpers
importable from `flasgo`, add focused tests beside related behavior, and run the verification bundle above before
handing off.

## Public API surface

- CLI: `run`, `routes`, `openapi`, `check`, and optional `db` migration commands
- Core types: `Flasgo`, `Settings`, `Request`, `Response`, `Session`, `BackgroundTasks`, `CORSConfig`
- Routing and lifecycle: `Flasgo.route`, `Flasgo.get`, `Flasgo.post`, `Flasgo.put`, `Flasgo.patch`,
  `Flasgo.delete`, `Flasgo.websocket`, `Flasgo.lifespan`, `Flasgo.state`, `Flasgo.before_request`,
  `Flasgo.after_request`, `Flasgo.errorhandler`, `Flasgo.add_route`, `Flasgo.add_websocket_route`, `Flasgo.run`
- App integrations: `Flasgo.register_auth_backend`, `Flasgo.authorize`, `Flasgo.ratelimit`,
  `Flasgo.configure_templates`, `Flasgo.render_template`, `Flasgo.render_template_async`, `Flasgo.configure_static`, `Flasgo.test_client`,
  `Flasgo.resolve_outbound_url`, `Flasgo.aresolve_outbound_url`, `Flasgo.openapi_spec`, `Flasgo.metrics_registry`
- Parameter and validation helpers: `Body`, `Query`, `Header`, `Cookie`, `Form`, `Depends`, `ValidationIssue`,
  `RequestValidationError`, `FormValidationError`
- Request data: `FormData`, `UploadedFile`
- HTTP errors: `HTTPException`, `abort`
- Auth and identity: `User`, `AuthResult`, `AllowAny`, `IsAuthenticated`, `HasScope`, `bearer_token_backend`,
  `extract_bearer_token`, `jwt_backend`, `encode_jwt`
- Rate limiting: `RateLimitRule`, `rate_limit`
- WebSockets: `WebSocket`, `WebSocketDisconnect`, `WebSocketException`
- Testing: `TestClient`, `TestResponse`, `AsyncTestStream`, `SyncWebSocketSession`,
  `AsyncWebSocketSession`, `WebSocketHandshakeError`
- Flask-style globals and responses: `request`, `session`, `current_user`, `jsonify`, `redirect`,
  `Response.redirect`, `is_safe_redirect_target`
- Templating: `BaseLoader`, `SecureTemplateLoader`, `JinjaTemplates`, `Template`, `TemplateNotFound`,
  `create_template_environment`, `render_template`, `Response.template`
- Logging: `FlasgoJSONFormatter`, `configure_logging`
- SSRF controls: `SSRFConfig`, `SSRFGuard`, `SSRFResolvedURL`, `SSRFViolation`
- Blueprints, contracts, streaming, and shared storage: see the next section
- Flask-style path params: `<name>` or `<str:name>`, `<int:name>`, `<float:name>`, `<path:name>` (at most one
  `path` converter per route)
- Optional OpenAPI spec + Swagger UI docs (disabled by default)
- Response coercion:
  - `str` / `bytes`
  - `None` (empty `204 No Content`)
  - mapping / `list` (JSON)
  - `(body, status)` / `(body, status, headers)`
  - `Response`
  - dataclass instances (recursive JSON; underscore-prefixed fields are omitted at every dataclass level)

## Application structure, contracts, and shared storage

Flasgo provides the following opt-in APIs. The website guides cover
[blueprints](https://flasgo.dev/guides/blueprints-and-url-generation/),
[policy checks](https://flasgo.dev/guides/policy-and-deployment-checks/),
[dependencies](https://flasgo.dev/guides/request-data-and-dependencies/),
[response contracts](https://flasgo.dev/guides/response-contracts/),
[streaming](https://flasgo.dev/guides/streaming-responses/), and
[shared storage](https://flasgo.dev/guides/shared-storage/), including defaults, migration behavior, and testing.

- `Blueprint`: reusable HTTP route groups with nested prefixes, namespaced endpoints, additive permissions,
  shared dependencies, and atomic registration through `Flasgo.register_blueprint`. In a blueprint with `backend=...`, every
  route needs a permission, from `permissions=[...]` or `authorize()`, or `public=True`. Registration fails otherwise,
  because a backend alone protects nothing. A nested blueprint with permissions of its own needs its own `backend=...` too.
- `url_for` and `Flasgo.url_for`: validated relative URL generation, also available in configured Jinja templates. If several
  applications share a `JinjaTemplates` object, the one that handles the request or renders the template is used.
- `Flasgo.policy_snapshot`, `flasgo routes --policy/--json`, and `flasgo check --deploy/--against/--json`:
  inspect framework policy and review changes in CI without exporting secrets. Save baselines atomically with
  `flasgo routes app.py --json --output policy.json` (`-o`); this keeps app import output out of the snapshot.
- `Depends`: sync/async generator providers with function/request lifetimes and deterministic cleanup;
  `Flasgo.override_dependencies` supplies context-local test overrides.
- `response_model=` and `ResponseValidationError`: opt-in response validation and recursive public-field filtering
  using dataclasses; existing untyped responses keep their behavior.
- `StreamingResponse`, `EventSourceResponse`, `ServerSentEvent`, and `NDJSONResponse`: bounded async streaming,
  safe JSON event framing, deadline-bounded disconnect and producer cleanup, and incremental tests through
  `TestClient.astream`.
  At most 128 iterator cleanup tasks run process-wide; a further 128 can wait in a queue that drains automatically
  on their owning event loops. A full queue raises `RuntimeError` and leaves `aclose()` retryable. Keep the owning
  loops running until queued finalizers finish; closing a loop first prevents its pending cleanup and logs an error.
- `RedisStore`, `RedisRateLimiter`, `ServerSideSessions`, `MemoryStore`, and `StoreUnavailable`: optional shared
  route quotas and revocable server-side sessions, with atomic updates and explicit failure behavior.
  Install `flasgo[redis]` for the Redis/Valkey client adapter. Signed-cookie sessions remain the default.

## Flask-style globals

```python
from flasgo import Flasgo, jsonify, request

app = Flasgo()


@app.get("/inspect")
def inspect():
    return jsonify({"method": request.method, "path": request.path})
```

`current_user` is anonymous on routes without `authorize()`, and in `before_request` hooks, because nothing has checked the
credentials yet. To show who is logged in on a public page, use `@app.authorize(AllowAny())` with your backend.

## Templating

Flasgo includes a Jinja2 wrapper with secure defaults for HTML rendering:

- Sandboxed environment
- Strict undefined variables
- Autoescaping enabled by default
- Loader protections against path traversal and symlink escapes outside configured template roots
- Templates larger than `max_template_bytes` (256 KiB by default, set through `configure_templates`) are refused

Create the environment once during app startup and reuse it:

```python
from flasgo import Flasgo, Response

app = Flasgo()
app.configure_templates("templates")


@app.get("/")
def home() -> Response:
    return Response.template(
        "home.html",
        templates=app.templates,
        context={"title": "Welcome"},
    )
```

If you only need the rendered string, use the app helper:

```python
html = app.render_template("home.html", {"title": "Welcome"})
```

Returned text is sent as `text/plain`. Use `Response.html(html)` to send it as a page. With `DEBUG=True`, changed templates
are loaded again without a restart.

For templates configured with `enable_async=True`, use `await app.render_template_async(...)` or
`await app.templates.render_async(...)` inside an async handler. Synchronous rendering remains supported outside a
running event loop; inside one, the synchronous helpers raise a clear error.

## Forms

Flasgo has built-in parsing for `application/x-www-form-urlencoded` and `multipart/form-data`:

```python
from flasgo import Flasgo, Request

app = Flasgo()


@app.post("/signup")
async def signup(request: Request) -> dict[str, object]:
    form = await request.form()
    avatar = form.file("avatar")
    return {
        "email": form.get("email"),
        "interests": form.getlist("interests"),
        "avatar_name": avatar.filename if avatar else None,
    }
```

`await request.form()` returns a `FormData` object with `get`, `getlist`, `file`, and `filelist`. Upload filenames
are sanitized at parse time: path components and control characters are removed, and surrounding whitespace and dots
are normalized until no dot prefix or suffix remains; a name that sanitizes to nothing becomes `upload`.
`UploadedFile.filename` is therefore path-component-free, but
it remains client-supplied metadata; generate an application-owned name when uniqueness or platform portability
matters. Multipart requests are limited to
`MAX_MULTIPART_PARTS` parts and `MAX_FORM_FIELDS` text fields (1000 each by default); oversubscribed requests are
rejected with `413`. `MAX_FORM_FIELDS` also limits `application/x-www-form-urlencoded` bodies and query-string
parameters. The multipart pre-scan counts only boundary delimiter lines, so boundary text embedded within a
payload line remains valid file data.

When request parsing fails, Flasgo returns actionable `400` responses. For example, invalid JSON from `await request.json()` tells the caller to send valid JSON with `Content-Type: application/json`, and malformed multipart requests explain that the boundary/header is missing.

## Static files

You can register static assets at app construction time or later:

```python
from flasgo import Flasgo

app = Flasgo(static_folder="static")
app.configure_static("assets", url_path="/assets", cache_max_age=86400)
```

Both default to `url_path="/static"` and a one-hour `cache_max_age`; `url_path="/"` serves the directory at the site
root. Static responses use safe path normalization, block dotfiles and directory escapes, and include `ETag` and
`Last-Modified` headers; a matching `If-None-Match` returns `304` (`If-Modified-Since` is not evaluated). `GET` bodies stream in bounded 64 KiB chunks through worker threads;
`HEAD` returns the same metadata without the content. Text files get `charset=utf-8` if they are UTF-8, name no other encoding
themselves, and are not larger than 1 MiB. To find out, Flasgo reads such a file at the first request for each version of it,
also for `HEAD`; it does not open files for `HEAD` otherwise. Publicly cacheable responses do not emit
framework-managed CSRF or session cookies. If a handler changes the session and returns such a response, the change is
dropped and logged as `session-change-dropped`. Clearing the session is the exception: the response is then sent as
private, so that a logout takes effect.

## Testing

Flasgo ships with an official test client:

```python
from flasgo import Flasgo

# Testing example only. For browser-facing production apps keep CSRF enabled.
app = Flasgo(settings={"CSRF_ENABLED": False})


@app.post("/api/login")
async def login() -> dict[str, bool]:
    return {"ok": True}


client = app.test_client()

response = client.post("/api/login", json={"username": "alice"})
assert response.status_code == 200
```

The client supports cookies, `json=`, `data=`, multipart `files=`, `follow_redirects=True`, and async requests via
`await client.arequest(...)`. Pass `headers=[("x-version", "1"), ("x-version", "2")]` when a test must preserve
repeated wire headers. Use the client as a context manager for lifespan and WebSocket tests:

```python
with app.test_client() as client:
    with client.websocket_connect("/rooms/1") as websocket:
        websocket.send_json({"message": "hello"})
        assert websocket.receive_json()["echo"]["message"] == "hello"
```

## Flask migration guide

See [MIGRATING_FROM_FLASK.md](MIGRATING_FROM_FLASK.md) for the canonical Flask to Flasgo migration guide, including official examples for templates, JSON routes, redirects, forms, static files, testing, and ASGI deployment.

## Django-like settings

```python
import os

from flasgo import Flasgo

app = Flasgo(
    settings={
        "SECRET_KEY": os.environ["FLASGO_SECRET_KEY"],
        "ALLOWED_HOSTS": {"api.example.com"},
        "CSRF_ENABLED": True,
    }
)
```

You can also pass a Python module path string (`"myproject.settings"`), and Flasgo will load uppercase settings attributes.

## Auth and permissions

```python
from flasgo import Flasgo, HasScope, IsAuthenticated, User, bearer_token_backend

app = Flasgo()


def validate_token(token: str):
    if token == "token-123":
        return User(id="alice", is_authenticated=True, scopes=frozenset({"admin"}))
    return None


app.register_auth_backend("bearer", bearer_token_backend(validate_token))


@app.get("/admin")
@app.authorize(IsAuthenticated(), HasScope("admin"), backend="bearer")
def admin():
    return "ok"
```

Auth behavior:

- Unauthenticated requests are denied with `401 Unauthorized`.
- Authenticated requests without permission are denied with `403 Forbidden`.
- `405 Method Not Allowed` responses include an `Allow` header so clients can retry with a supported method.
- `authorize()` also protects routes served by a bound method, a `functools.partial`, or a callable object, also if a
  partial is bound again. It can be applied to the function, the method, `__call__`, the partial, or the class, above or
  below `@classmethod`, `@staticmethod`, and `@dataclass`. Authorize static methods themselves, because a static method
  does not know its class.
- `authorize()` counts for the application it belongs to. If you register a blueprint on two applications, authorize its
  routes with both, or put all permissions on the blueprint. Otherwise the second application does not start, unless the
  route is registered with `public=True`.
- Applying `authorize()` more than once to an endpoint adds up: every permission must pass. All calls must name the same
  backend. If a `functools.wraps` wrapper has a route of its own, its permissions apply to that route only, unless the
  wrapped endpoint has none.
- `HasScope(...)` permissions are emitted as sorted OpenAPI security scopes (or roles for non-OAuth schemes).

Custom backends can declare a local OpenAPI 3.2 Security Scheme Object at registration. The metadata describes the
credentials accepted by the application-owned backend; it does not implement an OAuth authorization server:

```python
app.register_auth_backend(
    "deviceOAuth",
    bearer_token_backend(validate_token),
    openapi_scheme={
        "type": "oauth2",
        "oauth2MetadataUrl": "https://identity.example.com/.well-known/oauth-authorization-server",
        "flows": {
            "deviceAuthorization": {
                "deviceAuthorizationUrl": "https://identity.example.com/device",
                "tokenUrl": "https://identity.example.com/token",
                "scopes": {"read": "Read account data"},
            }
        },
    },
)
```

Flasgo validates and copies this metadata when the backend is registered. OAuth and OpenID URLs must use HTTPS,
`deprecated` and JSON-safe `x-` extensions are supported, and external Security Scheme references are intentionally
rejected to avoid downstream dereferencing and name-resolution hazards.

`bearer_token_backend(..., scheme="Token")` advertises the configured case-normalized HTTP authentication scheme.
Prefixes that are not valid HTTP authentication-scheme tokens remain usable at runtime but receive no automatic
OpenAPI security metadata; supply an accurate local `openapi_scheme` explicitly if the backend has a standard contract.

For a self-contained HS256 bearer backend, install `flasgo[jwt]` and register the strict helper:

```python
import os

from flasgo import HasScope, IsAuthenticated, jwt_backend

app.register_auth_backend(
    "jwtAuth",
    jwt_backend(
        os.environ["JWT_SECRET"],  # at least 32 bytes
        issuer="https://identity.example.com",
        audience="billing-api",
    ),
)


@app.get("/admin")
@app.authorize(IsAuthenticated(), HasScope("admin"), backend="jwtAuth")
def admin():
    return {"ok": True}
```

The helper accepts HS256 only and requires `iss`, `aud`, `exp`, `iat`, and `sub`. Prefer short-lived tokens in the
`Authorization: Bearer` header; never put tokens in query strings. Authorized routes automatically reference the
registered JWT bearer scheme in OpenAPI.

## SSRF protection helpers (CWE-918)

For outbound URLs from user input, resolve a pinned connection target before fetching:

```python
from flasgo import Flasgo

app = Flasgo(
    settings={
        "SSRF_ALLOWED_SCHEMES": {"https"},
        "SSRF_ALLOWED_HOSTS": {"api.example.com"},
    }
)

target = app.resolve_outbound_url("https://api.example.com/data")
```

Inside async handlers, use `await app.aresolve_outbound_url(url)` instead. It resolves DNS in separate threads, bounded
by `SSRF_RESOLUTION_TIMEOUT_SECONDS` (5s default, fails closed on timeout), so slow lookups do not hold up the event loop,
static files, or other requests. The synchronous variant blocks the calling thread during resolution.

The system resolver cannot be cancelled, so a lookup that timed out keeps running until the resolver gives up. Each app
runs at most 64 lookups at once, and further ones wait within the same timeout. A client that sends many slow hostnames
can therefore still delay other outbound lookups: rate-limit routes that accept URLs, and lower the resolver's own
timeout where you can (for example `options timeout:2 attempts:1` in `/etc/resolv.conf`).

By default (`SSRF_ENABLED=True`), Flasgo blocks unsafe schemes, embedded credentials (unless
`SSRF_ALLOW_USERINFO=True`), localhost/private network targets, and unresolved hosts. Setting
`SSRF_RESOLUTION_TIMEOUT_SECONDS=None` removes the async DNS deadline. `SSRF_ALLOW_PRIVATE_NETWORKS=True` permits only
RFC 1918 IPv4, unique-local IPv6 (`fc00::/7`), and deprecated site-local IPv6 (`fec0::/10`) destinations; loopback,
link-local, multicast, reserved, and unspecified addresses remain blocked. Connect to `target.url` and send
`target.host_header` as the HTTP `Host` header when your HTTP client supports it. `target.original_url` is for
logging only; fetching it re-resolves DNS and reopens a DNS-rebinding window between validation and connection.
Disable automatic redirect following in your HTTP client, or re-run the resolver on every redirect `Location`;
a validated first hop says nothing about where the second hop points.

`SSRF_ALLOW_UNRESOLVABLE_HOSTS=True` is a narrow compatibility opt-in for ordinary resolver failures or empty DNS
answers. Such a result has no pinned address and returns the original URL, so use it only when a separate trusted
network control resolves and constrains the destination. The opt-in never applies to async DNS timeouts: timeout
always raises `SSRFViolation`, even when unresolvable hosts are otherwise allowed.

## Redirect targets

`redirect()` and `Response.redirect()` intentionally do not validate the target beyond header safety (matching
Flask/Django behavior). Never pass request-controlled input such as a `next` query parameter without checking it;
use `is_safe_redirect_target()` to accept only relative, same-origin targets. It returns `False` for malformed URLs
and for forward-slash or backslash authority forms that browsers can normalize to `//host`:

```python
from flasgo import Flasgo, Response, is_safe_redirect_target, redirect

app = Flasgo()


@app.get("/login")
def login(next: str = "/") -> Response:
    return redirect(next if is_safe_redirect_target(next) else "/")
```

## Automatic API docs

Flasgo can expose:

- OpenAPI JSON (default path: `/openapi.json`)
- Swagger UI (default path: `/docs`)

Docs are disabled by default for safer production posture. Enable and customize with settings:

```python
import hmac
import os

from flasgo import Flasgo, User, bearer_token_backend

docs_token = os.environ["FLASGO_DOCS_TOKEN"]


def validate_docs_token(token: str) -> User | None:
    if hmac.compare_digest(token, docs_token):
        return User(id="docs", is_authenticated=True)
    return None


app = Flasgo(
    settings={
        "ENABLE_DOCS": True,
        "DOCS_AUTH_BACKEND": "docs",
        "DOCS_PATH": "/api-docs",
        "OPENAPI_PATH": "/api/openapi.json",
        "API_TITLE": "My API",
        "API_VERSION": "1.2.3",
        "API_DESCRIPTION": "Internal service API",
        "API_SERVERS": ["https://api.example.com"],
    }
)

app.register_auth_backend("docs", bearer_token_backend(validate_docs_token))
```

Generated OpenAPI 3.2 operations document the framework error responses that apply to them: `413`/`415` on body and form
endpoints, `422` with the validation-error schema on operations with validated query, header, cookie, body, or form
parameters, `403` on unsafe methods while CSRF protection is enabled, `429` on rate-limited routes, and `401`/`403`
on authorized routes. The generated document declares the JSON Schema 2020-12 dialect and is validated in the test
suite. Standard operations, including `QUERY`, use Path Item fields; other valid HTTP methods use OpenAPI 3.2
`additionalOperations`. Swagger UI is pinned to an exact distribution with subresource-integrity hashes; its inline
script and style run under a rotating per-request CSP nonce. Set `DOCS_AUTH_BACKEND` to protect both documentation
endpoints with an existing authentication backend whenever they are reachable beyond a trusted development environment.
See [SECURITY.md](SECURITY.md) for the current observability security boundaries and deployment guidance.

The framework core remains intentionally small so its security and runtime behavior stay straightforward to audit.
