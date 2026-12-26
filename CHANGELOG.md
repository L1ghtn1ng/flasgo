# Changelog

## [Unreleased]

## [0.13.0] - 2026-12-26

### Upgrading from 0.12.0

Review these behaviour changes before upgrading. The entries under Changed have the details:

- Plain `def` handlers, dependencies, hooks, error handlers, and authentication code run in worker threads. Protect module-level
  state that they change with a lock, do not share connections between threads, and use `async def` for code that needs the
  running event loop.
- `authorize()`, `Depends()`, and `Blueprint(backend=...)` in places where they protected nothing now stop the application from
  starting. Run `flasgo check --deploy` to find them. It also fails without a `SECRET_KEY` now.
- A permission function that returns a `Response`, an exception, or a `(body, status)` tuple now denies access. Return `False`,
  or raise `HTTPException`.
- An `async def` rate-limit `key_func`, `float("inf")` for the form, multipart, and `MAX_VALIDATION_*` limits, and settings of the
  wrong type are refused.
- Rate limits count an IPv6 client by its /64 network. While processes with 0.12 and 0.13 share a Redis database, a client can get
  more than its quota.

### Added

- `SYNC_WORKER_THREADS` (default `40`) limits how many requests in one app run synchronous code at the same time.
- `flasgo check --deploy` reports a missing `SECRET_KEY` (`FG012`) and settings that look misspelled (`FG013`), such as
  `SESSION_COOKIE_SAMESITE`. Both are logged at startup too. A deployment check that passed without a key now fails.
- `flasgo check` reports a `DOCS_AUTH_BACKEND` that is not registered, and routes that break `/openapi.json`.
- The log tells whether a CSRF check failed because of the origin or the token, warns about session cookies that are too long for
  browsers, and names routes as the metrics do.
- `flasgo check --deploy` reports `authorize()` on a function that no route runs (`FG014`), usually because a decorator between the
  two lacks `functools.wraps`. It is logged at startup too.
- `WEBSOCKET_SEND_TIMEOUT_SECONDS` (default `20`) limits how long a message to a WebSocket client may wait.
- `@bp.get("")` on a blueprint with a prefix serves the prefix itself.
- `python -m benchmarks.requests` measures in-process request overhead with the default security settings, browser-like
  headers, and session and CSRF cookies.
- `AGENTS.md` with rules for changes to Flasgo, first of all a security check of every fix and feature.

### Changed

- Synchronous application code now runs in worker threads: plain `def` route and WebSocket handlers, dependency
  providers (including generator setup and teardown), `before_request` and `after_request` hooks, error handlers,
  authentication backends, bearer-token validators, and custom permission functions. All sync code in one
  request runs on the same thread. Review sync code for these effects:
  - It can run at the same time as other requests, so module-level state it changes needs a lock.
  - It has no running event loop, so `asyncio.get_running_loop()` and `asyncio.create_task()` raise `RuntimeError`. Use
    `async def` for that code.
  - A `ContextVar` token created in sync code can be reset only in sync code, and one created in async code only in async
    code.
  - Objects tied to the thread that created them fail in another one. A sqlite3 connection from a `def` dependency raises
    `sqlite3.ProgrammingError` in an `async def` handler, and one opened when the application starts raises it in every `def`
    handler. Open a connection per request, with `check_same_thread=False` or in an `async def` dependency if the handler is
    `async def`. The same goes for `threading.local` data and for asyncio objects such as locks and futures. `signal.signal()`
    works in the main thread only.
  - With `ServerSideSessions(MemoryStore())`, parallel requests that change the same session can now get the documented
    `409` conflict response. Sync handlers in a single process previously ran one after another, which hid the conflict.
- Repeated `authorize()` calls on one endpoint, or on a wrapper of it, now add up. Previously only one of them applied,
  so `authorize(IsAuthenticated())` above `authorize(HasScope("admin"))` dropped the scope check. Naming a different
  backend raises `ValueError`, or stops the application from starting if the wrapper was authorized first. If a wrapper has a route of its own, its requirements apply to that route only, unless the
  wrapped endpoint has none.
- `@app.ratelimit` above the route decorator, on a `functools.wraps` wrapper that has no route of its own, now applies to
  the route decorator directly below that wrapper. Limits on the `__call__` of an object, or on a function served through `functools.partial`, are
  enforced too. All of these were silently ignored before.
- Rate limits and failure throttling count an IPv6 client by its /64 network, and IPv4 addresses embedded in IPv6 as
  IPv4. `max_keys` of `RateLimiter` and `RedisRateLimiter` now applies to each scope instead of to all of them together.
  While processes with 0.12 and this version share a Redis database, and for one window after that, they do not see everything
  that the other one counted, so a client can get more than its quota: 0.12 still gives each IPv6 address one of its own, and
  neither version sees what the other one counted for an IPv6 client. `max_keys` is counted separately.
- Request JSON containing an unpaired surrogate, such as `"\ud800"`, is rejected with `400` (close code `1007` on a
  WebSocket).
- Request JSON with a number out of range, such as `1e999`, or nested more than 128 levels deep is rejected with `400` too.
  For a field typed `float`, `1e999` used to give `422`.
- Responses with a `response_model` may nest four times as deep as `MAX_VALIDATION_DEPTH`. `EventSourceResponse` and
  `NDJSONResponse` use the same limits as `response_model`, and send items longer than `max_chunk_bytes` in several chunks
  instead of ending the stream.
- Keyword arguments bound with `functools.partial` can no longer be set by the client, on endpoints as well as dependencies.
  Only a parameter in the route's own path still takes precedence over one bound on the endpoint.
- `authorize()` and `ratelimit()` raise `TypeError` on objects that cannot be called, such as a `property`. `authorize()` also
  does so for a permission that does not accept `(request, user)`, which includes `@app.authorize` without parentheses.
- Requests with several `Authorization` headers are not authenticated by `bearer_token_backend()` and `jwt_backend()`.
- Outbound URLs whose host has more than 256 addresses are rejected, and so is the Azure platform address `168.63.129.16`.
- Requests take less framework time. Response header and cookie validation, host checks, route lookup, cookie parsing,
  CORS origin parsing, and the setup of unused dependency scopes are cheaper; no check was removed. Compared with 0.12.0, a
  simple request to an `async def` handler takes about 15 to 35% less time. One to a `def` handler that does almost nothing
  takes about 20% longer, because it moves to a worker thread and back.
- Typed request bodies and `response_model` projection are faster, most of all for lists of models. Plain data in a
  `response_model` is no longer copied value by value.
- Multipart parsing copies uploaded data once instead of twice.
- Static files up to 64 KiB are opened, read, and closed in one worker-thread call. If the first read of a static file
  fails, the request now fails before a response is started, as it already did when the file could not be opened.
- WebSocket, SSE, and NDJSON messages reuse JSON encoders and decoders.
- In-process rate limit checks are faster for clients with a long request history. A rule looks back no further than its own
  limit, so a low limit stays cheap in a `scope` shared with rules that keep many more requests.
- Applications with many routes start faster.
- `date`, `datetime`, and `UUID` text longer than 64 characters is rejected, and unknown fields beyond 32 per object
  count toward `MAX_VALIDATION_WORK`.
- Outbound URLs with a backslash or a space in the host or credentials, or with an IPv6 zone ID, are rejected.
  Credentials in the pinned URL are percent-encoded.
- Flasgo adds session cookies, CSRF cookies, and security headers to a copy of the returned `Response`, unless its class
  overrides `send()`. A `Response` object that an application returned more than once used to send one client's session
  cookie to the next.
- Synchronous template rendering with `enable_async=True` now works inside plain `def` handlers, which previously
  returned HTTP 500.
- If the server cannot take a WebSocket message within 20 seconds, usually because the client does not read and the buffers are
  full, the client counts as disconnected: the send raises `WebSocketDisconnect`, and so does a handler that is waiting for that
  client. Raise `WEBSOCKET_SEND_TIMEOUT_SECONDS` if you send large messages over slow connections.
- After Ctrl+C the development server waits at most 3 seconds for open requests, such as event streams, and then runs the
  application's shutdown code. SIGTERM still waits for all requests.
- Security and error logs name the route instead of the path, which can contain a secret such as a password reset token.
- A status below 200 is refused for a `Response`. Clients kept waiting for another response.
- Mistakes that had no effect, or failed on every request, now raise `TypeError` when the application starts:
  `@app.errorhandler(404)`, `@app.get` without parentheses, models, dictionaries, and `UploadedFile` parameters without
  `Body()` or `Form()`, settings or `SecurityConfig` values of the wrong type such as `ALLOWED_HOSTS="localhost"` or a `Decimal` limit, and instances of a `Settings` subclass that
  lacks `@dataclass`.
- **Breaking:** these uses of authorization had no effect and are now errors. Applications that contain them were less protected
  than they looked, and need a change before they start:
  - `authorize()` on a function used through `Depends()`, unless every endpoint that uses it requires the same permissions with
    the same backend. Startup fails with a message that names the dependency and the route. Without a startup event, every
    request fails. `flasgo check` reports it too. Apply `authorize()` to the endpoint instead.
  - `authorize()` on a `before_request` hook, which looks as if it protects the whole application. It fails in the same way.
    Authorize the endpoints, or register them on a `Blueprint` with `permissions=[...]`. The same goes for `after_request` hooks,
    error handlers, authentication backends, and permissions.
  - `Blueprint(backend=...)` with a route that has no permission. `register_blueprint()` raises `ValueError`. Add
    `permissions=[IsAuthenticated()]`, authorize the route, or register it with `public=True`. A nested blueprint needs
    `backend=...` next to its `permissions`, because it does not take over the backend of its parent.
  - `authorize()` of another application on a route, dependency, or `before_request` hook, for example in a blueprint that is
    registered on two applications. The second one does not start unless it requires the same permissions itself. Authorize
    the endpoint with each application. `public=True` or `authorize(AllowAny())` says that everyone may call it there.
  - `Depends()` on a parameter that a decorator's `__signature__` leaves out, or on an attribute that a class does not take in its
    constructor, usually because `@dataclass` is missing. The same goes for the class of a view whose methods are routes.
    Registration raises `TypeError`. If the decorator or the class provides the value itself, annotate it without `Depends()`.
  - `Depends()` on a field of a `Body()` or `Form()` model. The client could set the value. Take it as a parameter of the
    endpoint instead.
  - `Depends()` on a parameter of a hook, error handler, authentication backend, or permission function.
  - `authorize()` on a blueprint's function after `register_blueprint()`, unless the function has another route in the application.
    The blueprint route stayed open. Call `authorize()` first.
  - `authorize()` on a wrapper of an endpoint with a different backend than the endpoint, whichever of them comes first.
- **Breaking:** a permission function that returns a `Response`, an exception, or a `(body, status)` tuple denies access and logs an
  error. All of these are true, so they granted access. A dependency that returns an error response, or an `HTTPException`,
  which nothing receives, stops the request too. Use `abort()` there.
- **Breaking:** an `async def` rate-limit `key_func` raises `TypeError`. Its limits counted wrongly.
- **Breaking:** `float("inf")` is refused for `MAX_FORM_FIELDS`, `MAX_MULTIPART_PARTS`, and the `MAX_VALIDATION_*` settings, where
  it had no effect and the default applied. Set a large number instead. It still means "no limit" for the size, rate, and timeout
  settings that accepted it before. NaN and negative infinity are refused everywhere.
- Limits written as a `float`, such as `5e6`, are used. `MAX_REQUEST_BODY_BYTES` was not enforced then, and for form fields,
  multipart parts, and validation the default applied.
- If several applications share a `JinjaTemplates` object, `url_for` in a template builds the URLs of the application that handles
  the request or renders the template. `Flasgo(templates=...)` adds `url_for` to templates that have none.
- Routes with `{braces}`, and routes added to a blueprint that is already registered, cause a `RuntimeWarning`.
- Static text files that are UTF-8 are sent with `charset=utf-8`. As before, there is no charset for files that are not, that name
  another encoding themselves, as in `<meta charset="windows-1252">`, that are compressed, or that are larger than 1 MiB. To find
  out, the first request for each version of an uncompressed text file of up to 1 MiB reads it, even a `HEAD` request.
- Several routes for one path can share a name, so `url_for("login")` works with separate `GET` and `POST` routes.
- `abort()` before `accept()` refuses a WebSocket with that status. It was logged as an error and sent as `500`.
- Response headers in the test client are case-insensitive.
- Required request parameters and model fields with a type that no request can provide, such as `Decimal` or `TypedDict`,
  raise `TypeError` at registration. They rejected every request before. `NewType`, `Final`, `frozenset`, `Sequence`,
  `type` aliases, and `dict[Any, ...]` are now supported.

### Fixed

- A static file that is overwritten with a shorter one while it is downloaded no longer leaves the client waiting and the server
  unable to shut down. If the file grows, the client gets the announced length.
- `websocket.deny()` with a `Content-Type` header refuses a WebSocket with that status. The server sent nothing.
- Rate-limit headers no longer stay on a `Response` object that a handler returns again.
- A `<float:...>` path parameter with too many digits does not match, instead of becoming infinity.
- WebSocket handlers that only send end when the test client leaves, as on a real server.
- `Blueprint(dependencies=...)` and `rate_limits` accept iterators. Their guards were dropped without an error.
- A blocking call in synchronous application code no longer stops the server from handling other requests. Previously it
  ran on the event loop, so four concurrent requests to a handler that blocked for 0.5 seconds took 2 seconds.
- Unhandled exceptions are logged with their traceback. The log contained only an event name, although the `500` response
  refers to it. Lifespan, WebSocket, and background task failures log theirs at `ERROR` instead of `DEBUG`.
- Telemetry is flushed at shutdown even if the application's own shutdown code fails.
- Sending to a WebSocket whose client has left raises `WebSocketDisconnect` instead of `RuntimeError`, so one client leaving
  no longer breaks a broadcast to the others. The same applies if the server closed it in another task. Only the task that
  called `close()` still gets `RuntimeError`.
- An error handler may return an `HTTPException`, which is sent with its own status.
- An exception object that an application raises again and again, such as one defined at module level, no longer gets slower and
  larger to log with each request, and no longer keeps the data of all of them in memory. While requests that raise it overlap,
  their error handlers can still read its traceback, which may be the one of another of these requests.
- An event source that yields once more after it was cancelled no longer keeps the request open for `cleanup_timeout`.
- WebSocket handlers can be `functools.partial` or callable objects. Every connection to them was denied with `500`.
- `EventSourceResponse` runs its source in one task. `asyncio.timeout`, task groups, and context variables did not work
  across a `yield`.
- Reading `EventSourceResponse(...).iterator` directly closes the source at the end. Before, only closing the response did.
- More than 256 streams can end at the same moment without being logged as failed and losing their background tasks.
- Connection errors and timeouts in an authentication backend or permission check no longer count as failed logins, which
  locked out valid clients after the service recovered. A permission check of a client without a valid credential still
  counts, and so do errors that a client can cause: a request body that does not arrive, and an outbound URL that is refused.
- `current_user`, `session`, and `request` compare equal to the objects they stand for, and a session compares equal to a
  mapping with the same content.
- A dependency given as a bound method runs once per request, and one given as an unhashable object, such as a dataclass
  instance, no longer returns `500`.
- `/openapi.json` no longer returns `500` for enum or literal values that JSON cannot represent, which are converted or left
  out, or for unions with unhashable `Annotated` metadata.
- An `after_request` hook that returns nothing keeps the response. It replaced every response with an empty `204`.
- `redirect()` percent-encodes non-ASCII targets, which led to a wrong URL or a `500`.
- Rate limits that share a `scope` but use different windows count all requests in the longest window, also before the route
  with that window is called.
- `resolve_outbound_url()` uses the first address the resolver returns. It often chose IPv6 on machines without IPv6.
- `request.headers`, `WebSocket.headers`, and `UploadedFile.headers` are case-insensitive.
- `form["name"]` for a missing field returns `400` instead of `500`. It still raises a `KeyError`.
- A file sent for a text field of a form model is rejected instead of being ignored.
- The test client raises `RuntimeError` when a response breaks off, instead of returning the part that was sent.
- The development server no longer restarts when the application writes to a SQLite database or log file.
- The Quick start example in the README runs without a `static` folder.
- A response header value that starts or ends with a space is trimmed. Servers closed the connection without an answer, which
  a client could cause if the value came from the request.
- Ctrl+C runs the application's shutdown code with `--reload` too, and the development server stops without tracebacks.
- Template errors are logged with `DEBUG=True` as well, and changed templates are loaded again.
- `flasgo db init` creates the folder of its configuration file, and `flasgo db downgrade --sql` works without a revision.
- Dictionaries that contain a `date`, `datetime`, `UUID`, enum, or set can be returned, as dataclasses already could.
- API documents describe `-> Response | dict[...]`, `-> str | dict[...]`, and `response_model=str` as they are sent.
- The test client keeps cookies with quotes or non-ASCII characters, as browsers do.

### Security

- Parallel requests can no longer test more credentials than `SECURITY_FAILURE_RATE_LIMIT` allows. The limit was checked
  before authentication and failures were recorded afterwards, so with a backend that waits for I/O every request sent in
  parallel passed the check. Such attempts now wait while unfinished ones could use up the client's remaining failures.
- `Depends()` and other markers are no longer ignored on callable objects, `functools.partial` endpoints, and class
  dependencies in modules with `from __future__ import annotations`, on class dependencies whose class annotates an
  attribute of the same name, or behind a `type` alias. A guard such as `Depends(require_admin)` was skipped, or its value
  could be set in the URL. A parameter annotation that cannot be resolved now raises `TypeError` at registration. The only
  exception is `request: Request`, but not under another name or as a subclass.
- `Depends()` in a `__signature__` set by a decorator is no longer ignored if the wrapped function annotates the same parameter
  without it. If a parameter is annotated with two different dependencies, for example in a class and in its constructor,
  registration fails.
- `Depends()` is rejected with `TypeError` where it was silently ignored: on WebSocket handlers, on `**kwargs`, in the
  `__call__` of a class-based decorator if the endpoint lacks the parameter, without the parentheses, and as the annotation
  itself instead of in `Annotated`. `Header`, `Cookie`, `Body`, and `Form` need the parentheses too.
- Returning `(response, status, headers)` no longer changes the `Response` object, which leaked the status and headers to
  other clients if the application returned it again.
- Clearing the session takes effect when the handler returns a response with `allow_public_cache=True`. Such a logout was
  dropped before. Other session changes on these responses are still dropped, and now logged.
- `authorize()` on a method or on an object's `__call__` is no longer ignored. Routes served by a bound method, callable
  object, or `functools.partial` were reachable without authentication, over HTTP and WebSocket.
- `is_safe_redirect_target()` rejects surrounding whitespace. A target such as `" ///evil.example"` passed the check but
  sent browsers to another site.
- The SSRF guard rejects over-long hostnames before encoding them. A 12 KB URL blocked the event loop for about 2.5
  seconds.
- With `SSRF_ALLOW_USERINFO=True`, a backslash in the credentials no longer lets clients such as `requests` connect to a
  different host than the one checked.
- An IPv6 zone ID can no longer match a `.example.com` entry in `SSRF_ALLOWED_HOSTS`.
- DNS lookups that timed out in `aresolve_outbound_url()` no longer hold up static files, metrics, or an unlimited queue
  of later lookups. They run in their own threads.
- Request models with a `set[UUID]` or `set[int]` field no longer take quadratic time for items chosen to collide. A 320 KB
  request blocked the event loop for about 3 seconds.
- Long or numerous unknown fields, and long date, datetime, or UUID text, no longer bypass `MAX_VALIDATION_WORK` in recursive
  union models.
- Another website, or a page on another subdomain, can no longer lock a visitor out of authorized routes by loading them, or
  `/metrics`, 50 times. Failures that the browser marks as coming from elsewhere are limited separately, at half of
  `SECURITY_FAILURE_RATE_LIMIT`. Those without a credential do not affect visitors who follow a link, and a permission denied to
  a signed-in user affects only links to that route. The README lists the cases that remain. A client that forges the header
  can test up to twice as many bearer tokens per minute as before, and at most two and a half times as many cookies. A
  signed-in user who does so gets a separate, halved limit for each route whose permission checks a second secret.
- `authorize()` on a `functools.partial` is no longer lost when the result is bound again with `functools.partial`. The route
  was served to everyone. It is no longer lost on a `functools.partialmethod` of an authorized function either, or on a
  subclass of an authorized class that is itself the endpoint.
- `authorize()` and `ratelimit()` above a wrapper now reach a route that serves an unhashable object, such as a `@dataclass`
  instance, or one without weak references.
- One client can no longer end a WebSocket broadcast for the others by sending an invalid, too large, or too frequent
  message, by not answering pings, or by making its own handler fail or return. Sending to such a client raised `RuntimeError`
  instead of `WebSocketDisconnect`.
- An `HTTPException` object that an application raises or returns repeatedly no longer keeps data of every request in memory.
- One IPv6 host or network can no longer fill the rate-limit table and block every other client, or avoid the failure throttle
  by changing its address. When a scope of `RateLimiter` or `RedisRateLimiter` is full, new clients are counted by their /24 or
  /48 network instead of being refused. These requests still count once there is room for the client itself.
- The failure throttle still limits new clients when its table is full. It stopped limiting them before.
- Cookie names are trimmed of spaces and tabs only, so a cookie such as `\xa0__Host-session` can no longer pass for
  `__Host-session`.
- One client can no longer end other clients' event streams, or make a shared JSON response fail, with a value that request
  parsing accepted: an unpaired surrogate, a number such as `1e999`, a text over 64 KiB, a long list, or deep nesting.
- A client can no longer replace an argument that `functools.partial` fixes. With
  `Depends(partial(require_role, role="admin"))`, adding `?role=viewer` to the URL passed the check.
- A returned `HTTPException` is sent with its own status. `return HTTPException(403)` sent `200` and the exception as JSON.
- Clearing the session before `abort()` logs the visitor out. The change was dropped, so the session stayed valid.
- `HasScope("admin")` no longer accepts a user whose `scopes` is the string `"non-admin"`. Scopes given as one string are now
  compared word by word.
- Two decorators that add a guard to the same parameter are told apart in more cases, for example if the role is held in a
  `NamedTuple`, a string subclass, or another dependency.
- Unknown charset names in a request no longer make Python search for a module each time, and upload filenames are cleaned in
  one pass. A 1 MB request with thousands of them blocked the event loop for one to three seconds. Keep
  `MAX_REQUEST_BODY_BYTES` as low as the application allows: parsing other crafted multipart headers is linear but not free.
- A request model with a name that is unknown at runtime is no longer resolved again for every object in the request.
- Exception text in the text log cannot send control sequences to a terminal, and tracebacks of rejected outbound URLs do not
  contain the credentials in the URL.
- `authorize()` above `@classmethod`, or on a class below `@dataclass(slots=True)` or `attrs.define`, is no longer ignored. These
  routes were public.
- `authorize()` is no longer lost with class-based decorators that define `__get__`: on a method above or below one, on the class
  of the method, or on the decorator's own `__call__` or class. The same goes for subclasses of `functools.partial`. These routes
  were public too. A plain method now also takes over
  the authorization of an authorized wrapper of it in the same class, as functions already did, unless its route is
  `public=True`.
- A guard in `Depends()` can no longer be dropped without an error by a decorator that sets `__signature__`, or by a class that
  lacks `@dataclass`, and a route can no longer be public in one application because only another one authorized it. See the
  breaking changes above.

## [0.12.0] - 2026-11-17

### Upgrading from 0.11.1

Review these behaviour changes before upgrading:

- `flasgo db` now merges a `[tool.alembic]` table in `pyproject.toml` with `alembic.ini`. Remove an unused
  `[tool.alembic]` table or make the two agree.
- Dependency provider results are injected as returned rather than validated and copied. Handlers now share a
  provider's `dict` or `list` object, and a provider that returns the wrong type is no longer reported as a 422.
- Form and RFC 5987 parameter charsets are limited to an allowlist; requests naming another charset get `400`.
- Multipart requests with a nested multipart part, a part header block over 16 KiB, or a malformed part header line
  are now rejected.
- `authorize()` applied to a wrapper of an already-routed function now protects every route on that function except
  those declared `public=True`.

### Added

- `flasgo db` now reads Alembic settings from a `[tool.alembic]` table in `pyproject.toml`, alone or merged with
  `alembic.ini`, matching the `alembic` command. Previously it required `alembic.ini` and failed for projects that had
  moved their configuration into `pyproject.toml`.
- `flasgo db --pyproject` selects the `pyproject.toml` to read, and `flasgo db --config` accepts a `pyproject.toml` path
  as Alembic does.
- The CLI reads option defaults from a `[tool.flasgo]` table in `pyproject.toml`: `target` and `app` for `run`,
  `routes`, `openapi`, and `check`; `host`, `port`, `reload`, and `reload_dirs` under `[tool.flasgo.run]`; and
  `config`, `pyproject`, `directory`, and `template` under `[tool.flasgo.db]`. Command-line options override them.
  The `target` argument is now optional when `[tool.flasgo]` sets one. Unknown keys, empty strings, and wrongly typed
  values are errors.
- `flasgo db init --template` chooses the Alembic environment template (`generic`, `async`, `multidb`, `pyproject`,
  or `pyproject_async`; default `generic`).
- `flasgo db revision`, `current`, `history`, `stamp`, and `check` wrap the matching Alembic commands.
  `current --check-heads` and `check` exit with status 1 when the database is behind or the models have unmigrated
  changes.
- `flasgo config` shows each `[tool.flasgo]` setting's effective value and whether it came from `pyproject.toml` or the
  built-in default, plus the Alembic files `flasgo db` will read. `--json` emits the same report as JSON.
- `flasgo --version` prints the installed Flasgo version.
- A JSON Schema for `[tool.flasgo]` ships at `flasgo/tool-flasgo.schema.json`.
- Python 3.15 is supported. CI runs the full lint, type, audit, build, and test jobs on 3.15 as well as 3.14, and the
  package metadata lists both versions.
- `flasgo db init` prints the next steps: set the database URL, point `target_metadata` at the models, then run
  `migrate` and `upgrade`.

### Changed

- `flasgo db` now merges a `[tool.alembic]` table from `pyproject.toml` in the current directory with `alembic.ini`.
  Projects that kept an unused `[tool.alembic]` table next to `alembic.ini` should remove it or make the two agree.
- `flasgo db init` records a relative `--directory` (including the default `migrations`) as
  `script_location = %(here)s/migrations` instead of an absolute path, so the generated configuration can be committed
  and used on other machines.
- `flasgo db` reports Alembic errors, such as running `init` in a directory that is not empty, as a one-line message
  with exit status 1 instead of a traceback. A missing, unparsable, or still-placeholder `sqlalchemy.url`, which
  previously surfaced as a SQLAlchemy traceback from `env.py`, is reported the same way and names the file to fix.
- `flasgo db` reads an ini file only when it has an `[alembic]` section, so `db.config` pointing at an unrelated file,
  such as an app's `settings.ini`, no longer breaks the stock `env.py`. An ini named with `--config` that lacks the
  section is an error.
- With no `alembic.ini`, `flasgo db` now shows Alembic's progress messages, such as `Running stamp_revision`, using
  the logging defaults from Alembic's own `alembic.ini`. Alembic keeps logging settings in `alembic.ini` even for
  `pyproject.toml` setups, so these commands previously ran silently. Logging that is already configured is left
  unchanged.
- `flasgo run --port` and `[tool.flasgo.run] port` must be between 0 and 65535, and `--reload-dir` values and
  `reload_dirs` entries must not be empty.
- The `flasgo[otel]` extra now pins the OpenTelemetry API, SDK, and OTLP HTTP exporter at 1.45.2 and the ASGI
  instrumentation at 0.66b2 (previously 1.45.1 and 0.66b1), fixing GHSA-mf5v-w3w3-f6cg, a denial of service through
  quadratic-time `traceparent` parsing in `opentelemetry-api`.
- Dependency provider results are injected exactly as returned instead of being validated like request input. A
  `dict` or `list` provider result is no longer copied (so handlers share the provider's object), `Callable`,
  `Protocol`, `Sequence`, and `frozenset` annotations work, and duck-typed `override_dependencies` fakes are accepted.
  A provider that returns the wrong type is no longer reported to the client as a 422.
- Host-header and CSRF failures are throttled in their own per-client bucket. They still turn repeated failing
  requests into `429`, but no longer lock that client out of authentication, docs, WebSocket, or metrics checks.
- `response_model` projection allows 100 times `MAX_VALIDATION_WORK` (1,000,000 by default); responses with more than
  a few thousand values returned HTTP 500. The depth and issue limits are unchanged.
- Each multipart part's header block is limited to 16 KiB (`413`), and a part header line that is not `Name: value`
  is rejected with `400`.
- Form and RFC 5987 parameter charsets are limited to UTF-8/16/32, ASCII, the ISO-8859 and Windows code pages,
  KOI8, Mac Roman, and the common Japanese, Chinese, and Korean encodings. Other charsets get `400` for form bodies and
  fields, and an RFC 5987 parameter in one is ignored.
- An `authorize()` applied to a wrapper of an already-routed function (`authorize / wrapper / route`) protects every
  route on that function except those declared `public=True`.

### Security

- Multipart form bodies and `Content-Type` headers are parsed by Flasgo's own linear-time parser instead of the
  standard library's `email` package, which takes quadratic time on header values with long runs of `;`. A 24 KB
  multipart request could block the event loop for about 9 seconds, and a 15 KB `Content-Type` sent to a `Body()` or
  `Form()` route for about 5 seconds.
- `MAX_MULTIPART_PARTS` can no longer be bypassed with a nested `multipart/mixed` part: nested multipart parts are
  rejected before their contents are parsed. Previously one such part could carry about 128,000 inner parts in a 1 MiB
  body, all parsed before the request was rejected.
- `authorize()` is no longer silently dropped when a `functools.wraps` decorator sits between it and the route
  decorator. Routes registered on a wrapper of an authorized function, or on a function whose wrapper was authorized
  after registration, were served without authentication.
- A page on another site can no longer lock a victim out of authorized routes by making the victim's browser fail 50
  CSRF checks.
- A request can no longer name the `punycode` codec (or any other charset outside the allowlist) for a form field, a
  URL-encoded body, or an RFC 5987 parameter. Python's `punycode` decoder is quadratic, and one 1 MiB form request
  blocked the event loop for about two minutes.
- A recursive union `response_model` no longer re-projects the same subtree for each union member, which took time
  exponential in the nesting depth when the response echoed request-shaped data. An object the response reuses
  still counts toward the work and depth limits at every place it appears, so a small value that shares one list many
  times cannot expand into a huge JSON body.
- OpenAPI marks a `public=True` route as unauthenticated even when the same function is protected on another route.
- A form or parameter charset of `undefined`, or one containing NUL, no longer causes HTTP 500.

### Fixed

- Streaming responses (`StreamingResponse`, `NDJSONResponse`, `EventSourceResponse`) that finished normally under
  Uvicorn were treated as client disconnects: request-scoped dependencies saw a `ConnectionError` (rolling back
  transactions), background tasks did not run, and metrics recorded `client_disconnect` and a send failure.
  This also holds when ASGI middleware is still awaiting after forwarding the final message. A real disconnect
  before the final message, or a failure reading the connection state, is still reported as a failure.
- `abort(204)` and `abort(304)` now send an empty response; previously they, and statuses outside 200–599 (now HTTP
  500), escaped the application with no response sent.
- A malformed `Content-Type` or part-header parameter, such as `application/json; a*`, no longer causes HTTP 500.
- An untouched optional file input (a part with `filename=""` and no content) binds as no file instead of failing
  `UploadedFile | None` validation with 422.
- An empty `application/x-www-form-urlencoded` body is validated as an empty form, so a `Form()` model whose fields are
  all optional (for example, only unchecked checkboxes) no longer gets 422.
- A union `response_model` of dataclasses projects a value through its own class first; `Cat | Dog` no longer
  serializes a `Dog` as a `Cat` and drops its fields.
  A member matched only as a virtual subclass (`ABC.register`) keeps its declared order instead of causing HTTP 500.
- Authorizing a blueprint route's function on another route after the blueprint is registered no longer changes the
  blueprint route's access, matching the documented registration snapshot.
- Handlers returning a `list` or mapping containing dataclasses (or `jsonify(...)` of one) are serialized like a bare
  dataclass instead of failing with HTTP 500, matching the OpenAPI schema.
- On Windows, `flasgo run --reload` can stop its server child; `Popen.send_signal(SIGINT)` raised `ValueError` there,
  so the reloader died and left the old server holding the port.
- The test client's `websocket_connect` keeps an `Origin` header passed in `headers` instead of replacing it with the
  default `origin`.
- The test client treats a request target beginning with `//` as a path instead of a host, matching ASGI servers.
- Upload filenames keep Windows path separators until sanitizing, so `C:\Users\me\report.pdf` becomes `report.pdf`.

## [0.11.1] - 2026-11-08

### Changed

- Updated Uvicorn from 0.52.4 to 0.54.0 and watchfiles from 1.2.0 to 1.3.0.
- Refreshed the lockfile's transitive certifi dependency from 2026.7.22 to 2026.10.18.
- Updated pinned GitHub Actions: `astral-sh/setup-uv` from 10.1.0 to 10.3.0,
  `step-security/harden-runner` from 2.21.1 to 2.22.2, `github/codeql-action` from 4.38.0 to 4.39.0,
  `ossf/scorecard-action` from 2.4.4 to 2.5.0, and `actions/upload-artifact` from 7.0.1 to 7.0.2.

## [0.11.0] - 2026-10-18

### Upgrading from 0.10.0

Review these behaviour changes before upgrading:

- Projects using `flasgo db` must be on SQLAlchemy 2.0 or newer, because the `flasgo[db]` extra now requires Alembic
  1.20.
- Code that imported underscore-prefixed helpers from `flasgo.request` or `flasgo.session`, monkeypatched names on
  those modules, or checked `Request.__module__` must switch to the private `flasgo._request` and `flasgo._session`
  modules.
- `jwt_backend()` and `encode_jwt()` now reject PEM, SSH, DER, or JWK-shaped HMAC secrets with `ValueError` at
  configuration time. Code that caught `jwt.InvalidKeyError` from `encode_jwt()` must catch `ValueError` instead.

### Changed

- The `flasgo[jwt]` extra now pins PyJWT 2.15.1 (previously 2.13.0).
- `jwt_backend()` and `encode_jwt()` now raise `ValueError` at configuration time for secrets that PyJWT refuses as
  HMAC keys (PEM, SSH, DER, or JWK-shaped values). Previously `jwt_backend()` was created anyway and then rejected
  every token, and `encode_jwt()` raised `jwt.InvalidKeyError`.
- The `flasgo[db]` extra now pins Alembic 1.20.0 (previously 1.19.2). Alembic 1.20 requires SQLAlchemy 2.0 or newer,
  so projects still on SQLAlchemy 1.4 must upgrade it before using `flasgo db`.
- The `flasgo[otel]` extra now pins the OpenTelemetry API, SDK, and OTLP HTTP exporter at 1.45.1 and the ASGI
  instrumentation at 0.66b1 (previously 1.44.0 and 0.65b0). The exporter's HTTP code now ships in two new transitive
  packages, `opentelemetry-exporter-http-transport` and `opentelemetry-exporter-otlp-common`, which dependency
  scanners may flag for network access.
- The request and session implementations moved to the private `flasgo._request` and `flasgo._session` modules, so
  the `flasgo.request` and `flasgo.session` proxies no longer depend on import order. `from flasgo.request import
  Request` and `from flasgo.session import Session` still work, and `flasgo.request` and `flasgo.session` still re-export
  their other public names. Code that imported underscore-prefixed helpers from those modules, monkeypatched names on
  them, or relied on `Request.__module__ == "flasgo.request"` must switch to the private modules. Signed session
  cookies are unaffected.

### Fixed

- A correctly signed token whose `exp`, `nbf`, or `iat` overflows an integer (for example `1e400`) produced HTTP 500
  instead of a 401 Bearer challenge with the previously pinned PyJWT 2.13.0 (and 2.14).
- Routes with several converters in one segment, such as `/<a>-<b>-<c>-<d>/end`, no longer backtrack polynomially:
  a 600-byte non-matching path took about a minute and blocked the event loop before authentication or rate limiting.
  These routes now match in time proportional to the path length times the route length, with the same captures as
  before.
- A dependency provider that returns an instance of the annotated dataclass (including `User`) is injected as-is;
  it was rejected with HTTP 422 "Expected an object."
- Inside `with app.test_client()`, `app.override_dependencies(...)` around a request now applies; the client's loop
  thread previously ran each request without the caller's context.
- A `Form()` dataclass whose `__post_init__` raises `ValueError` or `TypeError` now produces a 422
  `FormValidationError` (reaching form-error handlers with the parsed form) instead of HTTP 500, matching `Body()`.
- Uploaded-file collections now enforce fixed tuple lengths and member types: `tuple[UploadedFile, UploadedFile]`
  accepted a single file.
- Applications mounted under an ASGI `root_path` (for example Uvicorn's `--root-path`) now route requests whose `path`
  includes the prefix; `request.path` is relative to the mount point and `url_for()` still adds the prefix. Exact-path
  settings (`DOCS_PATH`, `OPENAPI_PATH`, `METRICS_PATH`, `OTEL_EXCLUDED_PATHS`) are matched against this
  mount-relative path, so do not include the root path in them.
- Under an ASGI `root_path`, the Swagger UI page now requests the OpenAPI document through the mount prefix (for
  example `/api/openapi.json`) instead of the unprefixed `OPENAPI_PATH`. The embedded spec URL also escapes `<`, `>`,
  and `&`, so an `OPENAPI_PATH` containing `</script>` can no longer close the page's inline script.
- `configure_static(directory, url_path="/")` registered `//<path:filename>`, so files returned 404 and `url_for()`
  failed for them.

## [0.10.0] - 2026-09-26

### Upgrading from 0.9.1

Review these behaviour changes before upgrading:

- Check `ALLOWED_HOSTS` and `CSRF_TRUSTED_ORIGINS`: unsupported entries now fail at startup. Use hostnames, IP
  addresses, or `.suffix` patterns for allowed hosts, and HTTP(S) origins or supported host patterns for CSRF trust.
  Bare CSRF host/suffix entries now trust only the request's own scheme. `SESSION_COOKIE_MAX_AGE` must be a positive
  integer.
- Put parameter markers on the outer annotation, for example `Annotated[str | None, Header()]`, rather than
  `Annotated[str, Header()] | None`. Pass route methods as a collection, such as `methods=["POST"]`.
- Numeric query, header, and form values must use plain ASCII decimal syntax. JWT scopes must be individual scope
  tokens without whitespace, and JWT `leeway` must be finite.
- Review `after_request` hooks: they now also run for 404, 405, and authentication/authorization denials. An
  authentication backend that raises now produces HTTP 500 instead of 401.
- Keep 1xx, 204, and 304 response bodies empty. These responses no longer emit `Content-Type` or `Content-Length`.
  Set an SSE `heartbeat` shorter than `idle_timeout`.
- For async-enabled templates inside a running event loop, use `await app.render_template_async(...)` or
  `await app.templates.render_async(...)`. Synchronous rendering remains supported outside a running event loop.

### Added

- `JinjaTemplates.render_async()` and `Flasgo.render_template_async()` for templates configured with
  `enable_async=True`, which previously failed with a 500 when rendered inside a running event loop. The synchronous
  helpers now raise a clear `RuntimeError` for async environments inside a running event loop.

### Changed

- `after_request` hooks now also run for 404 and 405 responses and for authentication and authorization denials,
  matching the existing behaviour for rate-limit rejections and before-request short-circuits. Error-handler responses
  and CSRF or host rejections still bypass them.
- The built-in development server uses uvicorn's `websockets-sansio` WebSocket implementation instead of the
  deprecated legacy `websockets` one (which logged a deprecation warning at startup), and no longer sends a `server:
  uvicorn` header.
- Removed `from __future__ import annotations` throughout the package, tests and benchmarks; Python 3.14 evaluates
  annotations lazily (PEP 649/749).
- Internal type aliases use `type` statements and generics use PEP 695 syntax; union checks rely on `typing.Union is
  types.UnionType` (3.14).
- Typing and 3.14 idioms: overriding methods use `@typing.override`; context managers and `User.anonymous()` return
  `Self`; `RouteAuth` is a frozen dataclass; status reason phrases come from `http.HTTPStatus` (so a 413 WebSocket
  denial or fallback body now reads "Content Too Large", the RFC 9110 name); and the CLI suggests close matches for
  mistyped commands (`argparse` `suggest_on_error`).
- An authentication backend that raises now yields 500 for HTTP routes, matching the documentation page and WebSocket
  upgrades (previously HTTP routes returned 401, inviting clients to retry credentials that may have been valid).
  Documentation and route authorization now share one implementation.
- Redis-backed rate limiting and sessions call their Lua scripts with `EVALSHA` (falling back to `EVAL` on `NOSCRIPT`)
  instead of sending the full script on every request, and `RedisStore.from_url()` accepts `max_value_bytes`.
- The in-memory rate limiter and `MemoryStore` remember when their earliest entry expires, so once full they reject
  new clients without rescanning every key (about 5 ms per request at 10,000 keys before, microseconds now). Capacity
  denials from the in-memory limiter report a Retry-After based on that expiry.
- `BackgroundTasks.bind_observer()` is deprecated (Flasgo no longer uses it), and an observer that raises no longer
  makes a successful task be reported as failed.
- Packaging: license metadata uses a PEP 639 SPDX expression (`BSD-3-Clause`) with `license-files`, the `Typing ::
  Typed`, `Python :: 3 :: Only` and `Environment :: Web Environment` classifiers are declared, and source
  distributions contain an explicit file list, so untracked local files are never packaged.
- Development tooling: ruff now also enforces the C4, DTZ, ERA, FLY, FURB, G, INP, ISC, LOG, PGH, PLW, PT, PTH, PYI,
  Q, RET, RSE, S, SLOT, T20 and TID rule sets (with targeted per-file ignores), import sorting treats `flasgo` as
  first-party, and pytest runs in strict mode with warnings treated as errors.

### Fixed

- `ALLOWED_HOSTS` now accepts only DNS names and IP literals in the Host header, so URL delimiters such as `?`, `#`, or
  spaces can no longer smuggle an attacker host past a suffix pattern like `.example.com`. Bracketed IPv6 Host values
  with a zone ID (for example `[::1%@evil.com#.example.com]`) are rejected, and suffix patterns never match IPv6
  literals.
- Response header names are now case-insensitive (`ResponseHeaders`). Flask-style `response.headers["Content-Type"] = ...`
  replaces the existing header instead of sending a second, conflicting `Content-Type`/`Content-Length`, and a custom
  `X-Frame-Options` no longer ships alongside the default one.
- A parameter marker nested inside another type, such as `Annotated[str, Header()] | None`, is now rejected at route
  registration. Previously the marker was silently dropped and the value was read from the query string instead.
- `Session` is now a full `MutableMapping`: `"key" in session`, iteration, `len()`, `del session[key]`, `update()` and
  `setdefault()` work. `session.pop(key, None)` only marks the session modified when the key existed, so consuming an
  absent flash message no longer re-issues the session cookie and CSRF token on every page.
- The `flasgo.session`, `flasgo.request` and `flasgo.current_user` proxies now forward attribute writes, deletion,
  membership, iteration and `len()` to the request-bound object. Previously `session.modified = True` was stored on the
  shared module-level proxy, so the session was never saved and the flag leaked into later requests.
- `flasgo run --reload`, and `app.run()` with `DEBUG=True`, no longer crash with `ValueError: signal only works in main
  thread`. The reloader now runs on the event loop through `watchfiles.arun_process` (new `arun_with_reload` helper).
- The default text log format now includes exception tracebacks and stack info, which were silently dropped.
- `LOG_LEVEL` is case-insensitive at runtime as well as in validation; `LOG_LEVEL="info"` no longer crashes startup.
- Calling `configure_logging(stream=...)` again now switches the Flasgo handler to the new stream.
- Untyped path segments such as `/items/<item_id>` are now coerced from text, so `item_id: int` accepts `/items/5`
  instead of returning 422.
- A JSON integer too large for a `float` field now returns a 422 validation error instead of an unhandled
  `OverflowError` (500).
- `methods="POST"` now raises `TypeError` instead of registering the single-character methods `P`, `O`, `S` and `T`.
- CSRF trusted origins are compared in canonical form, so `https://partner.example/` and `https://partner.example:443`
  match. Bare host and `.example.com` suffix entries now only trust the request's own scheme, so an HTTPS app no
  longer trusts `http://evil.example.com`. Use `https://*.example.com` to trust subdomains explicitly.
- JWT scopes must be RFC 6749 scope tokens. `encode_jwt(scopes=["read admin"])` previously produced a token that
  decoded as the two scopes `read` and `admin`, and list-form scope claims with whitespace are now rejected. A NaN or
  infinite `leeway` is rejected instead of silently disabling expiry checks, and `additional_claims` may now use
  `scope` when a different `scope_claim` is configured.
- Rate-limit response headers now report the most restrictive quota across the pre-authentication and
  post-authentication phases. Previously a generous per-user limit overwrote a nearly exhausted per-IP limit, so
  clients saw `ratelimit-remaining: 49` right before a 429.
- The in-memory `RateLimiter.check()` no longer discards history that a longer-window rule sharing the same `scope`
  still counts, which let clients exceed the longer quota. Retry-After for a denied request in a shared scope (in
  memory and Redis) now waits until enough entries expire to fall under that rule's limit instead of only the oldest
  one, so clients that honour it are not immediately denied again.
- WebSocket handlers are inspected once at registration. Annotations imported only under `TYPE_CHECKING` no longer
  fail every connection, the connection can be received under any parameter name annotated `WebSocket` (including
  `Annotated[WebSocket, ...]`), and a handler that returns without accepting is recorded with the outcome
  `not_accepted` instead of `success`.
- A lifespan handler that yields more than once now has its cleanup run immediately at shutdown instead of at garbage
  collection, and a startup failure after the handler started no longer leaves the app reporting that its lifespan is
  already active.
- Duplicate explicit route names are rejected when the route is added (HTTP and WebSocket alike). Previously they were
  accepted and then caused the next, unrelated blueprint registration to fail.
- `HTTPException` is hashable and compared by identity like other exceptions, `str(abort(403, "no"))` is `"no"`
  instead of empty, it pickles with its headers, and `abort()` is annotated `-> Never` so type checkers treat the code
  after it as unreachable.
- URL-encoded forms decode percent-escapes with the declared `charset` and reject invalid bytes with a 400, instead of
  decoding them as UTF-8 and silently replacing bad bytes with U+FFFD.
- `Request.cookies` now reads every `Cookie` header, with the first value winning for a repeated name, matching
  `cookie_values()`. Previously only the last header was parsed.
- 1xx, 204 and 304 responses no longer send `content-length` or `content-type` (RFC 9110), and constructing one with a
  body raises `ValueError`. `Response.content_type` is now backed by the header, so assigning it after construction
  changes what is sent. Tuple responses such as `("body", 999)` are validated like any other response.
- Static files: `If-None-Match` uses RFC 9110 weak comparison and accepts lists and `*`; archives such as `.tar.gz`,
  `.tar.bz2` and `.xz` are served as downloads with their archive type instead of a `Content-Encoding` browsers cannot
  decode; the content type comes from the requested name rather than a symlink target; and path resolution and
  `stat()` run off the event loop.
- A client disconnecting from a streaming or SSE response is logged as `http-client-disconnected` at INFO instead of
  an ERROR-level `response-send-failed` event, and `EventSourceResponse` rejects a `heartbeat` that is not shorter
  than `idle_timeout` (which would close quiet streams before the first ping).
- Validation: one unresolvable model annotation no longer makes every field of that model reject all values; `Model |
  None` reports the model's field errors; `FormValidationError.errors` groups list-field errors under the field name;
  numeric query, header and form text must be plain ASCII decimals (`"1_000"`, `" 12 "` and non-ASCII digits are
  rejected); `Literal`, `Enum` and `UUID` require exact JSON types; `set[Model]` with unhashable items and
  `__post_init__` failures return 422 instead of 500; error messages no longer echo internal type names; and model
  type hints are cached per class.
- OpenAPI now matches runtime behaviour: handlers returning `None` are documented as 204 with no content, `bytes`
  responses as `text/plain`, untyped path segments with the handler's annotated type, operation IDs contain only
  `[A-Za-z0-9_]` (the static route produced `static:/static_get`), and docstring descriptions keep paragraph breaks
  and indentation. Tuple route response models are rejected at registration because a returned tuple is read as
  `(body, status)`.
- The test client behaves more like a real server and browser: `scope["path"]` is percent-decoded and non-ASCII paths
  and query strings are percent-encoded instead of raising `UnicodeEncodeError`; followed redirects honour the scheme
  of an absolute `Location`, stop at other origins instead of replaying them against the app, and drop body headers
  when switching to GET; cookies set with `Max-Age=0` or a past `Expires` are removed from the jar; closing a
  WebSocket session after a server-side close still waits for the handler to finish; and repeated response headers are
  decoded consistently for HTTP, streaming and WebSocket responses.
- The synchronous test client runs its worker loop with `asyncio.Runner`, so leftover tasks, async generators and the
  default executor are shut down cleanly, and a lifespan that crashes now raises its own error immediately instead of
  a 5-second timeout.
- `flasgo openapi -o` and other CLI file outputs keep an existing file's permissions (or use the umask for new files)
  instead of always writing `0600`, and a failed write no longer leaves a hidden temporary file behind. The `openapi`
  command also rejects NaN/Infinity like the other JSON commands.
- SSRF guard: malformed URLs and invalid hostnames (unterminated IPv6 literals, empty or over-long labels, spaces)
  raise `SSRFViolation` instead of leaking `ValueError`/`UnicodeError`; internationalized hosts are converted to their
  IDNA ASCII form for allowlist matching, resolution and `host_header`; and IPv6 site-local addresses (`fec0::/10`)
  are treated as private.
- Settings validation: `SESSION_COOKIE_MAX_AGE` must be a positive integer (zero or negative values silently broke
  every session), and `ALLOWED_HOSTS` entries that are not a hostname, IP address or `.suffix` pattern are rejected at
  startup. In particular `"*"` previously matched nothing and returned 400 for every request; policy check FG002 no
  longer describes it as unrestricted. `Settings.get()` returns only settings fields, not methods, and cookie
  `Expires` / static `Last-Modified` dates no longer depend on the process locale.
- `WebSocket.query_params` now enforces `MAX_FORM_FIELDS` like HTTP requests do.
- A Flasgo-owned OpenTelemetry tracer provider is flushed, not shut down, when a lifespan ends, so later lifespan
  cycles on the same app (for example a second test client context) keep exporting spans. The SDK still shuts it down
  at interpreter exit.
- Endpoints whose annotations cannot be resolved at runtime (for example names imported only under `TYPE_CHECKING`, in
  modules without `from __future__ import annotations`) no longer fail registration with a raw `NameError` from
  `inspect.signature`; unmarked parameters and return types fall back to forward references as intended.
- `url_for()` percent-encodes literal path text (for example `/café`) and omits query values that are `None` instead
  of rendering `?q=None`. The helper now lives in `flasgo.routing.build_url` (still importable from
  `flasgo.blueprints`).
- Route paths with a repeated parameter name, an unknown converter, or a malformed placeholder such as `<int: id>` now
  raise a clear `ValueError`; previously they raised `re.PatternError` or registered silently as literal paths.
- `dict[str, T]` validation reports every invalid value instead of stopping at the first, matching list and model
  validation.
- When the Redis rate limiter is at key capacity, `Retry-After` reflects when the earliest bucket expires instead of a
  fixed 1 second, avoiding a retry storm against Redis.
- Receiving from a WebSocket after the client disconnected raises `WebSocketDisconnect` with the client's close code,
  instead of a `RuntimeError` telling the handler to accept the socket first.
- `CSRF_TRUSTED_ORIGINS` entries are validated at startup. Entries that can never match (non-http(s) schemes such as
  `chrome-extension://`, or origins with a path or query) now raise a clear `ValueError` instead of silently rejecting
  every request from that origin.
- Synchronous rendering of templates configured with `enable_async=True` (including the module-level
  `render_template(..., enable_async=True)`) works again outside a running event loop; it only raises inside one.
- The async dev-server reloader always stops the server child process, including on Ctrl+C and SIGTERM, instead of
  leaving it running and holding its port.
- The in-memory rate limiter reports an exact `Retry-After` at key capacity, even after the earliest-expiring client
  made another request.
- Unicode entries in `SSRF_ALLOWED_HOSTS` match requests to the same internationalized host.
- The test client follows same-origin redirects whose `Location` spells out the default port (for example
  `http://localhost:80/`).
- Unannotated path parameters are documented as strings in OpenAPI again.
- CLI file output no longer temporarily changes the process umask to decide the new file's permissions.

## [0.9.1] - 2026-09-06

### Added

- Metrics for event-loop responsiveness, backend operation latency/outcomes, rejection reasons, internal failures,
  response start/first-body timing, and incremental streaming bytes/outcomes.
- Separate response-in-flight and background pending/running gauges, with background duration and cancelled/skipped
  outcomes. Existing HTTP and background success/failure metric contracts remain intact.
- Public `app.metrics_registry` access, authenticated collection/encoding in a worker thread, a detailed metrics
  reference, and a repeatable local overhead benchmark.

### Changed

- HTTP and WebSocket request-head limits now run at shared ASGI ingress before OpenTelemetry tracing, routing, and session
  storage. WebSocket Host, Origin, and client-IP route limits also run before session loading.
- Route registration now rejects ambiguous duplicates and converter overlaps, keeps parameter names consistent across
  methods, orders specific routes before broad routes, and rejects intersecting routes with equal specificity.
- Streaming responses now apply a separate cleanup deadline and a hard process-wide limit for cancellation-resistant
  application cleanup.

### Fixed

- Boolean settings and security controls reject wrong-typed values during construction, loading, and later assignment.
- Signed and server-side sessions, CSRF cookies, CSRF headers, Origin, and Referer processing reject ambiguous duplicate
  wire values.
- Failed handlers no longer commit their session mutations. Successful error handlers receive the pre-dispatch session
  snapshot and may deliberately commit changes such as logout or revocation.
- Response validation completes before session storage writes, preventing malformed responses from committing state.
- Invalid session and CSRF cookie names fail during application initialization, before session state can be written.
- Cookie values and raw Set-Cookie headers reject all C0 control characters and DEL before emission.
- Streaming cleanup timeouts retain their distinct metrics outcome after an otherwise successful response send.
- Stream finalization at the cleanup-capacity limit is queued and automatically scheduled when capacity becomes
  available. Pending work is bounded, deduplicated, and executed on its owning loop; queue overflow raises explicitly.
- Intersecting HTTP and WebSocket routes with equal specificity are rejected at registration instead of dispatching
  by registration order. Disjoint HTTP methods and specific routes over catch-all routes remain supported.
- `flasgo check --json` preserves its result schema on application load failures and redirects import diagnostics
  to stderr so stdout remains parseable JSON.
- Security-failure throttling uses bounded, amortized state and fails closed at capacity without evicting active
  clients.
- Routes with multiple greedy `path` converters are rejected before they can create expensive backtracking matches.
- Streaming regression tests release and drain cancellation-resistant cleanup even when assertions fail, preventing
  test shutdown hangs and leaked cleanup capacity.

## [0.9.0] - 2026-09-06

### Added

- HTTP `Blueprint` groups with nested prefixes/namespaces, additive permissions/dependencies/rate rules, atomic
  registration, and safe `url_for` helpers for handlers and templates.
- Versioned route-policy snapshots, deployment security checks, JSON CLI output, and baseline comparison for CI.
- Generator dependency providers with function/request resource lifetimes and context-local test overrides.
- Opt-in dataclass response contracts with recursive field projection, bounded validation, and matching OpenAPI.
- Async streaming, JSON SSE, and NDJSON responses with bounded sending, heartbeats, disconnect cleanup, and an
  incremental async test-client API.
- Optional pinned Redis/Valkey storage adapter, atomic shared sliding-window route quotas, and revocable server-side
  sessions with rotation, expiry, and compare-and-swap updates. Existing in-process quotas and signed cookies remain
  the defaults. CI runs against pinned Redis and Valkey service images.

### Changed

- Dispatch now reuses the route match performed for CORS setup instead of matching the route twice per request;
  the match is repeated when a `before_request` middleware rewrote the request path or method.
- HTTP and WebSocket authorization share a single implementation, response body byte counting is unified, and
  unused internal helpers were removed. Ruff's `SIM`, `PIE`, and `PERF` rules are now enforced.
- Request-scoped dependencies remain available through response sending and close before background tasks.
  Background tasks run only after complete successful delivery, with request, user, and session context cleared.

### Fixed

- Policy snapshots can be written atomically with `routes --json --output` (`-o`), separately from application import
  output. Text policy comparisons identify each changed route by protocol, path, and methods.
- Response contracts reject typed mappings with unsupported key types during registration, including nested models
  and stream item models. Actual output keys must remain strings.
- Missing or invalid dependency contexts raise a clear runtime error, including under optimized Python. Registered
  dependency plans avoid repeated lifetime validation; overrides retain checks against the outer dependency scope.

### Security

- Protected blueprint children cannot drop inherited permissions or change authentication backends. Registration
  failures roll back partial changes, and policy snapshots omit credential values.
- Response contracts prevent raw-response bypasses and omit undeclared/private dataclass fields. Output schemas now
  consistently omit underscore-prefixed fields.
- Function-scoped dependency cleanup failures before sending prevent success responses; streaming send failures never
  emit a second response. Shared-storage failures return 503 without fallback; stale session writes return 409 without
  resurrection.

### Upgrade notes

- Python 3.14 or newer remains required. Existing response coercion, signed-cookie sessions, and in-process route
  quotas remain the defaults; response contracts and shared storage require explicit configuration.
- Switching to `ServerSideSessions` requires users with existing signed cookies to log in again. Revocation affects
  subsequent session loads, not identities already acquired by active requests, streams, or WebSockets.
- `flasgo check --deploy` fails on deployment warnings, including undeclared route access. Declare intentional public
  routes with `public=True` or protect them with authorization. `check --against` fails on any policy difference;
  review deliberate changes before replacing a baseline.
- Use function-scoped dependencies for transactions that must finish before response headers. Background tasks must
  acquire their own resources. Applications must handle session conflicts without blindly replaying side effects.
- See the website guides for [blueprints](https://flasgo.dev/guides/blueprints-and-url-generation/),
  [streaming](https://flasgo.dev/guides/streaming-responses/),
  [shared storage](https://flasgo.dev/guides/shared-storage/), and [testing](https://flasgo.dev/guides/testing/)
  for configuration, migration, limits, and examples.

## [0.8.0] - 2026-08-13

### Added

- Dependency-free, route-aware CORS through `CORSConfig`, with application defaults, per-route policies and opt-out,
  automatic preflight responses, explicit exposed headers, credentials support, and bounded preflight caching.
- Prometheus response-body size and response-send failure metrics, `flasgo_info`, standard Python/GC/process
  collectors, and OpenMetrics trace/span exemplars when OpenTelemetry is active.

### Changed

- CLI app targets now accept extensionless local `.py` files, file paths with `:attribute`, package directories,
  whitespace around import attributes, nested attributes, and an `application` fallback when the default `app` name
  is not present. `--reload-dir` now adds to the target's default watch directory instead of replacing it.
- HTTP duration and response-size distributions now use bounded status classes, unknown methods use the bounded
  `_OTHER` label, exact status codes remain on counters, `405` responses retain
  their route template, and pre-dispatch `431` rejections are instrumented. WebSocket duration metrics include outcome
  and use connection-appropriate buckets extending to 24 hours.

### Fixed

- Installed `flasgo` console scripts establish the app's project import root before loading it, so standalone and
  package app files can import siblings normally. Import failures now distinguish bad targets from errors raised by
  application code and preserve the latter's traceback. Repeated same-name loads from different roots evict only
  CLI-owned app and sibling modules, preserve unrelated cached modules, and restore the previous modules if loading
  the replacement fails.

### Security

- CORS is disabled by default and validates exact origins, HTTP tokens, wildcard/credential combinations, duplicate
  request origins, and cache duration. Generated preflights use registered route methods, skip application code and
  cookie persistence, maintain the required `Vary` fields, and keep CORS separate from CSRF and authorization.
- Metrics responses are explicitly non-cacheable and no longer create framework session or CSRF cookies.
- Multipart parsing enforces `MAX_MULTIPART_PARTS` with a cheap delimiter-line pre-scan before the `email` parser can
  allocate heavily without miscounting boundary text embedded in payload lines. Multipart and URL-encoded forms
  enforce `MAX_FORM_FIELDS` (1000 by default, `413` on overflow), and query strings are field-capped as well.
- `Request.json()` now rejects deeply nested documents and oversized integers with `400` instead of surfacing
  `RecursionError`/`ValueError` as `500`, and rejects non-finite constants (`NaN`, `Infinity`). JSON responses,
  WebSocket `send_json`, and structured logs never emit non-finite floats.
- `UploadedFile.filename` is sanitized at parse time: path components and control characters are removed, then
  surrounding whitespace and dots are stripped repeatedly so whitespace cannot expose a hidden dot prefix.
- `SECRET_KEY` must be at least 32 characters in every mode; `DEBUG=True` no longer waives the floor.
- Failed `/metrics` bearer authentication is throttled through the security-failure limiter like docs and route
  auth failures. Clients without an ASGI peer address are logged but never share an "unknown" throttle bucket, so
  one client cannot lock out the rest.
- Exceptions raised inside custom error handlers fall back to the framework's header-secured `500` instead of
  escaping the app, and handlers registered for `HTTPException` are now actually invoked.
- Route converter cast failures (for example an `<int:>` parameter beyond the interpreter digit limit) produce
  `404` instead of `500`, and numeric converters match ASCII digits only.
- Validation issue locations derived from attacker-controlled object keys are sanitized to bounded printable ASCII.
- Dataclass response coercion no longer serializes underscore-prefixed private fields, including fields on nested
  dataclasses.
- `build_set_cookie` validates `path` and `same_site` (allowing only `Lax`/`Strict`/`None`, with `None` requiring
  `secure=True`), `SESSION_COOKIE_SAME_SITE` is validated at startup, and `Response.set_cookie()`/
  `Response.delete_cookie()` provide a safe cookie API.
- `is_safe_redirect_target()` is exported to vet user-controlled redirect destinations; it fails closed for malformed
  URLs and browser-normalized backslash authority forms, and `redirect()` documentation calls out open-redirect risk.
- Added `Flasgo.aresolve_outbound_url()` / `SSRFGuard.aresolve_url()`: DNS resolution runs on the event loop's
  async resolver bounded by `SSRF_RESOLUTION_TIMEOUT_SECONDS` (5s default, fail-closed on timeout) instead of
  blocking the loop. Timeouts remain fail-closed when `SSRF_ALLOW_UNRESOLVABLE_HOSTS=True`. The SSRF docs cover
  redirect re-validation and the DNS-rebinding window, and `SSRFResolvedURL.original_url` is logging-only.
- OpenTelemetry query-string redaction now bounds retained query keys to 64 bytes so secrets placed in the key
  position cannot flow into span attributes unbounded.

## [0.7.0] - 2026-08-08

### Added

- `Annotated` request binding with `Body()`, `Query()`, `Header()`, `Cookie()`, `Form()`, and async-capable `Depends()` providers, including
  dataclass validation, per-request dependency caching, structured `422` responses, and a redisplay-friendly
  `FormValidationError` contract.
- OpenAPI 3.2 request bodies, reusable dataclass schemas, typed query/header/cookie parameters (including parameters
  supplied by dependencies), validation responses, authorization security requirements, and an explicit JSON Schema
  2020-12 dialect validated by the locked `openapi-spec-validator` dependency in CI.
- OpenAPI 3.2 `QUERY` and `additionalOperations` generation, plus validated local Security Scheme metadata for
  deprecation, OAuth2 metadata discovery, device authorization, extensions, and required scopes or roles.
- Optional `flasgo[jwt]` strict HS256 helpers with issuer, audience, lifetime, subject, and scope validation.
- Optional `flasgo[otel]` HTTP and WebSocket tracing with OTLP/HTTP export, route-template span names, configurable
  sampling and exclusions, request-ID attributes, and trace/span correlation in structured logs.
- OpenAPI operations document the framework error responses that apply to them: `413`/`415` on body and form
  endpoints, `403` on unsafe methods while CSRF protection is enabled, and `429` on rate-limited routes. A root
  `servers` list can be declared with the `API_SERVERS` setting.
- `OTEL_SET_GLOBAL_PROVIDER` (default `True`) registers a Flasgo-built tracer provider as the process-global
  provider so other OpenTelemetry instrumentations share its sampler and exporter.
- `DOCS_AUTH_BACKEND` optionally protects both Swagger UI and the OpenAPI document with a registered auth backend.

### Security

- CSRF double-submit tokens are HMAC-signed and bound to the signed session, rotate when session state changes, and
  reject attacker-fixed or legacy unsigned values. Publicly cacheable responses no longer emit framework-managed
  CSRF or session cookies.
- The in-process rate limiter preserves active quota buckets under key-cardinality pressure and fails closed for new
  keys until safely expired accounting state frees capacity.
- JSON and form model validation rejects unknown dataclass fields, enforces media types, and reports bounded field
  locations without reflecting request values in the default error response.
- Request reads enforce the configured timeout across the complete body, request-head limits apply in both Flasgo
  and its H11 development server, and recursive validation has depth, work, and issue budgets.
- JWT decoding fixes the accepted algorithm to HS256, rejects weak signing secrets and `alg=none`, and requires
  issuer, audience, expiry, issued-at, and subject claims.
- Swagger UI is version-pinned with SRI, disables query-driven configuration and remote validation, and runs its
  inline script and style under a per-request CSP nonce without `unsafe-inline`.
- Header and cookie binding rejects unsafe names, ambiguous duplicate scalar values, and reserved OpenAPI headers.
- The test client accepts ordered header pairs so repeated wire headers can be exercised without collapsing values.
- Route registration rejects empty method collections and malformed HTTP method tokens before they can reach runtime
  dispatch or OpenAPI generation. OAuth/OpenID metadata requires HTTPS and external Security Scheme references are
  rejected.
- Authentication failures and default per-IP route quotas are throttled before HTTP or WebSocket authentication
  backends run. Custom identity-based rate-limit keys continue to run after successful authentication.
- SSRF private-network opt-in is limited to RFC 1918 and unique-local addresses; loopback, link-local, multicast,
  reserved, and unspecified targets remain blocked. Rejected Host values are removed from telemetry input.
- Metrics bearer credentials use a bounded ASCII token grammar and fail closed with `401` instead of raising on
  non-ASCII input. Debug pages expose only an exact environment allowlist.
- OpenTelemetry span names use known HTTP method tokens (including `QUERY`) or the stable fallback `HTTP` for
  non-standard methods, preventing attacker-controlled method tokens from creating unbounded trace-name cardinality.
  OpenAPI HTTP authentication schemes must use RFC 9110 token syntax.

### Fixed

- Endpoint binding plans are stored per route, so one callable can safely serve paths with different parameter names.
- OpenTelemetry HTTP URL attributes now carry the real request path and a query whose values are redacted, satisfying
  stable HTTP semantic conventions while preserving route-template span names and grouping. WebSocket URL attributes
  remain template-only, and dynamic routes can be excluded by route template even when the request method is rejected.
- OpenTelemetry HTTP span names treat `QUERY` as a known method and use `HTTP` (not `_OTHER`) as the name placeholder
  for unknown methods, matching stable OpenTelemetry HTTP server span naming rules.
- JWT scope claim names cannot collide with registered identity/lifetime claims, computed `init=False` dataclass
  fields are excluded from request validation schemas, and numeric/boolean literals accept their typed text forms.
- Optional collection unions, numeric/boolean enum text, and comma-separated collection headers now match their
  generated schemas. Duplicate dependency parameters merge requiredness or reject conflicting schemas.
- Bearer helpers advertise their configured valid HTTP authentication scheme instead of always claiming `bearer`;
  non-token prefixes omit automatic metadata rather than producing an inaccurate client contract.
- Static files stream in bounded chunks without blocking the event loop, and `HEAD` requests do not open or read the
  file. Atomic CLI output replaces a destination symlink itself instead of following it to another file.
- Route registration tolerates unresolved postponed annotations that are not needed for request markers. Optional
  upload collections retain submitted files, fixed-length tuples validate and document each position, and streamed
  static responses derive length and validators from the opened file descriptor.

## [0.6.0] - 2026-07-31

### Added

- ASGI WebSocket routing and helpers with pre-accept host, exact-origin, session, and authorization checks; bounded
  messages and per-connection message throttling; strict close/subprotocol handling; and sync/async test sessions.
- ASGI lifespan support through one `@app.lifespan` async generator, process-global `app.state`, and lifecycle-aware
  test-client contexts.
- Response-attached background tasks that run after a successful send with failure isolation and request correlation.
- Locally generated request IDs, optional JSON logging, bounded structured HTTP/WS/lifespan/background events, and
  an authenticated optional Prometheus metrics extra.
- `flasgo routes`, `flasgo openapi`, and `flasgo check`, plus optional Alembic-backed `flasgo db` migration commands.

### Changed

- `app.run()` and `flasgo run` now use Uvicorn for correct HTTP, WebSocket, and lifespan protocol handling.
- Flasgo now supports Python 3.14 and newer only.
- HTTP responses are completely validated before their first ASGI send, and send failures never trigger an invalid
  second response.

### Security

- WebSocket handshakes deny missing origins by default, require exact same-origin or allowlisted origins, validate
  authentication before acceptance, and do not persist session changes.
- Metrics are disabled by default and require a dedicated bearer token of at least 32 characters when enabled.
- Incoming request IDs are ignored by default and must pass a strict bounded format when explicitly trusted.

## [0.5.4] - 2026-07-26

### Changed
Dependency updates

## [0.5.3] - 2026-07-06

### Fixed

- Static file `304 Not Modified` responses now keep their `public` cache-control headers instead of being overwritten by the no-store enforcement, so conditional revalidation preserves client caching.
- CSRF trusted-origin matching now compares the `Origin` scheme case-insensitively, matching the already case-insensitive host comparison.
- Bearer token extraction now matches the authorization scheme case-insensitively per RFC 7235, so `bearer <token>` is accepted alongside `Bearer <token>`.
- OpenAPI output for optional annotations (`X | None`) now emits OpenAPI 3.1-style `anyOf` with `{"type": "null"}` instead of the 3.0-only `nullable: true`.
- OpenAPI generation now resolves deferred (string) type annotations, so handlers using `from __future__ import annotations` produce accurate parameter and response schemas.
- Responses now recompute `content-length` when sent, so bodies mutated by `after_request` middleware no longer produce a stale length header.

## [0.5.2] - 2026-05-27

### Fixed

- Fixed shared-scope rate limiting so multiple rules attached to the same route count each request once, preserve atomic denial behavior, and prune expired bucket entries without dropping data needed by longer-window rules.

## [0.5.1] - 2026-05-06

### Added

- Added per-route rate limiting with `@app.ratelimit(...)` and the standalone `@rate_limit(...)` decorator, including shared scopes, custom key functions, `429 Too Many Requests` responses, and standard rate-limit headers.
- Added `RateLimitRule` and `rate_limit` to the public `flasgo` package API.
- Added documentation for route rate limiting, production deployment notes, and a codebase guide for contributors.
- Added regression coverage for client-IP limits, shared route scopes, custom key functions, and authenticated-user rate-limit keys.

### Changed

- Updated project metadata to point the homepage and documentation URLs at `https://flasgo.dev`.
- Refreshed `uv.lock`.
- Added `releases.astral.sh` to the CI egress allowlist for release tooling.

### Fixed

- Updated the README PyPI badge to use the live PyPI version endpoint so it reflects the latest published `flasgo` release.

## [0.5.0] - 2026-05-04

### Breaking Changes

- Removed `Flasgo.validate_outbound_url()` and `SSRFGuard.validate_url()` in favor of `Flasgo.resolve_outbound_url()` and `SSRFGuard.resolve_url()`, which return a pinned `SSRFResolvedURL` target for safer outbound fetches.

### Added

- Added `SSRFResolvedURL` to the public API so callers can connect to a resolved IP while preserving the original `Host` header.
- Added regression coverage for pinned SSRF targets, invalid outbound URL ports, disabled SSRF behavior, allowed userinfo preservation, docs UI escaping, debug error page escaping, and stricter Host header parsing.

### Changed

- SSRF tests now use Cloudflare's public `1.1.1.1` IPv4 address for public-resolution fixtures.
- Documentation now recommends `resolve_outbound_url()` for user-controlled outbound URLs and explains how to use `target.url` with `target.host_header`.
- Host header validation now handles bracketed IPv6 hosts and rejects malformed host ports.

### Fixed

- Docs UI settings are now escaped in both HTML and JavaScript contexts to prevent reflected injection through `API_TITLE` or `OPENAPI_PATH`.
- Debug-mode template error pages now render with autoescaping enabled to prevent reflected HTML/script execution in development diagnostics.
- SSRF pinned URLs now preserve explicitly allowed userinfo and no longer inspect malformed URLs when SSRF protection is disabled.

## [0.4.1] - 2026-03-13

### Added

- Debug-mode template failures now render a dedicated HTML error page with richer traceback and environment details to improve local development diagnostics (`#20`)

### Changed

- Debug test coverage now uses the built-in `TestClient` consistently, and templating coverage now includes custom template test registration scenarios
- Dependency updates (`#15`, `#16`, `#17`, `#18`, `#19`, `#21`, `#22`, `#23`, `#24`, `#25`): bumped `ty` to `0.0.21`, `ruff` to `0.15.5`, `astral-sh/setup-uv` to `7.4.0`, `github/codeql-action` to `4.32.6`, `step-security/harden-runner` to `2.15.1`, `actions/dependency-review-action` to `4.9.0`, and `actions/upload-artifact` to `7.0.0`

### Fixed

- Template test registration now keeps custom Jinja test callables correctly typed when they are attached to the environment

## [0.4.0] - 2026-03-04

### Added

- Public helper APIs for OpenAPI generation (`Flasgo.openapi_spec()`), dev-server reload control (`build_reload_command()`, `run_with_reload()`), and session signing utilities (`b64encode()`, `b64decode()`, `hmac_digest()`)

### Changed

- Error responses now return clearer, fix-oriented messages for invalid hosts, CSRF failures, malformed JSON, multipart parsing errors, oversized request bodies, auth failures, unsupported methods, and internal server failures
- `405 Method Not Allowed` responses now include an `Allow` header for docs and routed endpoints
- CLI app-loading failures now explain how to fix bad import strings, missing files, and wrong app variable names
- Public API typing and docstrings were tightened for request/session/user proxies and response helpers
- README and migration guide were updated to document the clearer parsing and method-handling behavior

### Fixed

- Dev-server and template code now compile cleanly after correcting the template loader exception syntax
- Security event logging now sanitizes control characters before writing request-derived values to logs
- Tests now assert the new error wording and public helper names directly

## [0.3.1] - 2026-02-28

### Changed

- Dependency update: added `watchfiles==1.1.1`

## [0.3.0] - 2026-02-28

### Added

- Built-in form parsing for `application/x-www-form-urlencoded` and `multipart/form-data`
- Built-in static file support with traversal, dotfile, and symlink escape protections
- Official first-party test client via `flasgo.testing.TestClient` and `app.test_client()`
- Canonical Flask migration guide with official examples for templates, JSON APIs, redirects, forms, static assets, testing, and ASGI deployment
- Automatic reload support for the built-in dev server
- CLI entrypoint: `flasgo run app.py --reload` and `flasgo run package.module:app --reload`
- Redirect helpers via `redirect(...)` and `Response.redirect(...)`

### Changed

- Documentation examples now align on secure defaults for production use, including strong secrets, explicit `ALLOWED_HOSTS`, and secure cookies over HTTPS
- Testing examples explicitly call out when CSRF is disabled for test-only usage
- `release.md` is now process-focused, with release history tracked here

## [0.2.0] - 2026-02-28

### Added

- secure Jinja templating support for HTML rendering
- `JinjaTemplates`, `render_template`, and `Response.template` helpers
- Hardened template loading with path traversal and symlink escape protections
- Template tests covering autoescaping, sandboxing, strict undefined values, and oversized template rejection

### Changed

- Installation and templating documentation were expanded for PyPI usage and the new template API

## [0.1.0] - 2026-02-22

### Added

- Initial public Flasgo framework release with ASGI app core
- Decorator-based routing with Flask-style path converters
- Request and response primitives, sessions, auth helpers, OpenAPI docs, SSRF protections, and a built-in test client
- Built-in development server, packaging metadata, CI, publishing workflow, and baseline test suite
- BSD 3-Clause licensing and project metadata

### Changed

- Project renamed from `fango` to `flasgo` because of a PyPI naming clash
