# Flask to Flasgo migration guide

Flasgo keeps Flask-style routing and a small API surface, but it runs as ASGI and ships with stricter security defaults. This guide shows the canonical migration path for the most common patterns.

## Key differences

- Route decorators stay familiar: `@app.get(...)`, `@app.post(...)`, and Flask-style converters such as `<int:user_id>`.
- Route handlers can be sync or async. Plain `def` handlers run in worker threads (`SYNC_WORKER_THREADS`, default 40,
  limits how many run at once), so existing blocking code does not hold up other requests. As in Flask, all sync code in
  one request runs on one thread. Do not make blocking calls inside `async def` handlers. A sqlite3 connection that a `def`
  dependency opens works in `def` handlers only, unless you pass `check_same_thread=False`.
- `request.form` becomes `await request.form()`. As in Flask, `form["name"]` answers `400` if the field is missing.
- `after_request` hooks do not run for responses made from an exception, such as `abort(404)`. Register
  `@app.errorhandler(HTTPException)` to change those. A hook may return nothing to keep the response.
- Returned strings are `text/plain`, not HTML. Use `Response.html(...)`.
- `@app.errorhandler(...)` takes exception classes, not status numbers.
- Session changes are dropped when a handler calls `abort()`, except for a logout. Return a response with an error status to
  keep them.
- `/users` and `/users/` are different paths, and neither redirects to the other. In a blueprint with a prefix, `@bp.get("")` serves
  the prefix itself.
- `current_user` is anonymous on routes without `@app.authorize(...)`.
- `await request.json()` and `await request.text()` raise `400` responses with fix-oriented messages when the body is malformed.
- `redirect(...)` and `jsonify(...)` are available as first-party helpers.
- The built-in dev server supports `reload=True`, but production should run on an ASGI server such as `uvicorn`.
- Security defaults are stricter than Flask defaults: host validation, CSRF protection, secure headers, signed sessions, SSRF guard helpers, and no-store caching for non-static responses.

## HTML template route

Flask:

```python
from flask import Flask, render_template

app = Flask(__name__)


@app.get("/")
def home():
    return render_template("home.html", title="Dashboard")
```

Flasgo:

```python
import os

from flasgo import Flasgo, Response

app = Flasgo(
    settings={
        "DEBUG": False,
        "SECRET_KEY": os.environ["FLASGO_SECRET_KEY"],
        "ALLOWED_HOSTS": {"app.example.com"},
        "CSRF_ENABLED": True,
        "SESSION_COOKIE_SECURE": True,
        "CSRF_COOKIE_SECURE": True,
    }
)
app.configure_templates("templates")


@app.get("/")
def home() -> Response:
    return Response.template(
        "home.html",
        templates=app.templates,
        context={"title": "Dashboard"},
    )
```

## JSON API route

Flask:

```python
from flask import Flask, jsonify

app = Flask(__name__)


@app.get("/api/health")
def health():
    return jsonify({"ok": True, "service": "billing"})
```

Flasgo:

```python
import os

from flasgo import Flasgo, jsonify

app = Flasgo(
    settings={
        "DEBUG": False,
        "SECRET_KEY": os.environ["FLASGO_SECRET_KEY"],
        "ALLOWED_HOSTS": {"api.example.com"},
        "CSRF_ENABLED": False,
    }
)


@app.get("/api/health")
async def health():
    return jsonify({"ok": True, "service": "billing"})
```

## redirect

Flask:

```python
from flask import Flask, redirect, url_for

app = Flask(__name__)


@app.post("/login")
def login():
    return redirect(url_for("dashboard"))


@app.get("/dashboard")
def dashboard():
    return "ok"
```

Flasgo:

```python
import os

from flasgo import Flasgo, redirect

app = Flasgo(
    settings={
        "DEBUG": False,
        "SECRET_KEY": os.environ["FLASGO_SECRET_KEY"],
        "ALLOWED_HOSTS": {"app.example.com"},
        "CSRF_ENABLED": True,
        "SESSION_COOKIE_SECURE": True,
        "CSRF_COOKIE_SECURE": True,
    }
)


@app.post("/login")
def login():
    return redirect("/dashboard")


@app.get("/dashboard")
def dashboard():
    return "ok"
```

Like Flask's `redirect`, the target is not validated. If you redirect to request-controlled input such as a `next`
query parameter, check it with `flasgo.is_safe_redirect_target()` first so absolute and `//scheme-relative` URLs
cannot send users to an attacker's site. The helper also returns `False` for malformed URLs and backslash authority
forms that browsers normalize to an external `//host` target.

## form POST handling

Flask:

```python
from flask import Flask, request

app = Flask(__name__)


@app.post("/signup")
def signup():
    email = request.form["email"]
    interests = request.form.getlist("interests")
    avatar = request.files.get("avatar")
    return {
        "email": email,
        "interests": interests,
        "avatar_name": avatar.filename if avatar else None,
    }
```

Flasgo:

```python
import os

from flasgo import Flasgo, Request

app = Flasgo(
    settings={
        "DEBUG": False,
        "SECRET_KEY": os.environ["FLASGO_SECRET_KEY"],
        "ALLOWED_HOSTS": {"app.example.com"},
        "CSRF_ENABLED": True,
        "SESSION_COOKIE_SECURE": True,
        "CSRF_COOKIE_SECURE": True,
    }
)


@app.post("/signup")
async def signup(request: Request) -> dict[str, object]:
    form = await request.form()
    avatar = form.file("avatar")
    return {
        "email": form["email"],
        "interests": form.getlist("interests"),
        "avatar_name": avatar.filename if avatar else None,
    }
```

Notes:

- Flasgo parses `application/x-www-form-urlencoded` and `multipart/form-data`.
- `FormData.file(...)` returns an `UploadedFile` with `filename`, `content_type`, `body`, `size`, and `text()`.
- Upload filenames are path-component-free: Flasgo removes directory components and control characters, then strips
  surrounding whitespace and dots until no dot prefix or suffix remains. The value is still client-supplied metadata.
- `MAX_MULTIPART_PARTS` and `MAX_FORM_FIELDS` default to 1000 and reject oversubscribed requests with `413`;
  boundary text within a payload line is file data, not another multipart part.
- With CSRF enabled, browser form posts should include the Flasgo CSRF token flow.
- Unsupported methods return `405 Method Not Allowed` plus an `Allow` header listing the accepted methods.

For typed forms, replace manual field extraction with a dataclass and `Annotated[..., Form()]`. A validation failure
returns a safe `422` JSON response by default; register `@app.errorhandler(FormValidationError)` when an HTML route
should redisplay the parsed fields and field-local errors. `exc.errors` groups messages by field name;
`exc.issues` holds the raw `ValidationIssue` tuple.

```python
from dataclasses import dataclass
from typing import Annotated

from flasgo import Flasgo, Form, FormValidationError, Response


@dataclass
class SignupForm:
    email: str
    age: int


@app.errorhandler(FormValidationError)
def invalid_signup(request, exc):
    return Response.template(
        "signup.html",
        templates=app.templates,
        context={"values": exc.form_data, "errors": exc.errors},
        status_code=422,
    )


@app.post("/signup")
def signup(form: Annotated[SignupForm, Form()]):
    return {"email": form.email, "age": form.age}
```

JSON APIs use the equivalent `Annotated[Model, Body()]`. Use `Query(alias=...)` for explicit query names,
`Header()` for typed case-insensitive headers, `Cookie()` for typed cookie values, and `Depends(provider)` for small
sync or async dependency graphs; providers are cached once per request by default. Header parameter underscores map
to hyphens unless an alias is supplied; cookie names are exact unless explicitly aliased. Collection-typed headers
such as `Annotated[list[str], Header(alias="x-version")]` preserve repeated wire fields. Flasgo rejects duplicate
scalar headers and duplicate cookie names. Use the framework's body/form, authentication, and cookie APIs instead of
declaring the reserved `Content-Type`, `Authorization`, and `Cookie` names through `Header()`; `Accept` is reserved
too, so read it from `request.headers` when a handler negotiates content.

## static files

Flask:

```python
from flask import Flask

app = Flask(__name__, static_folder="static")
```

Flasgo:

```python
import os

from flasgo import Flasgo

app = Flasgo(
    static_folder="static",
    settings={
        "DEBUG": False,
        "SECRET_KEY": os.environ["FLASGO_SECRET_KEY"],
        "ALLOWED_HOSTS": {"app.example.com"},
        "CSRF_ENABLED": True,
        "SESSION_COOKIE_SECURE": True,
        "CSRF_COOKIE_SECURE": True,
    },
)
app.configure_static("assets", url_path="/assets", cache_max_age=86400)
```

Flasgo static serving includes path normalization, blocks directory traversal and dotfiles, prevents symlink escape
outside the configured root, and emits `ETag` and `Last-Modified` headers. File bodies stream in bounded chunks;
`HEAD` returns metadata without opening or reading the file.

## testing

Flask:

```python
from flask import Flask

app = Flask(__name__)


def test_ping():
    client = app.test_client()
    response = client.get("/ping")
    assert response.status_code == 200
```

Flasgo:

```python
from flasgo import Flasgo

# Testing example only. For browser-facing production apps keep CSRF enabled.
app = Flasgo(settings={"CSRF_ENABLED": False})


@app.get("/ping")
def ping():
    return {"pong": "ok"}


def test_ping():
    client = app.test_client()
    response = client.get("/ping")
    assert response.status_code == 200
    assert response.json() == {"pong": "ok"}
```

The official client supports:

- Cookie persistence across requests
- `json=...`
- `data=...`
- Multipart `files=...`
- Ordered `headers=[(name, value), ...]` pairs when repeated wire headers matter
- `follow_redirects=True`
- `await client.arequest(...)`

## ASGI deployment

Flask:

```bash
flask --app app run --debug
```

Flasgo development:

```bash
export FLASGO_SECRET_KEY="$(openssl rand -hex 32)"
uv run flasgo run app.py --reload
```

Equivalent Python entrypoint:

```python
import os

from flasgo import Flasgo

app = Flasgo(
    settings={
        "DEBUG": True,
        "SECRET_KEY": os.environ["FLASGO_SECRET_KEY"],
        "ALLOWED_HOSTS": {"127.0.0.1", "localhost"},
        "CSRF_ENABLED": True,
        "SESSION_COOKIE_SECURE": False,
        "CSRF_COOKIE_SECURE": False,
    }
)


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=8000, reload=True)
```

Flasgo production:

```bash
export FLASGO_SECRET_KEY="$(openssl rand -hex 32)"
uv run uvicorn app:app --host 0.0.0.0 --port 8000 --workers 4
```

For production, run behind a real ASGI server and keep Flasgo security settings aligned with your deployment boundary:

- Set `DEBUG=False`
- Use `functools.wraps` in your decorators. Without it, `authorize()` on one side of the decorator does not protect a route on
  the other side. `flasgo check --deploy` reports that (`FG014`)
- Use a private `SECRET_KEY` containing at least 32 characters
- Set explicit `ALLOWED_HOSTS`
- Keep `CSRF_ENABLED=True` for browser-facing apps
- Enable secure cookies over HTTPS
- Keep the request body, request head, read timeout, multipart part, form field, and validation budgets enabled; also
  configure equivalent edge limits for the production server or reverse proxy

## Growing applications

Use `Blueprint` for reusable HTTP route groups and `url_for` for named redirects and template links. A Flasgo blueprint
adds declared permissions/dependencies to its children and registers atomically; it is not a compatibility wrapper
for arbitrary Flask extensions. Flask-style endpoint names become `blueprint.endpoint` names. See the
[blueprint guide](https://flasgo.dev/guides/blueprints-and-url-generation/).

Existing response annotations remain descriptive. Add `response_model=` explicitly when migrating a route to enforced
output filtering. Use `Depends(..., scope="function")` for a transaction that must finish before sending a response;
use the default request scope for resources used by streaming. Streaming producers are async iterables, and header,
session, and cookie changes must finish before the handler returns.

Signed-cookie sessions remain compatible by default. Opting into `ServerSideSessions` changes the cookie format and
requires existing users to log in again. Review [shared-storage semantics](https://flasgo.dev/guides/shared-storage/)
before switching an existing deployment, particularly session conflicts, identifier rotation, backend outages, and
quota identities. Add a policy snapshot (`flasgo routes app.py --json -o policy.json`) and
`flasgo check app.py --deploy --against policy.json` to migration review and CI.
