import copy
import json
import re
from collections.abc import Callable, Mapping
from dataclasses import InitVar, dataclass, field, is_dataclass
from datetime import date
from enum import Enum
from pathlib import Path
from typing import TYPE_CHECKING, Any, ClassVar, Protocol
from urllib.parse import quote, urlsplit, urlunsplit
from uuid import UUID

from ._headers import Headers
from ._hostnames import idna_encode
from .exceptions import HTTPException
from .types import Send

if TYPE_CHECKING:
    from collections.abc import Sequence

    from .background import BackgroundTasks
    from .templating import JinjaTemplates

type HeaderInput = Mapping[str, str]
# RFC 9110 token: header names, method names, and cookie/header wire names.
HTTP_TOKEN_RE = re.compile(r"[!#$%&'*+\-.^_`|~0-9A-Za-z]+")
# Latin-1 text without control characters. Header values may also contain tabs. Every response checks all of its headers, so
# these patterns do it without a Python-level loop.
_COOKIE_TEXT_RE = re.compile(r"[\x20-\x7e\x80-\xff]*")
_HEADER_TEXT_RE = re.compile(r"[\t\x20-\x7e\x80-\xff]*")
_CONTROL_RE = re.compile(r"[\x00-\x1f\x7f]")


# The name under which the response side has always exposed the shared header mapping.
ResponseHeaders = Headers


class DataclassResponse(Protocol):
    """Structural response type implemented by standard-library dataclasses."""

    __dataclass_fields__: ClassVar[dict[str, Any]]


@dataclass(slots=True)
class Response:
    """HTTP response container used by Flasgo handlers and middleware.

    Prefer :meth:`set_cookie`/:meth:`delete_cookie` for cookies. The raw ``cookies``
    list accepts complete ``Set-Cookie`` strings and is intended for trusted,
    developer-built values only; never interpolate request data into it.
    """

    body: bytes
    status_code: int = 200
    headers: dict[str, str] = field(default_factory=dict)
    cookies: list[str] = field(default_factory=list)
    # Only an initializer argument; afterwards ``content_type`` is a property backed by the header (defined below).
    content_type: InitVar[str] = "text/plain; charset=utf-8"
    allow_public_cache: bool = False
    background: BackgroundTasks | None = None

    def __post_init__(self, content_type: str) -> None:
        self.headers = ResponseHeaders(self.headers)
        self.headers.setdefault("content-type", content_type)
        self.prepare()

    def prepare(self) -> None:
        if not 200 <= self.status_code <= 599:
            # After a status below 200, clients keep waiting for the real response.
            raise ValueError("HTTP response status codes must be between 200 and 599.")
        if not isinstance(self.headers, ResponseHeaders):
            # Callers may replace the mapping wholesale; re-normalize so mixed-case names cannot duplicate.
            self.headers = ResponseHeaders(self.headers)
        if not status_allows_body(self.status_code):
            # RFC 9110 forbids content on 1xx/204/304, and a 304's content headers would overwrite cached metadata.
            if self.body:
                raise ValueError(f"HTTP {self.status_code} responses must not have a body.")
            self.headers.pop("content-length", None)
            self.headers.pop("content-type", None)
        else:
            self.headers["content-length"] = str(len(self.body))
        for name, value in self.headers.items():
            # Servers refuse such a value after the handler has finished, and it may come from the client.
            if value and isinstance(value, str) and (value[0] in " \t" or value[-1] in " \t"):
                self.headers[name] = value.strip(" \t")
        if not _all_headers_plain(self.headers):
            for name, value in self.headers.items():
                _validate_header(name, value)
        for cookie in self.cookies:
            _validate_set_cookie(cookie)

    async def send(self, send: Send, *, head_only: bool = False) -> None:
        self.prepare()
        raw_headers = [(key.encode("latin-1"), value.encode("latin-1")) for key, value in self.headers.items()]
        raw_headers.extend((b"set-cookie", cookie.encode("latin-1")) for cookie in self.cookies)
        await send(
            {
                "type": "http.response.start",
                "status": self.status_code,
                "headers": raw_headers,
            }
        )
        body = b"" if head_only else self.body
        await send({"type": "http.response.body", "body": body, "more_body": False})

    @classmethod
    def text(
        cls,
        value: str,
        *,
        status_code: int = 200,
        headers: HeaderInput | None = None,
        background: BackgroundTasks | None = None,
    ) -> Response:
        return cls(
            body=value.encode("utf-8"),
            status_code=status_code,
            headers=dict(headers or {}),
            content_type="text/plain; charset=utf-8",
            background=background,
        )

    @classmethod
    def html(
        cls,
        value: str,
        *,
        status_code: int = 200,
        headers: HeaderInput | None = None,
        background: BackgroundTasks | None = None,
    ) -> Response:
        return cls(
            body=value.encode("utf-8"),
            status_code=status_code,
            headers=dict(headers or {}),
            content_type="text/html; charset=utf-8",
            background=background,
        )

    @classmethod
    def template(
        cls,
        template_name: str,
        *,
        templates: JinjaTemplates | None = None,
        template_dirs: str | Path | Sequence[str | Path] | None = None,
        context: Mapping[str, Any] | None = None,
        status_code: int = 200,
        headers: HeaderInput | None = None,
        background: BackgroundTasks | None = None,
    ) -> Response:
        from .templating import JinjaTemplates

        if templates is None:
            if template_dirs is None:
                raise ValueError("templates or template_dirs must be provided.")
            templates = JinjaTemplates(template_dirs)
        return cls.html(
            templates.render(template_name, context),
            status_code=status_code,
            headers=headers,
            background=background,
        )

    @classmethod
    def json(
        cls,
        value: Any,
        *,
        status_code: int = 200,
        headers: HeaderInput | None = None,
        background: BackgroundTasks | None = None,
    ) -> Response:
        text = json.dumps(value, separators=(",", ":"), ensure_ascii=False, allow_nan=False, default=_json_default)
        return cls(
            # A lone surrogate cannot be encoded. Replacing it keeps one bad stored value from failing the response.
            body=text.encode("utf-8", "replace"),
            status_code=status_code,
            headers=dict(headers or {}),
            content_type="application/json",
            background=background,
        )

    @classmethod
    def redirect(
        cls,
        location: str,
        *,
        status_code: int = 302,
        headers: HeaderInput | None = None,
        background: BackgroundTasks | None = None,
    ) -> Response:
        """Return a redirect response for ``location``.

        Non-ASCII text is percent-encoded. The target is not validated
        beyond header safety. Never pass
        request-controlled input (for example a ``next`` query parameter)
        without checking it first; see :func:`is_safe_redirect_target`.
        """

        response_headers = {"location": _ascii_location(location)}
        if headers:
            response_headers.update(headers)
        return cls(
            body=b"",
            status_code=status_code,
            headers=response_headers,
            content_type="text/plain; charset=utf-8",
            background=background,
        )

    def set_cookie(
        self,
        name: str,
        value: str,
        *,
        max_age: int | None = None,
        secure: bool = True,
        http_only: bool = True,
        same_site: str = "Lax",
        path: str = "/",
    ) -> None:
        """Append a validated ``Set-Cookie`` header built with :func:`build_set_cookie`."""

        from .security import build_set_cookie

        self.cookies.append(
            build_set_cookie(
                name,
                value,
                max_age=max_age,
                secure=secure,
                http_only=http_only,
                same_site=same_site,
                path=path,
            )
        )

    def delete_cookie(
        self,
        name: str,
        *,
        secure: bool = True,
        http_only: bool = True,
        same_site: str = "Lax",
        path: str = "/",
    ) -> None:
        """Append an expired cookie so the client removes ``name``."""

        self.set_cookie(name, "", max_age=0, secure=secure, http_only=http_only, same_site=same_site, path=path)

    def add_task(self, func: Callable[..., Any], /, *args: Any, **kwargs: Any) -> None:
        if self.background is None:
            from .background import BackgroundTasks

            self.background = BackgroundTasks()
        self.background.add_task(func, *args, **kwargs)


def _get_content_type(self: Response) -> str:
    return self.headers.get("content-type", "")


def _set_content_type(self: Response, value: str) -> None:
    self.headers["content-type"] = value


Response.content_type = property(  # ty: ignore[invalid-assignment]
    _get_content_type,
    _set_content_type,
    doc="The ``content-type`` header; assigning it updates the header that is sent.",
)


def status_allows_body(status_code: int) -> bool:
    """Return whether an HTTP status may carry content (not 1xx, 204, or 304)."""
    return status_code >= 200 and status_code not in {204, 304}


ResponseValue = Response | DataclassResponse | str | bytes | Mapping[str, Any] | list[Any] | tuple[Any, ...] | None


def _json_default(value: object) -> object:
    """Serialize values nested in JSON containers the same way as in a dataclass."""
    if isinstance(value, (UUID, date, Enum, set, frozenset)) or (is_dataclass(value) and not isinstance(value, type)):
        from .validation import to_jsonable

        return to_jsonable(value)
    raise TypeError(f"Object of type {type(value).__name__} is not JSON serializable")


def copy_response(response: Response) -> Response:
    """Return a copy whose status, headers, and cookies can be changed for one request.

    An application may return the same object for several requests. Changing it would send one client's session cookie to
    the next. Streams and other classes with their own ``send`` keep state on the object, so they are returned as they are.
    """
    if type(response).send is not Response.send:
        return response
    copied = copy.copy(response)
    copied.headers = ResponseHeaders(response.headers)
    copied.cookies = list(response.cookies)
    return copied


def _ascii_location(location: str) -> str:
    """Percent-encode non-ASCII text in a redirect target, as browsers do. Existing escapes and ASCII text are kept."""
    if location.isascii():
        return location
    try:
        parts = urlsplit(location)
        host = parts.hostname
        if host is not None and not host.isascii():
            encoded = idna_encode(host)
            # Python's codec maps some characters as browsers no longer do: "straße.de" becomes "strasse.de", which is
            # another site. Those names are percent-encoded below, which browsers accept in a host.
            if encoded.encode("ascii").decode("idna") == host:
                credentials, separator, _host = parts.netloc.rpartition("@")
                port = "" if parts.port is None else f":{parts.port}"
                location = urlunsplit(parts._replace(netloc=f"{credentials}{separator}{encoded}{port}"))
    except ValueError:  # Not a valid URL or hostname; encode the text as it is.
        pass
    return re.sub(r"[^\x00-\x7f]+", lambda match: quote(match[0], errors="replace"), location)


def returned_status(value: object) -> int | None:
    """Return the status of a response, or of an HTTP error, that a function returned, or ``None`` for any other value."""
    if isinstance(value, Response | HTTPException):
        return value.status_code
    if isinstance(value, tuple) and len(value) in {2, 3} and isinstance(value[1], int | str):
        # As text or an ``HTTPStatus`` too, which to_response() accepts as well.
        status = str(int(value[1])) if isinstance(value[1], int) else value[1]
        return int(status) if re.fullmatch("[1-5][0-9]{2}", status) else None
    return None


def to_response(value: ResponseValue) -> Response:
    """Normalize supported handler return values into a :class:`Response`."""

    if isinstance(value, Response):
        return value
    if isinstance(value, HTTPException):
        raise value  # Returned by mistake: as data it would be sent with status 200.
    if value is None:
        return Response(
            body=b"",
            status_code=204,
            headers={},
            content_type="text/plain; charset=utf-8",
        )
    if isinstance(value, bytes):
        return Response(body=value)
    if isinstance(value, str):
        return Response.text(value)
    if isinstance(value, Mapping):
        return Response.json(dict(value))
    if isinstance(value, list):
        return Response.json(value)
    if isinstance(value, tuple):
        if len(value) == 2:
            body, status_code = value
            return _tuple_to_response(body, status_code, None)
        if len(value) == 3:
            body, status_code, headers = value
            return _tuple_to_response(body, status_code, headers)
    if is_dataclass(value) and not isinstance(value, type):
        from .validation import to_jsonable

        return Response.json(to_jsonable(value))
    msg = f"Unsupported response type: {type(value)!r}. Return a Response, str, bytes, mapping, list, or a (body, status[, headers]) tuple."
    raise TypeError(msg)


def _tuple_to_response(
    body: Any,
    status_code: object,
    headers: object | None,
) -> Response:
    response = to_response(body if body is not None else b"")
    if response is body:
        # The application may return the same object again without this status and these headers.
        response = copy_response(response)
    if not isinstance(status_code, int | str):
        raise TypeError("Response tuple status must be an integer status code.")
    response.status_code = int(status_code)
    if headers is not None and not isinstance(headers, Mapping):
        raise TypeError("Response tuple headers must be a mapping of string names to string values.")
    if headers:
        if not all(isinstance(key, str) and isinstance(value, str) for key, value in headers.items()):
            raise TypeError("Response tuple headers must be a mapping of string names to string values.")
        response.headers.update(headers)
    response.prepare()
    return response


def _all_headers_plain(headers: ResponseHeaders) -> bool:
    """Return whether every name is a token and every value is text that any header, even ``Set-Cookie``, may contain.

    Headers can change between ``prepare`` calls, so each call checks all of them; joining them first makes that cheap.
    ``False`` does not mean invalid: :func:`_validate_header` then decides header by header, and raises the error.
    """
    # What send() emits, even if a subclass overrides items(). Copied because an override may return a one-shot iterator.
    items = [*headers.items()]
    names = [name for name, _ in items]
    try:
        values = "".join([value for _, value in items])
        # Joining would hide an empty name, so that is checked separately.
        return "" not in names and HTTP_TOKEN_RE.fullmatch("".join(names)) is not None and _COOKIE_TEXT_RE.fullmatch(values) is not None
    except TypeError:  # A non-string name or value.
        return False


def _validate_header(name: str, value: str) -> None:
    """Validate header syntax and enforce cookie-specific rules for Set-Cookie."""
    if not HTTP_TOKEN_RE.fullmatch(name):
        # The token pattern is ASCII-only and excludes CR, LF, and NUL.
        msg = f"Invalid header name: {name!r}"
        raise ValueError(msg)
    if not isinstance(value, str):
        raise TypeError(f"Header {name!r} must be a string, not {type(value).__name__}.")
    if not _HEADER_TEXT_RE.fullmatch(value):
        # Reject every control character except HTAB here, rather than letting the server fail mid-response.
        if _CONTROL_RE.search(value.replace("\t", "")):
            raise ValueError(f"Invalid header value for {name!r}")
        raise ValueError(f"HTTP header {name!r} is not Latin-1 encodable.")
    if name.lower() == "set-cookie":
        _validate_set_cookie(value)


def _validate_set_cookie(value: str) -> None:
    """Reject C0 controls, DEL, and unencodable values before cookie emission."""
    if not _COOKIE_TEXT_RE.fullmatch(value):
        if _CONTROL_RE.search(value):
            raise ValueError("Invalid Set-Cookie value.")
        raise ValueError("Set-Cookie values must be Latin-1 encodable.")


def is_safe_redirect_target(location: str) -> bool:
    """Return whether ``location`` is a relative, same-origin redirect target.

    Accepts paths such as ``/dashboard`` or ``?page=2`` and rejects malformed or
    absolute URLs, scheme-relative URLs (``//host``), browser-normalized backslash
    authority forms, non-HTTP schemes (``javascript:``), surrounding whitespace, and
    control characters.
    Use it before passing request-controlled input (such as a ``next`` parameter)
    to :func:`redirect`/:meth:`Response.redirect`.
    """

    # urlsplit() ignores surrounding whitespace, as browsers do, so the prefix check below must not see any either.
    if not location or location != location.strip() or _CONTROL_RE.search(location):
        return False
    normalized = location.replace("\\", "/")
    try:
        parts = urlsplit(normalized)
    except ValueError:
        return False
    return not parts.scheme and not parts.netloc and not normalized.startswith("//")
