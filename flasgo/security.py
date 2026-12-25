import ipaddress
import re
import secrets
import time
from annotationlib import Format
from collections import OrderedDict
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from email.utils import format_datetime
from functools import cache, lru_cache
from typing import get_type_hints
from urllib.parse import urlsplit

from ._request import Request
from ._session import hmac_digest
from .response import HTTP_TOKEN_RE, Response

_CSRF_TOKEN_VERSION = "v1"  # noqa: S105 - a token format version, not a secret
_CSRF_SIGNING_SALT = "flasgo.csrf"


def _format_http_date(value: datetime) -> str:
    # strftime("%a %b") follows LC_TIME, which would produce invalid Expires values under non-English locales.
    return format_datetime(value.astimezone(UTC), usegmt=True)


_HOST_LABEL = r"[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?"
_HOSTNAME_RE = re.compile(rf"(?=.{{1,253}}$){_HOST_LABEL}(?:\.{_HOST_LABEL})*")


def default_security_headers() -> dict[str, str]:
    """Return the default response security headers.

    Cache headers are deliberately absent: :func:`apply_security_headers` adds them only while
    ``enforce_no_store_cache`` is enabled, so that setting can actually turn them off.
    """
    return {
        "x-content-type-options": "nosniff",
        "x-frame-options": "DENY",
        "referrer-policy": "strict-origin-when-cross-origin",
        "x-xss-protection": "0",
        "permissions-policy": "camera=(), microphone=(), geolocation=()",
        "strict-transport-security": "max-age=63072000; includeSubDomains; preload",
        "content-security-policy": "default-src 'self'; frame-ancestors 'none'",
    }


_SAME_SITE_VALUES = {"lax": "Lax", "strict": "Strict", "none": "None"}
_COOKIE_NAME_PUNCTUATION = frozenset("!#$%&'*+-.^_`|~")
# Ordinary cookie parts, accepted with one linear match. Anything else goes through the per-character checks, which
# decide whether it is valid and raise the error. These must never match a string those checks would reject.
_PLAIN_COOKIE_VALUE_RE = re.compile(r"[!-+\--:<-~]*")  # printable ASCII except space, comma, and semicolon
_PLAIN_COOKIE_PATH_RE = re.compile(r"[ -:<-~]+")  # printable ASCII except semicolon


def build_set_cookie(
    name: str,
    value: str,
    *,
    max_age: int | None = None,
    secure: bool = True,
    http_only: bool = True,
    same_site: str = "Lax",
    path: str = "/",
) -> str:
    """Build a Set-Cookie value after validating its name, value, path, and SameSite policy."""
    validate_cookie_name(name)
    _validate_cookie_value(value)
    _validate_cookie_path(path)
    normalized_same_site = _SAME_SITE_VALUES.get(same_site.strip().lower())
    if normalized_same_site is None:
        raise ValueError("Cookie SameSite must be one of 'Lax', 'Strict', or 'None'.")
    if normalized_same_site == "None" and not secure:
        raise ValueError("Cookies with SameSite=None must also set secure=True.")
    chunks = [f"{name}={value}", f"Path={path}", f"SameSite={normalized_same_site}"]
    if max_age is not None:
        expires_at = datetime.now(UTC) + timedelta(seconds=max_age)
        chunks.append(f"Max-Age={max_age}")
        chunks.append(f"Expires={_format_http_date(expires_at)}")
    if secure:
        chunks.append("Secure")
    if http_only:
        chunks.append("HttpOnly")
    return "; ".join(chunks)


def _validate_cookie_path(path: str) -> None:
    if isinstance(path, str) and _PLAIN_COOKIE_PATH_RE.fullmatch(path):
        return
    if not path:
        raise ValueError("Invalid cookie path: must not be empty.")
    # RFC 6265 allows printable US-ASCII except ';' in cookie paths.
    if ";" in path or any(ord(char) < 0x20 or ord(char) == 0x7F for char in path):
        raise ValueError("Invalid cookie path: contains forbidden characters.")
    try:
        path.encode("latin-1")
    except UnicodeEncodeError as exc:
        raise ValueError("Invalid cookie path: must be Latin-1 encodable.") from exc


def default_secret_key() -> str:
    return secrets.token_urlsafe(48)


@cache
def _bool_fields(cls: type) -> frozenset[str]:
    try:
        hints = get_type_hints(cls)
    except NameError, TypeError:
        # A TYPE_CHECKING-only annotation on one field must not make the whole class unconstructible.
        hints = get_type_hints(cls, format=Format.FORWARDREF)
    return frozenset(name for name, annotation in hints.items() if annotation is bool)


class StrictBoolFields:
    """Dataclass mixin that rejects non-bool values for ``bool`` fields, at construction and on assignment.

    A truthy string such as ``"false"`` must never silently enable or disable a security control. Field types are
    resolved once per class (including subclasses), so later assignments are checked too.
    """

    __slots__ = ()

    def __setattr__(self, name: str, value: object) -> None:
        if name in _bool_fields(type(self)) and not isinstance(value, bool):
            raise TypeError(f"{name} must be a bool.")
        object.__setattr__(self, name, value)

    def __post_init__(self) -> None:
        self._validate_boolean_fields()

    def _validate_boolean_fields(self) -> None:
        """Validate boolean fields, including after a caller mutates an existing instance."""
        for name in _bool_fields(type(self)):
            if not isinstance(getattr(self, name), bool):
                raise TypeError(f"{name} must be a bool.")


def _validate_cookie_value(value: str) -> None:
    """Reject cookie values containing forbidden control characters or separators."""
    if isinstance(value, str) and _PLAIN_COOKIE_VALUE_RE.fullmatch(value):
        return
    if any(ord(char) < 0x20 or ord(char) == 0x7F for char in value):
        raise ValueError("Invalid cookie value: contains control characters.")
    if any(char in value for char in (";", ",", " ")):
        raise ValueError("Invalid cookie value: contains forbidden separators.")


def validate_cookie_name(name: str) -> None:
    """Require a non-empty ASCII HTTP token for a cookie name."""
    if isinstance(name, str) and HTTP_TOKEN_RE.fullmatch(name):
        return
    if not name or any(not char.isascii() or not (char.isalnum() or char in _COOKIE_NAME_PUNCTUATION) for char in name):
        raise ValueError("Invalid cookie name: must be a non-empty ASCII HTTP token.")


@dataclass(slots=True)
class SecurityConfig(StrictBoolFields):
    allowed_hosts: set[str] = field(default_factory=lambda: {"127.0.0.1", "localhost"})
    enforce_allowed_hosts: bool = True

    csrf_enabled: bool = True
    csrf_cookie_name: str = "flasgo-csrf"
    csrf_header_name: str = "x-csrf-token"
    csrf_trusted_origins: set[str] = field(default_factory=set)
    csrf_check_origin: bool = True
    csrf_require_origin: bool = True
    csrf_safe_methods: frozenset[str] = field(default_factory=lambda: frozenset({"GET", "HEAD", "OPTIONS", "TRACE"}))
    csrf_cookie_secure: bool = True

    session_cookie_name: str = "flasgo-session"
    session_cookie_max_age: int = 60 * 60 * 24 * 7
    session_cookie_secure: bool = True
    session_cookie_http_only: bool = True
    session_cookie_same_site: str = "Lax"
    enforce_no_store_cache: bool = True

    max_request_body_bytes: int = 1_048_576
    max_request_head_bytes: int = 16_384
    request_read_timeout_seconds: float = 10.0
    max_multipart_parts: int = 1_000
    max_form_fields: int = 1_000
    max_validation_depth: int = 64
    max_validation_work: int = 10_000
    max_validation_issues: int = 100
    security_failure_rate_limit: int = 50
    security_failure_window_seconds: int = 60
    log_security_events: bool = True

    security_headers: dict[str, str] = field(default_factory=default_security_headers)

    secret_key: str = field(default_factory=default_secret_key)


def host_is_allowed(host: str | None, *, allowed_hosts: set[str]) -> bool:
    hostname = _host_header_hostname(host)
    if hostname is None:
        return False
    for pattern in allowed_hosts:
        p = allowed_host_pattern(pattern)
        if p is None:
            continue
        if p == hostname:
            return True
        # Suffix patterns only ever apply to DNS names; an IPv6 literal (which contains ":") never matches one.
        if p.startswith(".") and ":" not in hostname and hostname.endswith(p):
            return True
    return False


def _host_header_hostname(host: str | None) -> str | None:
    if host is None:
        return None
    raw = host.strip().lower()
    if not raw:
        return None
    if raw.startswith("["):
        end = raw.find("]")
        if end <= 1:
            return None
        hostname = raw[1:end]
        remainder = raw[end + 1 :]
        if remainder and (not remainder.startswith(":") or not remainder[1:].isdigit()):
            return None
        return _ipv6_literal(hostname)
    if raw.count(":") > 1:
        return None
    if ":" in raw:
        hostname, port = raw.rsplit(":", 1)
        if not port.isdigit():
            return None
    else:
        hostname = raw
    hostname = hostname.removesuffix(".")
    # Only DNS names and IPv4 literals are valid here; anything else (``?``, ``#``, spaces, userinfo, paths)
    # could let a suffix pattern such as ``.example.com`` match a host that actually names another server.
    if _HOSTNAME_RE.fullmatch(hostname) is None:
        return None
    return hostname


def _ipv6_literal(value: str) -> str | None:
    """Return the compressed form of a plain IPv6 address, rejecting zone IDs.

    ``ipaddress`` accepts almost any text after ``%`` as a zone ID, so ``::1%@evil.com#.example.com`` would
    otherwise be treated as an IPv6 literal whose text ends in an allowed suffix. Zone IDs are also meaningless
    in an HTTP Host header (RFC 9110 has no syntax for them).
    """
    if "%" in value:
        return None
    try:
        address = ipaddress.IPv6Address(value)
    except ValueError:
        return None
    return None if address.scope_id is not None else str(address)


@lru_cache(maxsize=1024)
def allowed_host_pattern(pattern: str) -> str | None:
    """Normalize an ``ALLOWED_HOSTS`` entry, or return ``None`` when it is not a valid host pattern.

    Every request checks each entry, so results are cached. Only pass configured patterns, never a request's Host
    value: request-controlled strings would evict the configured ones.
    """
    raw = pattern.strip().lower()
    if raw.startswith("."):
        suffix = raw.removesuffix(".")
        return suffix if _HOSTNAME_RE.fullmatch(suffix[1:]) is not None else None
    normalized = _host_header_hostname(raw)
    if normalized is not None:
        return normalized
    return _ipv6_literal(raw)


def ensure_csrf_cookie(
    request: Request,
    response: Response,
    config: SecurityConfig,
    *,
    session_token: str | None = None,
) -> None:
    """Reuse a valid session-bound CSRF cookie or issue a fresh token."""
    if session_token is None:
        session_token = _single_request_cookie(request, config.session_cookie_name)
    existing = _single_request_cookie(request, config.csrf_cookie_name)
    if existing and _csrf_token_is_valid(existing, config, session_token=session_token):
        return
    token = _build_csrf_token(config, session_token=session_token)
    response.cookies.append(
        build_set_cookie(
            config.csrf_cookie_name,
            token,
            secure=config.csrf_cookie_secure,
            http_only=False,
            same_site="Lax",
        )
    )


def csrf_is_valid(request: Request, config: SecurityConfig) -> bool:
    """Validate unsafe requests against origin policy and one matching cookie/header token pair."""
    if request.method in config.csrf_safe_methods:
        return True
    if config.csrf_check_origin and not _csrf_origin_is_valid(request, config):
        return False
    cookie_token = _single_request_cookie(request, config.csrf_cookie_name)
    header_values = request.header_values(config.csrf_header_name)
    header_token = header_values[0] if len(header_values) == 1 else None
    if not cookie_token or not header_token:
        return False
    if not _constant_time_equal(cookie_token, header_token):
        return False
    return _csrf_token_is_valid(
        cookie_token,
        config,
        session_token=_single_request_cookie(request, config.session_cookie_name),
    )


def _single_request_cookie(request: Request, name: str) -> str | None:
    """Return a cookie only when exactly one occurrence is present."""
    values = request.cookie_values(name)
    return values[0] if len(values) == 1 else None


def _build_csrf_token(config: SecurityConfig, *, session_token: str | None) -> str:
    nonce = secrets.token_urlsafe(32)
    signature = _csrf_signature(nonce, config, session_token=session_token)
    return f"{_CSRF_TOKEN_VERSION}.{nonce}.{signature}"


def _csrf_token_is_valid(token: str, config: SecurityConfig, *, session_token: str | None) -> bool:
    try:
        version, nonce, signature = token.split(".")
    except ValueError:
        return False
    if version != _CSRF_TOKEN_VERSION or not nonce or not signature:
        return False
    expected = _csrf_signature(nonce, config, session_token=session_token)
    return _constant_time_equal(signature, expected)


def _csrf_signature(nonce: str, config: SecurityConfig, *, session_token: str | None) -> str:
    binding = session_token or "anonymous"
    payload = f"{_CSRF_TOKEN_VERSION}\x00{nonce}\x00{binding}".encode()
    return hmac_digest(f"{_CSRF_SIGNING_SALT}:{config.secret_key}", payload)


def _constant_time_equal(left: str, right: str) -> bool:
    try:
        return secrets.compare_digest(left.encode("ascii"), right.encode("ascii"))
    except UnicodeEncodeError:
        return False


def apply_security_headers(response: Response, config: SecurityConfig) -> None:
    for key, value in config.security_headers.items():
        if key in {"cache-control", "pragma", "expires"} and response.allow_public_cache:
            continue
        response.headers.setdefault(key, value)
    if config.enforce_no_store_cache and not response.allow_public_cache:
        response.headers["cache-control"] = "no-store, no-cache, must-revalidate, max-age=0"
        response.headers["pragma"] = "no-cache"
        response.headers["expires"] = "0"


def _csrf_origin_is_valid(request: Request, config: SecurityConfig) -> bool:
    """Apply origin policy while rejecting duplicate Origin or Referer headers."""
    origins = request.header_values("origin")
    referers = request.header_values("referer")
    if len(origins) > 1 or len(referers) > 1:
        return False
    if origins:
        return _origin_matches_request(origins[0], request, config)
    if referers:
        return _origin_matches_request(referers[0], request, config)
    return not config.csrf_require_origin


def _origin_matches_request(origin_value: str, request: Request, config: SecurityConfig) -> bool:
    try:
        parsed = urlsplit(origin_value)
    except ValueError:
        return False
    if not parsed.scheme or not parsed.netloc:
        return False
    # Referer carries a path, so compare only its scheme and authority.
    origin = canonical_origin(f"{parsed.scheme}://{parsed.netloc}")
    if origin is None:
        return False
    request_host = (request.headers.get("host") or "").strip()
    if request_host and origin == canonical_origin(f"{request.scheme}://{request_host}"):
        return True
    return any(_trusted_origin_matches(trusted, origin, request_scheme=request.scheme) for trusted in config.csrf_trusted_origins)


def _trusted_origin_matches(trusted: str, origin: tuple[str, str, int], *, request_scheme: str) -> bool:
    """Match one ``CSRF_TRUSTED_ORIGINS`` entry against a canonical request origin.

    Entries may be exact origins (``https://partner.example``), scheme-qualified wildcards
    (``https://*.example.com``), bare hosts (``partner.example``), or bare suffixes (``.example.com``).
    Bare entries only trust the request's own scheme, so an HTTPS app never trusts a plain-HTTP origin.
    """
    scheme, host, port = origin
    normalized = trusted.strip().lower()
    if "://" in normalized:
        trusted_scheme, _, authority = normalized.partition("://")
        if authority.startswith("*."):
            wildcard = canonical_origin(f"{trusted_scheme}://{authority[2:]}")
            return wildcard is not None and (scheme, port) == (wildcard[0], wildcard[2]) and host.endswith(f".{wildcard[1]}")
        return origin == canonical_origin(normalized)
    if scheme != request_scheme:
        return False
    if normalized.startswith("."):
        return host.endswith(normalized)
    return origin == canonical_origin(f"{scheme}://{normalized}")


def websocket_origin_is_allowed(
    origin_value: str,
    *,
    request_scheme: str,
    request_host: str,
    allowed_origins: set[str],
) -> bool:
    """Validate a WebSocket Origin using exact origins only."""

    candidate = canonical_origin(origin_value)
    if candidate is None:
        return False
    same_origin = canonical_origin(f"{request_scheme}://{request_host}")
    if candidate == same_origin:
        return True
    return candidate in {canonical_origin(item) for item in allowed_origins}


def canonical_origin(value: str) -> tuple[str, str, int] | None:
    """Return ``(scheme, host, port)`` for an exact http(s) origin, or ``None`` if it is not one."""
    try:
        parsed = urlsplit(value.strip())
        port = parsed.port
    except ValueError:
        return None
    scheme = parsed.scheme.lower()
    if (
        scheme not in {"http", "https"}
        or parsed.hostname is None
        or parsed.username is not None
        or parsed.password is not None
        or parsed.path not in {"", "/"}
        or parsed.query
        or parsed.fragment
    ):
        return None
    return scheme, parsed.hostname.lower(), port or (443 if scheme == "https" else 80)


class SecurityFailureThrottle:
    """Count security failures per client in fixed windows and report when a client should be throttled.

    Tracking is bounded to ``max_clients`` identities. When full, a new client is throttled rather than evicting a
    live entry, so an attacker cannot flush other clients' failure history. Limits are read from ``config`` on each
    call so later configuration changes apply.
    """

    def __init__(self, config: SecurityConfig, *, max_clients: int = 10_000) -> None:
        self._config = config
        self._max_clients = max_clients
        self._clients: OrderedDict[str, tuple[float, int]] = OrderedDict()

    def register(self, client: str | None) -> bool:
        """Record one failure for ``client`` and return whether it is now throttled."""
        limit = self._config.security_failure_rate_limit
        if limit <= 0 or client is None:
            # Without a peer identity there is no per-client bucket; throttling a shared "unknown" bucket would let
            # one client lock out all the others.
            return False
        window = self._config.security_failure_window_seconds
        now = time.monotonic()
        self._prune(now, window)
        start, count = self._clients.get(client, (now, 0))
        if now - start >= window:
            self._clients.pop(client, None)
            start, count = now, 0
        if client not in self._clients and len(self._clients) >= self._max_clients:
            return True
        count += 1
        self._clients[client] = (start, count)
        return count > limit

    def is_limited(self, client: str | None) -> bool:
        """Return whether ``client`` is already throttled, without recording a failure."""
        limit = self._config.security_failure_rate_limit
        if limit <= 0 or client is None:
            return False
        state = self._clients.get(client)
        if state is None:
            return False
        start, count = state
        if time.monotonic() - start >= self._config.security_failure_window_seconds:
            self._clients.pop(client, None)
            return False
        return count >= limit

    def _prune(self, now: float, window: float) -> None:
        """Remove expired client buckets in amortized insertion order."""
        cutoff = now - window
        while self._clients:
            client, (started, _count) = next(iter(self._clients.items()))
            if started >= cutoff:
                break
            self._clients.pop(client)
