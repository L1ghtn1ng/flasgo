import asyncio
import copy
import errno
import functools
import gc
import inspect
import logging
import re
import secrets
import socket
import sys
import time
import warnings
import weakref
from annotationlib import Format
from collections.abc import AsyncGenerator, AsyncIterator, Awaitable, Callable, Generator, Iterable, Iterator, Mapping, Sequence
from contextlib import AbstractContextManager, ExitStack, contextmanager, nullcontext, suppress
from contextvars import ContextVar
from dataclasses import dataclass
from http import HTTPStatus
from pathlib import Path
from types import MappingProxyType, SimpleNamespace
from typing import TYPE_CHECKING, Annotated, Any, ClassVar, Literal, TypeIs, cast, get_args, get_origin, override
from uuid import uuid4

from ._callables import (
    ServedCallables,
    is_served,
    keep_partial,
    mark_policy_class,
    method_function,
    reject_unapplied_decorator,
    table_key,
    unapplied_decorator,
    underlying_callables,
    wrapped_functions,
)
from ._request import BodyReceive, Request, scope_header_values
from ._session import Session, SessionSigner
from ._threads import RequestThread, WorkerThreads, bind_request_thread, request_thread
from .auth import (
    AllowAny,
    AuthBackend,
    AuthIdentity,
    AuthResult,
    HasScope,
    IsAuthenticated,
    Permission,
    PermissionLike,
    User,
    auth_backend_openapi_scheme,
    extract_bearer_token,
    is_same_permission,
    validate_openapi_security_scheme,
)
from .contracts import contract_response, validate_response_model
from .cors import (
    CORSConfig,
    _apply_cors_response_headers,
    _build_cors_preflight_response,
    _cors_preflight_denied_response,
    _parse_cors_preflight,
)
from .debug import Debug
from .di import DependencyContext, resolve_endpoint_arguments
from .docs import swagger_ui_response
from .exceptions import HTTPException, _RequestRejection
from .logging import configure_logging, log_event, release_reused_traceback, release_traceback, was_answered
from .metrics import Metrics, normalize_http_method
from .openapi import build_openapi_spec
from .params import (
    Depends,
    Provider,
    compile_endpoint_plan,
    reject_dependencies,
    reject_model_dependencies,
    walk_bindings,
    websocket_parameter,
)
from .ratelimit import (
    SHARED_SCOPES_KEY,
    RateLimitBackend,
    RateLimitDecision,
    RateLimiter,
    RateLimitRule,
    SharedScope,
    build_rate_limit_response,
    endpoint_rate_limits,
    rate_limit,
    rate_limit_success_headers,
)
from .registration import RouteDecorators, route_methods
from .response import HTTP_TOKEN_RE, Response, ResponseValue, copy_response, returned_status, status_allows_body, to_response
from .routing import (
    Endpoint,
    MatchResult,
    Route,
    WebSocketEndpoint,
    WebSocketMatchResult,
    WebSocketRoute,
    build_url,
    routes_overlap,
)
from .security import (
    SecurityConfig,
    SecurityFailureThrottle,
    apply_security_headers,
    csrf_failure,
    ensure_csrf_cookie,
    host_is_allowed,
    is_generated_secret_key,
    websocket_origin_is_allowed,
)
from .server import run_dev_server
from .server_sessions import ServerSideSessions
from .settings import SettingsInput, load_settings, misspelled_settings, validate_app_config
from .ssrf import SSRFConfig, SSRFGuard, SSRFResolvedURL, SSRFViolation
from .staticfiles import StaticDirectory, build_static_response, resolve_static_directory
from .stores import StoreUnavailable, _StoreCapacityExceeded
from .streaming import StreamingResponse
from .telemetry import Telemetry
from .templating import JinjaTemplates
from .types import Receive, Scope, Send
from .validation import RequestValidationError
from .websockets import WebSocket, WebSocketDisconnect

if TYPE_CHECKING:
    from prometheus_client import CollectorRegistry

    from .blueprints import Blueprint
    from .testing import TestClient

type BeforeMiddleware = Callable[[Request], ResponseValue | Awaitable[ResponseValue] | None]
type AfterMiddleware = Callable[[Request, Response], ResponseValue | Awaitable[ResponseValue]]
type ErrorHandler = Callable[[Request, Exception], ResponseValue | Awaitable[ResponseValue]]
type LifespanHandler = Callable[[Flasgo], AsyncIterator[None]]

# The application that serves the current connection, or runs its lifespan handler.
_app_ctx: ContextVar[Flasgo | None] = ContextVar("flasgo_app", default=None)
_request_ctx: ContextVar[Request | None] = ContextVar("flasgo_request", default=None)
_session_ctx: ContextVar[Session | None] = ContextVar("flasgo_session", default=None)
_user_ctx: ContextVar[User | None] = ContextVar("flasgo_user", default=None)
_REQUEST_ID_RE = re.compile(r"^[A-Za-z0-9._-]{1,128}$")
# Stable HTTP server span known methods (RFC 9110 + PATCH + QUERY).
# Unknown methods use "HTTP" in the span name per OTel HTTP span naming rules.
_OTEL_HTTP_METHODS = frozenset({"CONNECT", "DELETE", "GET", "HEAD", "OPTIONS", "PATCH", "POST", "PUT", "QUERY", "TRACE"})
# The request's BodyReceive, also if the application wraps ``receive``.
_BODY = "flasgo.body"
# Set by __call__ so the head size is measured once per connection.
_OVERSIZED_HEAD = "flasgo.oversized_head"
_REJECTION_EVENTS = {
    "host-check-failed": "host",
    "cors-preflight-invalid": "cors",
    "cors-preflight-denied": "cors",
    "csrf-check-failed": "csrf",
    "docs-auth-failed": "authentication",
    "rate-limit-exceeded": "rate_limit",
}
_INTERNAL_ERROR_EVENTS = {
    "response-prepare-failed": ("response_prepare", "failure"),
    "dependency-cleanup-failed": ("dependency_cleanup", "failure"),
    "error-handler-failed": ("error_handler", "failure"),
    "unhandled-exception": ("dispatch", "unhandled_exception"),
    "shared-storage-unavailable": ("backend", "unavailable"),
    "auth-backend-error": ("authentication", "backend_error"),
    "docs-auth-backend-error": ("authentication", "backend_error"),
    "auth-backend-missing": ("authentication", "backend_missing"),
    "docs-auth-backend-missing": ("authentication", "backend_missing"),
    "permission-check-error": ("authorization", "permission_error"),
}

_BUILTIN_PERMISSIONS = (AllowAny, IsAuthenticated, HasScope)


def _is_outage(exc: BaseException | None) -> bool:
    """Return whether an error shows that a service is unreachable, rather than that a credential is wrong.

    Only connection failures and timeouts qualify, directly or as the cause a library names with ``raise ... from``. A refused
    outbound URL does not, even if its host could not be resolved: the client may have supplied it, and owns its DNS then.
    Everything else may be how a backend reacts to a wrong credential, such as ``USERS[token]`` or a token library's
    exception. Not counting those as failed logins would allow unlimited guessing. An error merely raised while handling an
    outage does not qualify: a backend may fall back from an unreachable cache to ``USERS[token]``.
    """
    seen: set[int] = set()
    while exc is not None and id(exc) not in seen:
        seen.add(id(exc))
        if isinstance(exc, BaseExceptionGroup):
            return all(_is_outage(item) for item in exc.exceptions)
        if isinstance(exc, SSRFViolation):
            return False
        if isinstance(exc, StoreUnavailable | ConnectionError | TimeoutError | socket.gaierror) or _is_network_error(exc):
            return True
        exc = exc.__cause__
    return False


_NETWORK_ERRNOS = frozenset({errno.ENETDOWN, errno.ENETUNREACH, errno.ENETRESET, errno.EHOSTDOWN, errno.EHOSTUNREACH, errno.EADDRNOTAVAIL})


def _is_network_error(exc: BaseException) -> bool:
    """Return whether a plain ``OSError`` is about the network. One about a file can come from a credential used as its name."""
    if type(exc) is not OSError:
        return False
    # Without a number, it is what asyncio raises when the addresses of a host fail in different ways.
    return exc.errno in _NETWORK_ERRNOS or (exc.errno is None and str(exc).startswith("Multiple exceptions: "))


def _combine_auth(found: list[RouteAuth]) -> RouteAuth | None:
    """Require every permission of every entry. They must agree on how the client is authenticated."""
    if not found:
        return None
    backends = {auth.backend for auth in found}
    if len(backends) > 1:
        raise ValueError(
            f"An endpoint cannot combine the auth backends {', '.join(map(repr, sorted(backends)))}. "
            "Pass the same backend to every authorize() call for it."
        )
    permissions: list[PermissionLike] = []
    for auth in found:
        permissions.extend(item for item in auth.permissions if not any(item is known for known in permissions))
    return RouteAuth(backend=found[0].backend, permissions=tuple(permissions))


def _requires_all_of(enforced: RouteAuth | None, declared: RouteAuth, *, any_backend: bool = False) -> bool:
    """Return whether ``enforced`` contains every permission of ``declared``, checked with the same backend."""
    required = [permission for permission in declared.permissions if type(permission) is not AllowAny]
    if not required:
        return True
    return (
        enforced is not None
        and (any_backend or enforced.backend == declared.backend)
        and all(any(is_same_permission(item, known) for known in enforced.permissions) for item in required)
    )


class _DefaultAuthBackend:
    async def __call__(self, req: Request) -> User | None:
        return None


class _CountingSend:
    """Wrap an ASGI send callable and count response body bytes sent."""

    __slots__ = ("_first_body", "_labels", "_metrics", "_send", "_started", "_stream_bytes", "body_bytes")

    def __init__(
        self,
        send: Send,
        *,
        metrics: Metrics | None = None,
        started: float = 0,
        method: str = "GET",
        route: str = "<unmatched>",
        streaming: bool = False,
    ) -> None:
        """Configure response timing and optional incremental stream byte observations."""
        self._send = send
        self.body_bytes = 0
        self._metrics = metrics
        self._started = started
        self._labels = {"method": normalize_http_method(method), "route": route}
        self._first_body = False
        self._stream_bytes = metrics.stream_bytes.labels(route=route) if metrics is not None and streaming else None

    async def __call__(self, message: dict[str, Any]) -> None:
        """Record timing and payload size only after ASGI accepts each message."""
        await self._send(message)
        if self._metrics is not None and message.get("type") == "http.response.start":
            self._metrics.http_response_start.labels(**self._labels).observe(time.perf_counter() - self._started)
        if message.get("type") == "http.response.body":
            size = len(bytes(message.get("body", b"")))
            self.body_bytes += size
            if self._metrics is not None and size and not self._first_body:
                self._first_body = True
                self._metrics.http_first_body.labels(**self._labels).observe(time.perf_counter() - self._started)
            if self._stream_bytes is not None:
                self._stream_bytes.inc(size)


@dataclass(slots=True, frozen=True)
class _AuthDenial:
    """Transport-agnostic outcome of a failed authorization check."""

    reason: Literal["backend-missing", "rate-limited", "backend-error", "permission-denied"]
    user: User
    challenge: str | None = None
    backend_name: str = ""


_default_auth_backend = _DefaultAuthBackend()


@dataclass(slots=True, frozen=True)
class _AuthEvents:
    """Security event names logged by one authorization entry point."""

    backend_missing: str
    backend_error: str
    denied: str


_ROUTE_AUTH_EVENTS = _AuthEvents("auth-backend-missing", "auth-backend-error", "permission-denied")
_DOCS_AUTH_EVENTS = _AuthEvents("docs-auth-backend-missing", "docs-auth-backend-error", "docs-auth-failed")


@dataclass(slots=True, frozen=True)
class RouteAuth:
    """Authentication backend and permissions required by one route."""

    backend: str
    permissions: tuple[PermissionLike, ...]


def request() -> Request:
    """Return the active request for the current handler."""

    req = _request_ctx.get()
    if req is None:
        raise RuntimeError("No active request context. Access flasgo.request only while handling an HTTP request.")
    return req


def session() -> Session:
    """Return the active session for the current handler."""

    current = _session_ctx.get()
    if current is None:
        raise RuntimeError("No active session context. Access flasgo.session only while handling an HTTP request.")
    return current


def user() -> User:
    """
    Get the active user for the current HTTP request.

    Returns:
        User: The user associated with the active request.

    Raises:
        RuntimeError: If accessed outside an active HTTP request.
    """

    current = _user_ctx.get()
    if current is None:
        raise RuntimeError("No active user context. Access flasgo.current_user only while handling an HTTP request.")
    return current


# The applications that authorized each function, and those that share each template environment.
_authorizing_apps: weakref.WeakKeyDictionary[object, weakref.WeakSet[Flasgo]] = weakref.WeakKeyDictionary()
_template_apps: weakref.WeakKeyDictionary[object, weakref.WeakSet[Flasgo]] = weakref.WeakKeyDictionary()


class Flasgo(RouteDecorators):
    """Async-first web application with Flask-style routing and secure defaults."""

    # How often any application's authorize() was used. A later use can concern functions that this application serves.
    _authorizations: ClassVar[int] = 0

    def __init__(
        self,
        *,
        settings: SettingsInput | None = None,
        security: SecurityConfig | None = None,
        templates: JinjaTemplates | None = None,
        static_folder: str | Path | None = None,
        static_url_path: str = "/static",
        static_cache_max_age: int = 3600,
        tracer_provider: Any | None = None,
        cors: CORSConfig | None = None,
        rate_limiter: RateLimitBackend | None = None,
        session_backend: ServerSideSessions | None = None,
    ) -> None:
        """
        Initialize the application with its security, routing, middleware, session, and optional integration configuration.

        Parameters:
            settings (SettingsInput | None): Application settings used to configure default behavior.
            security (SecurityConfig | None): Security configuration; derived from settings when omitted.
            templates (JinjaTemplates | None): Template environment available to the application.
            static_folder (str | Path | None): Directory to serve as static files.
            static_url_path (str): URL prefix for static files.
            static_cache_max_age (int): Maximum cache lifetime for static files, in seconds.
            tracer_provider (Any | None): Optional telemetry tracer provider.
            cors (CORSConfig | None): Cross-origin resource sharing configuration.
            rate_limiter (RateLimitBackend | None): Optional custom rate-limiting backend.
            session_backend (ServerSideSessions | None): Optional server-side session backend.

        Raises:
            TypeError: If `cors` is not a `CORSConfig` instance or `None`.
        """
        self.settings = load_settings(settings)
        self.security = security or self.settings.to_security_config()
        self.security._validate_boolean_fields()
        validate_app_config(self.settings, self.security)
        if cors is not None and not isinstance(cors, CORSConfig):
            raise TypeError("cors must be a CORSConfig instance or None.")
        self.cors = cors
        self._routes: list[Route] = []
        self._has_cors_routes = False
        self._websocket_routes: list[WebSocketRoute] = []
        self._before: list[BeforeMiddleware] = []
        self._after: list[AfterMiddleware] = []
        self._error_handlers: dict[type[Exception], ErrorHandler] = {}
        self._worker_threads = WorkerThreads(self.settings.SYNC_WORKER_THREADS)
        self._session_signer = SessionSigner(self.security.secret_key)
        self._auth_backends: dict[str, AuthBackend] = {"default": _default_auth_backend}
        self._auth_backend_schemes: dict[str, dict[str, Any]] = {}
        self._route_auth: dict[object, RouteAuth] = {}
        # Blueprint endpoint copies, with the authorized wrappers around the original. Both are fixed when the blueprint
        # is registered.
        self._auth_snapshots: dict[object, list[tuple[object, RouteAuth]]] = {}
        self._authorized_wrappers: dict[object, list[object]] = {}
        self._served = ServedCallables()
        self._auth_placement_checked = -1
        self._reported_unused: set[str] = set()
        self._auth_problems: list[str] = []
        self._rate_limit_scopes: dict[str, SharedScope] | None = None
        self._rate_limiter: RateLimitBackend = rate_limiter if rate_limiter is not None else RateLimiter()
        self._session_backend = session_backend
        self._openapi_cache: dict[str, Any] | None = None
        self._openapi_dirty = True
        self._security_throttle = SecurityFailureThrottle(self.security)
        # Another site can make a visitor's browser send requests that fail authentication, so failures that the browser
        # marks as coming from elsewhere are counted separately. A page can send those without a credential, unlike a visitor
        # who follows a link, so they are kept apart as well. With the visitor's credential, a page can only cause a denial
        # where the visitor lacks a permission, and that is counted by user and route.
        # Every kind is limited, because a client can forge the marker. Each gets half the limit, so that being counted in
        # several places does not allow many more guesses. It protects visitors as well: a page can fill any limit.
        self._cross_site_throttle = SecurityFailureThrottle(self.security, share=2)
        self._same_site_throttle = SecurityFailureThrottle(self.security, share=2)
        self._anonymous_throttle = SecurityFailureThrottle(self.security, share=2)
        self._denied_user_throttle = SecurityFailureThrottle(self.security, share=2)
        # Host and CSRF failures can be induced from another site through the victim's own browser, so they are
        # counted separately: they throttle further failing requests but never lock out a client's credentials.
        self._request_check_throttle = SecurityFailureThrottle(self.security)
        self._logger = logging.getLogger("flasgo.security")
        self._access_logger = logging.getLogger("flasgo.access")
        self._websocket_logger = logging.getLogger("flasgo.websocket")
        self._lifespan_logger = logging.getLogger("flasgo.lifespan")
        self._lifespan_handler: LifespanHandler | None = None
        self._lifespan_iterator: AsyncGenerator[None] | None = None
        self._lifespan_active = False
        self.state = SimpleNamespace()
        self._dependency_overrides: ContextVar[Mapping[Provider, Provider]] = ContextVar(
            "flasgo_dependency_overrides",
            default=MappingProxyType({}),
        )
        self._metrics = Metrics() if self.settings.METRICS_ENABLED else None
        if self._metrics is not None:
            for phase, reason in sorted(set(_INTERNAL_ERROR_EVENTS.values())):
                self._metrics.internal_errors.labels(phase=phase, reason=reason)
        self._telemetry = (
            Telemetry(
                self._dispatch_asgi,
                settings=self.settings,
                span_details=self._otel_span_details,
                scope_headers=self._otel_scope_headers,
                tracer_provider=tracer_provider,
            )
            if self.settings.OTEL_ENABLED or tracer_provider is not None
            else None
        )
        self.templates = templates
        if templates is not None:
            self._add_url_for(templates)
        self.ssrf = SSRFGuard(
            SSRFConfig(
                enabled=bool(self.settings.SSRF_ENABLED),
                allowed_schemes=frozenset(scheme.lower() for scheme in self.settings.SSRF_ALLOWED_SCHEMES),
                allowed_hosts={host.lower() for host in self.settings.SSRF_ALLOWED_HOSTS},
                allow_private_networks=bool(self.settings.SSRF_ALLOW_PRIVATE_NETWORKS),
                allow_userinfo=bool(self.settings.SSRF_ALLOW_USERINFO),
                allow_unresolvable_hosts=bool(self.settings.SSRF_ALLOW_UNRESOLVABLE_HOSTS),
                resolution_timeout_seconds=self.settings.SSRF_RESOLUTION_TIMEOUT_SECONDS,
            )
        )
        if static_folder is not None:
            self.configure_static(
                static_folder,
                url_path=static_url_path,
                cache_max_age=static_cache_max_age,
            )

    @property
    def metrics_registry(self) -> CollectorRegistry | None:
        """App-local Prometheus registry for custom metrics, or None when disabled.

        Register metrics during application setup using prometheus_client's public
        constructors. Duplicate names raise ValueError. Collectors must be fast,
        synchronous, and free of network calls and sensitive/high-cardinality labels.
        """
        return self._metrics.registry if self._metrics is not None else None

    async def _bind_stream_receive(self, req: Request, response: StreamingResponse) -> None:
        """Drain the request body, then let the stream watch the same receive channel for disconnects."""
        self._track_response(req, response)
        await req.body()
        response.receive = req.receive
        response._request = req

    def _host_header_allowed(self, scope: Scope) -> bool:
        """Return whether the scope carries exactly one allowed Host header (always true when enforcement is off)."""
        if not self.security.enforce_allowed_hosts:
            return True
        host_values = scope_header_values(scope, b"host")
        return len(host_values) == 1 and host_is_allowed(host_values[0], allowed_hosts=self.security.allowed_hosts)

    def _backend_operation(self, req: Request, component: str, operation: str) -> AbstractContextManager[None]:
        """Time a logical backend call unless metrics are disabled or this request is a scrape."""
        if self._metrics is None or req.path == self.settings.METRICS_PATH:
            return nullcontext()
        return self._metrics.backend_operation(component, operation)

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        """Dispatch ASGI requests, rejecting oversized heads before tracing or trusting request IDs."""
        if scope.get("type") in {"http", "websocket"}:
            oversized_head = _request_head_size(scope) > self.security.max_request_head_bytes
            scope[_OVERSIZED_HEAD] = oversized_head
            _strip_root_path(scope)
            scope["request_id"] = uuid4().hex if oversized_head else self._request_id_for_scope(scope)
            if oversized_head:
                if scope.get("type") == "http":
                    await self._reject_oversized_http_head(scope, send)
                else:
                    await self._handle_websocket(scope, receive, send)
                return
            if self._telemetry is not None:
                await self._telemetry(scope, receive, send)
                return
        await self._dispatch_asgi(scope, receive, send)

    async def _dispatch_asgi(self, scope: Scope, receive: Receive, send: Send) -> None:
        scope_type = scope.get("type")
        if (self._auth_placement_checked != Flasgo._authorizations or self._auth_problems) and scope_type in {"http", "websocket"}:
            self._check_auth_placement()  # Not every server and test runs the startup.
        token = _app_ctx.set(self)
        try:
            if scope_type == "http":
                await self._handle_http(scope, receive, send)
                return
            if scope_type == "websocket":
                await self._handle_websocket(scope, receive, send)
                return
            if scope_type == "lifespan":
                await self._handle_lifespan(scope, receive, send)
                return
        finally:
            _app_ctx.reset(token)
        log_event(self._logger, logging.ERROR, "unsupported-asgi-scope", scope_type=scope_type)
        raise RuntimeError(f"Unsupported ASGI scope type: {scope_type!r}")

    async def _reject_oversized_http_head(self, scope: Scope, send: Send) -> None:
        """Answer 431 before routing, sessions, or tracing ever see an oversized request head."""
        started = time.perf_counter()
        instrument = self._metrics is not None and scope.get("path") != self.settings.METRICS_PATH
        observed_send = _CountingSend(
            send,
            metrics=self._metrics if instrument else None,
            started=started,
            method=str(scope.get("method", "GET")),
        )
        if instrument:
            self._metrics.http_active.inc()
            self._metrics.http_in_flight.inc()
            self._metrics.http_rejections.labels(route="<unmatched>", reason="request_head_limit").inc()
        response = Response.text(
            "Request headers exceed MAX_REQUEST_HEAD_BYTES.",
            status_code=431,
            headers={
                "connection": "close",
                "x-request-id": str(scope.get("request_id", "")),
            },
        )
        apply_security_headers(response, self.security)
        sent = False
        try:
            await response.send(observed_send)
            sent = True
        finally:
            if instrument:
                try:
                    self._metrics.observe_http(
                        method=str(scope.get("method", "GET")),
                        route="<unmatched>",
                        status=response.status_code,
                        duration=time.perf_counter() - started,
                        response_body_size=observed_send.body_bytes,
                        response_sent=sent,
                    )
                finally:
                    self._metrics.http_active.dec()
                    self._metrics.http_in_flight.dec()

    async def _handle_http(self, scope: Scope, receive: Receive, send: Send) -> None:
        """
        Handle an HTTP request through dispatch, response preparation, sending, cleanup, and metrics recording.

        Parameters:
                scope (Scope): The ASGI HTTP connection scope.
                receive (Receive): Callable that receives ASGI events.
                send (Send): Callable that sends ASGI events.
        """
        started = time.perf_counter()
        body = BodyReceive(receive)
        req = Request(scope, body)
        req.scope["flasgo.app"] = self
        req.scope[_BODY] = body
        thread = self._worker_threads.for_request()
        bind_request_thread(req, thread)
        req.scope["max_request_body_bytes"] = self.security.max_request_body_bytes
        req.scope["request_read_timeout_seconds"] = self.security.request_read_timeout_seconds
        req.scope["max_multipart_parts"] = self.security.max_multipart_parts
        req.scope["max_form_fields"] = self.security.max_form_fields
        req.scope["max_validation_depth"] = self.security.max_validation_depth
        req.scope["max_validation_work"] = self.security.max_validation_work
        req.scope["max_validation_issues"] = self.security.max_validation_issues
        instrument = self._metrics is not None and req.path != self.settings.METRICS_PATH
        if instrument:
            self._metrics.http_active.inc()
            self._metrics.http_in_flight.inc()
        in_flight = instrument
        req_token = _request_ctx.set(req)
        loaded_session = Session({})
        req.scope["session"] = loaded_session
        session_token = _session_ctx.set(loaded_session)
        req.scope["user"] = User.anonymous()
        user_token = _user_ctx.set(req.scope["user"])
        contexts_reset = False
        answered: Exception | None = None
        answered_before = False
        dependencies = DependencyContext(thread, self._dependency_overrides.get())
        req.scope["flasgo.dependencies"] = dependencies
        try:
            persist_session = False
            session_before_dispatch: Session | None = None
            try:
                async with dependencies.function_stack:
                    loaded_session = await self._load_session(req)
                    req.scope["session"] = loaded_session
                    _session_ctx.set(loaded_session)
                    session_before_dispatch = _copy_session(loaded_session)
                    response = await self._dispatch(req)
                    if isinstance(response, StreamingResponse):
                        await self._bind_stream_receive(req, response)
                persist_session = True
            except Exception as exc:
                # A logout is kept: rolling it back would leave the visitor signed in after abort(401, "Signed out").
                logged_out = isinstance(exc, HTTPException) and _was_emptied(loaded_session, session_before_dispatch)
                if session_before_dispatch is not None and not logged_out:
                    loaded_session = session_before_dispatch
                    req.scope["session"] = loaded_session
                    _session_ctx.set(loaded_session)
                self._move_rate_limit_headers(req, None)
                await self._close_request_dependencies(req, dependencies, exc)
                answered_before = was_answered(exc)
                response = await self._handle_error(req, exc)
                if isinstance(exc, HTTPException) and self._find_error_handler(exc) is None:
                    release_traceback(exc)
                else:
                    answered = exc
                persist_session = req.scope.pop("flasgo.error_handler_succeeded", False) is True or logged_out

            try:
                self._track_response(req, response)
                prepared = copy_response(response)
                self._move_rate_limit_headers(req, prepared)
                await self._prepare_response(req, prepared, persist_session=persist_session)
            except Exception as exc:
                self._observe_rejection_exception(req, exc)
                await self._close_request_dependencies(req, dependencies, exc)
                self._log_security_event(logging.ERROR, "response-prepare-failed", req=req, exc=exc)
                headers = {"x-request-id": req.request_id}
                if isinstance(exc, StoreUnavailable):
                    status, detail = 503, "Service Unavailable"
                elif isinstance(exc, HTTPException) and _is_final_status(exc.status_code):
                    # Keep headers such as Retry-After and never send an empty body where one is allowed.
                    status, detail = exc.status_code, exc.detail
                    headers = {**exc.headers, **headers}
                else:
                    status, detail = 500, "Internal Server Error"
                release_traceback(exc)
                response = _http_exception_response(status, detail)
                response.headers.update({key.lower(): value for key, value in headers.items()})
                apply_security_headers(response, self.security)
                cors = req.scope.get("flasgo.cors")
                if isinstance(cors, CORSConfig):
                    _apply_cors_response_headers(req, response, cors)
                response.prepare()
                prepared = response

            for background, observation in req.scope.get("flasgo.background_tasks", {}).items():
                if background is not response.background:
                    observation.close()
            sent = False
            client_disconnected = False
            route = str(req.scope.get("route_template", "<unmatched>"))
            streaming = isinstance(response, StreamingResponse)
            observed_send = _CountingSend(
                send,
                metrics=self._metrics if instrument else None,
                started=started,
                method=req.method,
                route=route,
                streaming=streaming,
            )
            if instrument and streaming:
                self._metrics.streams_active.labels(route=route).inc()
            # A long stream needs no thread unless a generator dependency stays open for it.
            thread.release()
            try:
                try:
                    await prepared.send(observed_send, head_only=req.method == "HEAD")
                    sent = True
                finally:
                    if instrument:
                        self._metrics.http_in_flight.dec()
                        in_flight = False
                        if isinstance(response, StreamingResponse):
                            self._metrics.streams_active.labels(route=route).dec()
                            self._metrics.streams.labels(route=route, outcome=response._metrics_outcome).inc()
            except Exception as exc:
                await self._close_request_dependencies(req, dependencies, exc)
                client_disconnected = isinstance(response, StreamingResponse) and response._metrics_outcome == "client_disconnect"
                if not client_disconnected:
                    # A client closing a stream (routine for SSE) is not a server failure worth an ERROR.
                    self._log_security_event(logging.ERROR, "response-send-failed", req=req, exc=exc)
                release_traceback(exc)
            else:
                await self._close_request_dependencies(req, dependencies)

            thread.release()
            # Dependency teardown may attach a background container for the first time.
            self._track_response(req, response)
            duration = time.perf_counter() - started
            route = str(req.scope.get("route_template", "<unmatched>"))
            log_event(
                self._access_logger,
                logging.INFO,
                "http-request-complete" if sent else "http-client-disconnected" if client_disconnected else "http-response-send-failed",
                request_id=req.request_id,
                method=req.method,
                route=route,
                status=response.status_code,
                client=req.client_ip,
                duration_ms=round(duration * 1000, 3),
            )
            if instrument:
                self._metrics.observe_http(
                    method=req.method,
                    route=route,
                    status=response.status_code,
                    duration=duration,
                    response_body_size=observed_send.body_bytes,
                    response_sent=sent,
                )

            _user_ctx.reset(user_token)
            _session_ctx.reset(session_token)
            _request_ctx.reset(req_token)
            contexts_reset = True
            if sent and response.background is not None:
                response.background.bind_request_id(req.request_id)
                observation = req.scope.get("flasgo.background_tasks", {}).get(response.background)
                with observation.activate() if observation is not None else nullcontext():
                    await response.background()
        finally:
            try:
                await self._close_request_dependencies(req, dependencies, sys.exception())
            finally:
                if answered is not None:  # Its handler and a background task may have reported it.
                    release_reused_traceback(answered, reused=answered_before)
                    answered = None  # Its traceback refers to this function, so it would stay until the next garbage collection.
                thread.close()
                for observation in req.scope.get("flasgo.background_tasks", {}).values():
                    observation.close()
                if not contexts_reset:
                    _user_ctx.reset(user_token)
                    _session_ctx.reset(session_token)
                    _request_ctx.reset(req_token)
                if instrument:
                    self._metrics.http_active.dec()
                    if in_flight:
                        self._metrics.http_in_flight.dec()

    async def _close_request_dependencies(
        self,
        req: Request,
        dependencies: DependencyContext,
        exc: BaseException | None = None,
    ) -> None:
        """Close request-scoped dependencies and record cleanup failures."""
        try:
            await dependencies.close_request(exc)
        except Exception as cleanup_error:
            self._log_security_event(logging.ERROR, "dependency-cleanup-failed", req=req, exc=cleanup_error)
            if cleanup_error is not exc:  # That one has yet to be logged.
                release_traceback(cleanup_error, chain=False)

    async def _handle_lifespan(self, scope: Scope, receive: Receive, send: Send) -> None:
        """Keep sampler cleanup bound to the lifetime of this ASGI lifespan invocation."""
        with ExitStack() as cleanup:
            await self._run_lifespan(scope, receive, send, cleanup)

    def _warn_about_settings(self) -> None:
        if is_generated_secret_key(self.security.secret_key) and not self.settings.DEBUG:
            log_event(self._lifespan_logger, logging.WARNING, "secret-key-not-configured")
        for name in misspelled_settings(self.settings.EXTRA):
            log_event(self._lifespan_logger, logging.WARNING, "unknown-setting", outcome=name)

    async def _run_lifespan(self, scope: Scope, receive: Receive, send: Send, cleanup: ExitStack) -> None:
        """Handle ASGI lifespan startup and shutdown events for the application.

        Initializes the registered lifespan handler during startup, finalizes it during shutdown, and reports lifecycle completion or
        failure through ASGI messages.
        """
        state = scope.get("state")
        if isinstance(state, dict):
            state["flasgo"] = self.state
        while True:
            message = await receive()
            message_type = message.get("type")
            if message_type == "lifespan.startup":
                if self._lifespan_active:
                    await send(
                        {
                            "type": "lifespan.startup.failed",
                            "message": "Flasgo lifespan is already active.",
                        }
                    )
                    return
                try:
                    configure_logging(format=self.settings.LOG_FORMAT, level=self.settings.LOG_LEVEL)
                    self._warn_about_settings()
                    self._check_auth_placement()
                    if self._lifespan_handler is not None:
                        iterator = cast(AsyncGenerator[None], self._lifespan_handler(self))
                        await anext(iterator)
                        self._lifespan_iterator = iterator
                    self._lifespan_active = True
                    if self._metrics is not None:
                        if self.settings.METRICS_EVENT_LOOP_ENABLED and self._metrics.start_event_loop_sampler(
                            self.settings.METRICS_EVENT_LOOP_INTERVAL_SECONDS
                        ):
                            cleanup.callback(self._metrics.stop_event_loop_sampler)
                        self._metrics.observe_lifespan("startup", "success")
                    await send({"type": "lifespan.startup.complete"})
                except Exception as exc:
                    self._lifespan_active = False
                    if self._lifespan_iterator is not None:
                        await self._lifespan_iterator.aclose()
                        self._lifespan_iterator = None
                    log_event(self._lifespan_logger, logging.ERROR, "lifespan-startup-failed", exc_info=exc)
                    if self._metrics is not None:
                        self._metrics.observe_lifespan("startup", "failure")
                    await send(
                        {
                            "type": "lifespan.startup.failed",
                            "message": "Application startup failed; see logs.",
                        }
                    )
                    return
            elif message_type == "lifespan.shutdown":
                try:
                    if self._lifespan_active and self._lifespan_iterator is not None:
                        try:
                            await anext(self._lifespan_iterator)
                        except StopAsyncIteration:
                            pass
                        else:
                            # Run the handler's remaining cleanup now rather than leaving it to garbage collection.
                            await self._lifespan_iterator.aclose()
                            raise RuntimeError("A Flasgo lifespan handler must yield exactly once.")
                    self._lifespan_iterator = None
                    self._lifespan_active = False
                    await self._flush_telemetry()
                    if self._metrics is not None:
                        self._metrics.observe_lifespan("shutdown", "success")
                    await send({"type": "lifespan.shutdown.complete"})
                except Exception as exc:
                    log_event(self._lifespan_logger, logging.ERROR, "lifespan-shutdown-failed", exc_info=exc)
                    await self._flush_telemetry()
                    if self._metrics is not None:
                        self._metrics.observe_lifespan("shutdown", "failure")
                    await send(
                        {
                            "type": "lifespan.shutdown.failed",
                            "message": "Application shutdown failed; see logs.",
                        }
                    )
                finally:
                    self._lifespan_iterator = None
                    self._lifespan_active = False
                return
            else:
                raise RuntimeError(f"Unexpected lifespan event: {message_type!r}")

    async def _flush_telemetry(self) -> None:
        if self._telemetry is None:
            return
        try:
            await asyncio.to_thread(self._telemetry.shutdown)
        except Exception as exc:
            log_event(self._lifespan_logger, logging.WARNING, "otel-shutdown-failed", exc_info=exc)

    async def _handle_websocket(self, scope: Scope, receive: Receive, send: Send) -> None:
        """Handle a WebSocket connection from upgrade through completion, including routing, security checks, authorization, rate
        limiting, endpoint execution, and cleanup.
        """
        started = time.perf_counter()
        scope["max_form_fields"] = self.security.max_form_fields
        websocket = WebSocket(
            scope,
            receive,
            send,
            max_message_bytes=self.settings.WEBSOCKET_MAX_MESSAGE_BYTES,
            max_messages_per_minute=self.settings.WEBSOCKET_MAX_MESSAGES_PER_MINUTE,
            send_timeout=self.settings.WEBSOCKET_SEND_TIMEOUT_SECONDS,
        )
        route = "<unmatched>"
        outcome = "error"
        active = False
        thread = self._worker_threads.for_request()
        try:
            await websocket.receive_connect()
            if scope.get(_OVERSIZED_HEAD):
                outcome = "request_head_limit"
                await websocket.deny(431, "Request headers exceed MAX_REQUEST_HEAD_BYTES.")
                return
            match = self._match_websocket_route(websocket.path)
            if match is None:
                outcome = "not_found"
                await websocket.deny(404, "Not Found")
                return
            route = match.route_path
            websocket.path_params = dict(match.params)
            upgrade_req = self._request_from_websocket_scope(scope)
            bind_request_thread(upgrade_req, thread)
            loaded_session = Session({})
            upgrade_req.scope["session"] = loaded_session
            upgrade_req.scope["user"] = User.anonymous()
            upgrade_req.scope["route_template"] = route
            scope["session"] = loaded_session
            scope["user"] = upgrade_req.scope["user"]

            if not self._host_header_allowed(scope):
                self._log_security_event(logging.WARNING, "websocket-host-failed", req=upgrade_req)
                outcome = "invalid_host"
                await websocket.deny(400, "Invalid Host")
                return
            if not self._websocket_origin_allowed(upgrade_req):
                self._log_security_event(logging.WARNING, "websocket-origin-failed", req=upgrade_req)
                outcome = "invalid_origin"
                await websocket.deny(403, "Forbidden")
                return
            # A page of another site cannot get here, unless origins are not checked.
            upgrade_req.scope["flasgo.trusted_origin"] = self.settings.WEBSOCKET_ENFORCE_ORIGIN and "origin" in upgrade_req.headers

            rate_limit_result = await self._check_rate_limits(upgrade_req, match.endpoint, phase="pre_auth")
            if isinstance(rate_limit_result, Response):
                outcome = "rate_limited"
                await websocket.deny(
                    429,
                    _status_text(429),
                    headers=_websocket_rate_limit_headers(rate_limit_result),
                )
                return

            loaded_session = await self._load_session(upgrade_req)
            upgrade_req.scope["session"] = loaded_session
            scope["session"] = loaded_session

            denial = await self._authorize_websocket(upgrade_req, match.endpoint, public=match.public)
            scope["user"] = upgrade_req.scope["user"]
            if denial is not None:
                status, headers = denial
                outcome = f"denied_{status}"
                await websocket.deny(status, _status_text(status), headers=headers)
                return

            authenticated_rate_limit = await self._check_rate_limits(
                upgrade_req,
                match.endpoint,
                phase="post_auth",
            )
            if isinstance(authenticated_rate_limit, Response):
                outcome = "rate_limited"
                await websocket.deny(
                    429,
                    _status_text(429),
                    headers=_websocket_rate_limit_headers(authenticated_rate_limit),
                )
                return

            if self._metrics is not None:
                self._metrics.websocket_active.labels(route=route).inc()
                active = True
            try:
                await self._call_websocket_endpoint(websocket, match, thread)
                # A handler that returns without accepting is denied with 403 below, which is not a success.
                outcome = "closed" if websocket.disconnected else "success" if websocket.accepted else "not_accepted"
            except WebSocketDisconnect:
                outcome = "closed"
            except Exception as exc:
                if _denies_handshake(exc) and not websocket.accepted and not websocket.disconnected:
                    outcome = f"denied_{exc.status_code}"
                    release_traceback(exc)
                    await websocket.deny(exc.status_code, exc.detail or _status_text(exc.status_code), headers=exc.headers)
                    return
                outcome = "handler_error"
                log_event(
                    self._websocket_logger,
                    logging.ERROR,
                    "websocket-handler-error",
                    exc_info=exc,
                    request_id=websocket.request_id,
                    route=route,
                    client=websocket.client_ip,
                )
                release_traceback(exc)
                # The peer may already be gone; that must not relabel the handler failure as a clean close.
                with suppress(WebSocketDisconnect):
                    if websocket.accepted:
                        await websocket.close(1011, "Internal Error")
                    elif not websocket.disconnected:
                        await websocket.deny(500, "Internal Server Error")
            finally:
                if websocket.accepted:
                    await websocket.close(1000)
                elif not websocket.disconnected:
                    await websocket.deny(403, "WebSocket was not accepted")
        except WebSocketDisconnect:
            outcome = "closed"
        except StoreUnavailable as exc:
            outcome = "dispatch_error"
            self._log_security_event(logging.ERROR, "shared-storage-unavailable", req=upgrade_req, exc=exc)
            release_traceback(exc)
            if not websocket.accepted and not websocket.disconnected:
                with suppress(WebSocketDisconnect):
                    await websocket.deny(503, "Service Unavailable")
        except Exception as exc:
            outcome = "dispatch_error"
            log_event(
                self._websocket_logger,
                logging.ERROR,
                "websocket-dispatch-error",
                exc_info=exc,
                request_id=websocket.request_id,
                route=route,
                client=websocket.client_ip,
            )
            release_traceback(exc)
            try:
                if websocket.accepted:
                    await websocket.close(1011, "Internal Error")
                elif not websocket.disconnected:
                    await websocket.deny(500, "Internal Server Error")
            except WebSocketDisconnect:
                pass
        finally:
            thread.close()
            duration = time.perf_counter() - started
            if self._metrics is not None:
                if active:
                    self._metrics.websocket_active.labels(route=route).dec()
                self._metrics.observe_websocket(route=route, outcome=outcome, duration=duration)
            log_event(
                self._websocket_logger,
                logging.INFO,
                "websocket-complete",
                request_id=websocket.request_id,
                route=route,
                client=websocket.client_ip,
                outcome=outcome,
                close_code=websocket.close_code,
                duration_ms=round(duration * 1000, 3),
            )

    def _request_from_websocket_scope(self, scope: Scope) -> Request:
        done = False

        async def empty_receive() -> dict[str, Any]:
            nonlocal done
            if not done:
                done = True
                return {"type": "http.request", "body": b"", "more_body": False}
            return {"type": "http.disconnect"}

        scheme = str(scope.get("scheme", "ws")).lower()
        http_scope = {
            **scope,
            "type": "http",
            "method": "GET",
            "scheme": "https" if scheme == "wss" else "http",
            "http_version": scope.get("http_version", "1.1"),
            "flasgo.websocket_upgrade": True,
        }
        return Request(http_scope, empty_receive)

    def _websocket_origin_allowed(self, req: Request) -> bool:
        if not self.settings.WEBSOCKET_ENFORCE_ORIGIN:
            return True
        origins = scope_header_values(req.scope, b"origin")
        if not origins:
            return self.settings.WEBSOCKET_ALLOW_MISSING_ORIGIN
        if len(origins) != 1:
            return False
        return websocket_origin_is_allowed(
            origins[0],
            request_scheme=req.scheme,
            request_host=req.headers.get("host") or "",
            allowed_origins=self.settings.WEBSOCKET_ALLOWED_ORIGINS,
        )

    async def _authorize_websocket(
        self,
        req: Request,
        endpoint: WebSocketEndpoint,
        *,
        public: bool = False,
    ) -> tuple[int, dict[str, str]] | None:
        denial = await self._authorize(req, endpoint, set_user_ctx=False, public=public)
        if denial is None:
            return None
        if denial.reason == "rate-limited":
            return 429, {}
        if denial.reason in {"backend-missing", "backend-error"}:
            return 500, {}
        status = 403 if denial.user.is_authenticated else 401
        headers = {"www-authenticate": denial.challenge} if denial.challenge else {}
        return status, headers

    async def _call_websocket_endpoint(
        self,
        websocket: WebSocket,
        match: WebSocketMatchResult,
        thread: RequestThread,
    ) -> None:
        arguments = dict(match.params)
        if match.websocket_parameter is not None:
            arguments[match.websocket_parameter] = websocket
        result = await thread.invoke(match.endpoint, **arguments)
        # Authentication may have used the thread; do not keep it for the life of the connection.
        thread.release()
        if inspect.isawaitable(result):
            await result

    def _match_websocket_route(self, path: str) -> WebSocketMatchResult | None:
        for route in self._websocket_routes:
            result = route.match(path)
            if result is not None:
                return result
        return None

    def _otel_span_details(self, scope: Scope) -> tuple[str, dict[str, str]]:
        scope_type = str(scope.get("type", ""))
        path = str(scope.get("path", "/"))
        route = "<unmatched>"
        if scope_type == "http":
            method = str(scope.get("method", "GET")).upper()
            # Span name uses the known method token, or "HTTP" when method is unknown
            # (http.request.method may still be _OTHER on the span attributes from ASGI).
            span_method = method if method in _OTEL_HTTP_METHODS else "HTTP"
            match, _ = self._match_route(path, method)
            if match is not None:
                route = match.route_path
            else:
                path_route = self._otel_route_template(path)
                if path_route is not None:
                    route = path_route
            if route == "<unmatched>" and (
                (path in {self.settings.DOCS_PATH, self.settings.OPENAPI_PATH} and self.settings.ENABLE_DOCS)
                or (path == self.settings.METRICS_PATH and self.settings.METRICS_ENABLED)
            ):
                route = path
            return f"{span_method} {route}", {"http.route": route, "flasgo.request_id": str(scope["request_id"])}
        if scope_type == "websocket":
            match = self._match_websocket_route(path)
            if match is not None:
                route = match.route_path
            return f"WEBSOCKET {route}", {"http.route": route, "flasgo.request_id": str(scope["request_id"])}
        return scope_type or "ASGI", {}

    def _otel_scope_headers(self, scope: Scope) -> list[tuple[bytes, bytes]]:
        """
        Return telemetry headers with an invalid or disallowed host header removed.

        Parameters:
            scope (Scope): The ASGI connection scope containing request headers.

        Returns:
            list[tuple[bytes, bytes]]: The request headers, excluding the host header when allowed-host enforcement rejects it.
        """
        headers = list(scope.get("headers", []))
        if self._host_header_allowed(scope):
            return headers
        return [(name, value) for name, value in headers if name.lower() != b"host"]

    def websocket(
        self,
        path: str,
        *,
        name: str | None = None,
        public: bool = False,
    ) -> Callable[[WebSocketEndpoint], WebSocketEndpoint]:
        """
        Create a decorator that registers a WebSocket endpoint at the specified path.

        Parameters:
                path (str): The URL path for the WebSocket route
                name (str | None): An optional unique name for the route
                public (bool): Whether the route can be accessed without authentication

        Returns:
                Callable[[WebSocketEndpoint], WebSocketEndpoint]: A decorator that registers and returns the WebSocket endpoint
        """

        if not isinstance(path, str):
            raise TypeError("A WebSocket route needs a path. Write @app.websocket('/path') with parentheses.")

        def decorator(func: WebSocketEndpoint) -> WebSocketEndpoint:
            self.add_websocket_route(path, func, name=name, public=public)
            return func

        return decorator

    def add_websocket_route(
        self,
        path: str,
        endpoint: WebSocketEndpoint,
        *,
        name: str | None = None,
        public: bool = False,
    ) -> None:
        """
        Register a WebSocket endpoint for the specified path.

        Parameters:
                path (str): The path pattern for the WebSocket route.
                endpoint (WebSocketEndpoint): The callable that handles matching connections.
                name (str | None): An optional unique name for URL generation.
                public (bool): Whether the route permits unauthenticated access.

        Raises:
                TypeError: If `public` is not a boolean.
        """
        if not isinstance(public, bool):
            raise TypeError("public must be a bool.")
        reject_unapplied_decorator(endpoint)
        self._reject_duplicate_route_name(name, path)
        route = WebSocketRoute(path, endpoint, name=name, public=public, websocket_parameter=websocket_parameter(endpoint, WebSocket))
        if any(
            existing.contract_shape == route.contract_shape
            or (existing.specificity == route.specificity and routes_overlap(existing.raw_path, route.raw_path))
            for existing in self._websocket_routes
        ):
            raise ValueError(f"WebSocket route {path!r} conflicts with an existing route pattern.")
        self._auth_for(endpoint, public=public)  # Raises for conflicting backends before the route exists.
        self._served.add(endpoint)
        self._auth_placement_checked = -1
        self._websocket_routes.append(route)
        self._rate_limit_scopes = None
        self._websocket_routes.sort(key=self._route_precedence, reverse=True)

    def lifespan(self, fn: LifespanHandler) -> LifespanHandler:
        """
        Register the application's lifespan handler.

        Parameters:
                fn (LifespanHandler): An async generator that yields exactly once.

        Returns:
                LifespanHandler: The registered handler.

        Raises:
                RuntimeError: If a lifespan handler is already registered.
                TypeError: If `fn` is not an async generator function.
        """
        if self._lifespan_handler is not None:
            raise RuntimeError("Only one Flasgo lifespan handler may be registered.")
        if not inspect.isasyncgenfunction(fn):
            raise TypeError("A Flasgo lifespan handler must be an async generator that yields exactly once.")
        self._lifespan_handler = fn
        return fn

    def before_request(self, fn: BeforeMiddleware) -> BeforeMiddleware:
        reject_dependencies(fn, "before_request hook")
        self._before.append(fn)
        self._auth_placement_checked = -1
        return fn

    def after_request(self, fn: AfterMiddleware) -> AfterMiddleware:
        """Register a hook that can inspect or replace the response.

        After-request hooks run for every response produced once the before-request hooks have started: handler
        responses, before-request short-circuits, 404/405 responses, authentication and authorization denials, and
        rate-limit rejections. Responses from error handlers, CSRF and host rejections do not pass through them.
        """
        reject_dependencies(fn, "after_request hook")
        self._after.append(fn)
        self._auth_placement_checked = -1
        return fn

    def errorhandler[E: Exception, R](self, error_type: type[E]) -> Callable[[Callable[[Request, E], R]], Callable[[Request, E], R]]:
        if not inspect.isclass(error_type) or not issubclass(error_type, BaseException):
            raise TypeError(
                f"errorhandler() needs an exception class, not {error_type!r}. For HTTP statuses such as 404, use "
                "@app.errorhandler(HTTPException) and check error.status_code."
            )

        def decorator(fn: Callable[[Request, E], R]) -> Callable[[Request, E], R]:
            reject_dependencies(fn, "error handler")
            self._error_handlers[error_type] = cast(ErrorHandler, fn)
            self._auth_placement_checked = -1
            return fn

        return decorator

    def register_auth_backend(
        self,
        name: str,
        backend: AuthBackend,
        *,
        openapi_scheme: Mapping[str, object] | None = None,
    ) -> None:
        normalized = name.strip()
        if not normalized:
            raise ValueError("Auth backend name must not be empty. Pass a stable name such as 'default' or 'bearer'.")
        reject_dependencies(backend, "auth backend")
        scheme = auth_backend_openapi_scheme(backend) if openapi_scheme is None else openapi_scheme
        validated_scheme = None if scheme is None else validate_openapi_security_scheme(normalized, scheme)
        self._auth_backends[normalized] = backend
        self._auth_placement_checked = -1
        if validated_scheme is None:
            self._auth_backend_schemes.pop(normalized, None)
        else:
            self._auth_backend_schemes[normalized] = validated_scheme
        self._openapi_dirty = True

    def _route_precedence(self, route: Route | WebSocketRoute) -> tuple[tuple[int, int, int], bool]:
        """Order both protocols by specificity, then by endpoint authorization."""
        return route.specificity, self._auth_for(route.endpoint, public=route.public) is not None

    def _auth_for(self, endpoint: object, *, public: bool) -> RouteAuth | None:
        """Return the combined authorization of a route endpoint, or ``None`` if it has none.

        Authorization is recorded against the object ``authorize()`` decorated, which need not be the routed one. The
        routed object may run or wrap authorized functions (``route / wrapper / authorize``, a method, a
        ``functools.partial``, or an instance with ``__call__``); all of their requirements apply. It may also be wrapped
        by authorized ones (``authorize / wrapper / route``). Unless the route is declared ``public=True``, an endpoint
        without authorization inherits the first of these. The others apply too if this app serves them nowhere else: a
        wrapper with a route of its own is a separate, possibly stricter, view of the same function.
        """
        snapshot = self._auth_snapshot(endpoint)
        if snapshot is not None:
            own = self._route_auth.get(endpoint)
            found, outer = [own] if own is not None else [], snapshot
        else:
            candidates = list(underlying_callables(endpoint))
            found = [auth for candidate in candidates if (auth := self._recorded_auth(candidate)) is not None]
            outer = self._outer_auth(endpoint, public=public, candidates=candidates)
            if outer and not found:
                found.append(outer[0][1])
        # Checked on every call, because the wrapper may get its own route later.
        found.extend(auth for wrapper, auth in outer if found and auth.backend == found[0].backend and wrapper not in self._served)
        return _combine_auth(found)

    def _outer_auth(self, endpoint: object, *, public: bool, candidates: list[object] | None = None) -> list[tuple[object, RouteAuth]]:
        """Return the authorized wrappers around an endpoint with their authorization, first authorized first.

        ``candidates`` are its underlying callables, if the caller has them already.
        """
        if public or not self._authorized_wrappers:
            return []
        wrappers = list(self._authorized_wrappers.get(table_key(endpoint), []))
        # The object that a decorator returns for a method may be a new one each time the method is accessed.
        for candidate in underlying_callables(endpoint) if candidates is None else candidates:
            if (function := method_function(candidate)) is not None:
                known = self._authorized_wrappers.get(table_key(function), [])
                wrappers.extend(item for item in known if not any(item is wrapper for wrapper in wrappers))
        return [(wrapper, self._route_auth[wrapper]) for wrapper in wrappers]

    def _recorded_auth(self, endpoint: object) -> RouteAuth | None:
        try:
            return self._route_auth.get(endpoint)
        except TypeError:  # An unhashable object was never authorized itself, but what it runs may be.
            return None

    def _auth_snapshot(self, endpoint: object) -> list[tuple[object, RouteAuth]] | None:
        try:
            return self._auth_snapshots.get(endpoint)
        except TypeError:
            return None

    def _callbacks(self) -> Iterator[tuple[str, object]]:
        """Yield the functions that Flasgo calls without checking authorization, each with its kind."""
        yield from (("before_request hook", hook) for hook in self._before)
        yield from (("after_request hook", hook) for hook in self._after)
        yield from (("error handler", handler) for handler in self._error_handlers.values())
        yield from (("auth backend", backend) for backend in self._auth_backends.values())
        for permission in {id(item): item for auth in self._route_auth.values() for item in auth.permissions}.values():
            yield "permission", permission
            if (method := getattr(permission, "has_permission", None)) is not None:
                yield "permission", method

    def _misplaced_auth(self) -> list[str]:
        """Describe each use of ``authorize()`` that checks nothing: on a callback, on a dependency, or with another application.

        Callbacks and dependencies are called like any function. A dependency is fine if the route itself requires the same. If one
        is a method, authorization of its class is for the endpoints in that class.
        """

        def declared_on(function: object) -> list[tuple[Flasgo, RouteAuth]]:
            candidates = list(underlying_callables(function, owners=False))
            apps = {self} | {app for item in candidates for app in _authorizing_apps.get(table_key(item), ())}
            found = [(app, auth) for app in apps for item in candidates if (auth := app._recorded_auth(item)) is not None]
            # Another application may protect the same function with other permissions, for example those of its own tenant.
            return [item for item in found if item[0] is self] or found

        problems: list[str] = []
        for kind, callback in self._callbacks():
            # A wrapper with a route of its own is an endpoint, and its authorization works there.
            outer = [auth for wrapper, auth in self._outer_auth(callback, public=False) if wrapper not in self._served]
            if any(not _requires_all_of(None, auth) for auth in (*(auth for _app, auth in declared_on(callback)), *outer)):
                name = getattr(callback, "__qualname__", type(callback).__qualname__)
                problems.append(
                    f"authorize() on the {kind} {name!r} protects nothing, because Flasgo calls it without checking that. Authorize the "
                    "endpoints, or register them on a Blueprint with permissions=[...]."
                )
        for route in self._routes:
            providers = [binding.dependency.endpoint for binding in walk_bindings(route.endpoint_plan) if binding.dependency is not None]
            declared = [(provider, *found) for provider in providers for found in declared_on(provider)]
            if not declared:
                continue
            enforced = self._auth_for(route.endpoint, public=route.public)
            for provider, app, auth in declared:
                if route.public and app is not self:
                    continue
                if not _requires_all_of(enforced, auth, any_backend=app is not self):
                    name = getattr(provider, "__qualname__", type(provider).__qualname__)
                    problems.append(
                        f"authorize() on the dependency {name!r} does not protect route {route.raw_path!r}, because Depends() only calls "
                        "the function. Apply authorize() with the same permission objects and backend to the endpoint, or remove it "
                        "from the dependency."
                    )
        for route in self._routes:
            for binding in walk_bindings(route.endpoint_plan):
                if binding.source in {"body", "form"}:  # Again, because a name may have been defined since the registration.
                    reject_model_dependencies(binding.annotation, route.endpoint)
        own_routes = {table_key(route.endpoint) for route in (*self._routes, *self._websocket_routes)}
        for route in (*self._routes, *self._websocket_routes):
            problems.extend(self._auth_left_out(route, own_routes))
            elsewhere = self._auth_elsewhere(route)
            enforced = self._auth_for(route.endpoint, public=route.public) if elsewhere else None
            missing = [
                getattr(item, "__qualname__", None) or (repr(item) if type(item) is HasScope else type(item).__name__)
                for auth in elsewhere
                for item in auth.permissions
                if not _requires_all_of(enforced, RouteAuth(auth.backend, (item,)), any_backend=True)
            ]
            if missing:
                problems.append(
                    f"Route {route.raw_path!r} does not require {', '.join(dict.fromkeys(missing))}, which only authorize() of another "
                    "application does. It has no effect outside the application it belongs to. Authorize the endpoint with this one "
                    "too, or put the same permissions on a Blueprint. If everyone may call it here, register it with public=True or "
                    "use authorize(AllowAny()) of this application."
                )
        return list(dict.fromkeys(problems))

    def _auth_left_out(self, route: Route | WebSocketRoute, own_routes: set[object]) -> list[str]:
        """Describe what ``authorize()`` of this application asks for an endpoint, but its route does not require."""
        if route.public:
            return []
        enforced = self._auth_for(route.endpoint, public=False)
        snapshot = self._auth_snapshot(route.endpoint)
        problems: list[str] = []
        if snapshot is not None:
            # A blueprint serves a copy, which has the authorization of the moment when the blueprint was registered.
            # Authorizing its function later is fine if that is for a route of its own.
            originals = list(underlying_callables(route.endpoint))[1:]
            later = [auth for item in originals if table_key(item) not in own_routes and (auth := self._recorded_auth(item)) is not None]
            later += [auth for wrapper, auth in self._outer_auth(originals[0], public=False) if wrapper not in self._served]
            if any(not _requires_all_of(enforced, auth) for auth in later):
                problems.append(
                    f"authorize() does not protect the blueprint route {route.raw_path!r}, because it was applied after the blueprint was "
                    "registered. Call it before register_blueprint(), or pass permissions=[...] to the Blueprint. If everyone may call "
                    "this route, register it with public=True."
                )
        outer = self._outer_auth(route.endpoint, public=False) if snapshot is None else snapshot
        unserved = [auth for wrapper, auth in outer if wrapper not in self._served and not _requires_all_of(None, auth)]
        others = {auth.backend for auth in unserved} - {enforced.backend if enforced else ""}
        if enforced is not None and others:
            problems.append(
                f"Route {route.raw_path!r} uses the authentication backend {enforced.backend!r}, so authorize() with the backend "
                f"{min(others)!r} on a wrapper of its endpoint has no effect. Use the same backend for both."
            )
        return problems

    def _unused_authorizations(self) -> list[str]:
        """Return the names of functions with ``authorize()`` that no route runs, so that it protects nothing.

        A decorator without ``functools.wraps`` between ``authorize()`` and the route is the usual reason.
        """
        reached: set[object] = set()
        for _kind, callback in self._callbacks():
            reached.update(table_key(item) for item in underlying_callables(callback))
        for route in (*self._routes, *self._websocket_routes):
            endpoints = [route.endpoint]
            if isinstance(route, Route):
                bindings = walk_bindings(route.endpoint_plan)
                endpoints += [binding.dependency.endpoint for binding in bindings if binding.dependency is not None]
            for endpoint in endpoints:
                snapshot = self._auth_snapshot(endpoint)
                outer = self._outer_auth(endpoint, public=False) if snapshot is None else snapshot
                reached.update(table_key(item) for item in (*underlying_callables(endpoint), *(wrapper for wrapper, _auth in outer)))
        return sorted(getattr(item, "__qualname__", type(item).__qualname__) for item in self._route_auth if table_key(item) not in reached)

    def _auth_elsewhere(self, route: Route | WebSocketRoute) -> list[RouteAuth]:
        """Return what other applications require for an endpoint that this one was never told to authorize."""
        if route.public:
            return []
        candidates = list(underlying_callables(route.endpoint))
        if self._auth_snapshot(route.endpoint) is not None:
            del candidates[0]  # A blueprint's copy, which has the permissions of the blueprint.

        def required_by(app: Flasgo) -> list[RouteAuth]:
            found = [auth for auth in map(app._recorded_auth, candidates) if auth is not None]
            outer = [] if found else app._outer_auth(candidates[0], public=False)
            return found or [auth for wrapper, auth in outer if wrapper not in app._served][:1]

        others = {app for candidate in candidates for app in _authorizing_apps.get(table_key(candidate), ()) if app is not self}
        if not others or required_by(self):
            return []
        return [auth for app in others for auth in required_by(app)]

    def _check_auth_placement(self) -> None:
        """Refuse to serve an application that relies on ``authorize()`` where it has no effect.

        This cannot run when a route is registered: ``authorize()`` above the route decorator is applied after it.
        """
        if self._auth_placement_checked != Flasgo._authorizations:
            self._auth_problems = self._misplaced_auth()
            if self._auth_problems:
                # An application that nothing uses any more, such as one from an earlier test, may only wait to be collected.
                gc.collect()
                self._auth_problems = self._misplaced_auth()
            self._auth_placement_checked = Flasgo._authorizations
        if self._auth_problems:
            raise TypeError("\n".join(self._auth_problems))
        for name in self._unused_authorizations():
            if name not in self._reported_unused:
                self._reported_unused.add(name)
                log_event(self._logger, logging.WARNING, "authorize-without-route", endpoint=name)

    def _set_route_auth(self, endpoint: object, permissions: tuple[PermissionLike, ...], backend: str) -> None:
        """Record ``endpoint``'s authorization and refresh route precedence."""
        self._route_auth[endpoint] = RouteAuth(backend=backend, permissions=permissions or (IsAuthenticated(),))
        self._auth_placement_checked = -1
        self._routes.sort(key=self._route_precedence, reverse=True)
        self._websocket_routes.sort(key=self._route_precedence, reverse=True)
        self._openapi_dirty = True

    def authorize[T: Callable[..., Any]](
        self,
        *permissions: PermissionLike,
        backend: str = "default",
    ) -> Callable[[T], T]:
        """Attach permission requirements to an endpoint using a registered authentication backend.

        Applying it again to the same endpoint, or to a wrapper of it, adds to the earlier requirements. Every call must
        name the same backend.
        """
        backend_name = backend.strip()
        if not backend_name:
            raise ValueError("Auth backend name must not be empty. Pass the name used in register_auth_backend(...).")
        for permission in permissions:
            _check_permission(permission)

        @unapplied_decorator
        def decorator(endpoint: T) -> T:
            """Record endpoint authorization and refresh precedence for already registered routes."""
            if isinstance(endpoint, classmethod | staticmethod):
                # Routes get the function inside, or a method bound to it, never this object.
                decorator(cast(T, endpoint.__func__))
                return endpoint
            if not callable(endpoint):
                raise TypeError(
                    f"authorize() needs a function, method, or class, not {type(endpoint).__name__!r}. Apply it below that decorator."
                )
            added = RouteAuth(backend=backend_name, permissions=permissions or (IsAuthenticated(),))
            # Raises for a different backend anywhere below this endpoint, before anything is recorded.
            _combine_auth([auth for auth in (self._auth_for(endpoint, public=True), added) if auth is not None])
            combined = _combine_auth([auth for auth in (self._recorded_auth(endpoint), added) if auth is not None])
            # Remember which functions this one wraps, so a route registered on an inner function before an outer
            # wrapper was authorized (``authorize / wrapper / route``) still finds its authorization.
            for inner in wrapped_functions(endpoint):
                wrappers = self._authorized_wrappers.setdefault(table_key(inner), [])
                if not any(wrapper is endpoint for wrapper in wrappers):
                    wrappers.append(endpoint)
            self._set_route_auth(endpoint, cast(RouteAuth, combined).permissions, backend_name)
            for item in (endpoint, *wrapped_functions(endpoint)):
                _authorizing_apps.setdefault(table_key(item), weakref.WeakSet()).add(self)
            Flasgo._authorizations += 1
            if inspect.isclass(endpoint):
                mark_policy_class(endpoint)
            elif isinstance(endpoint, functools.partial):
                keep_partial(endpoint)
            return endpoint

        return decorator

    def ratelimit[T: Callable[..., Any]](
        self,
        requests: int,
        *,
        per: float,
        scope: str | None = None,
        key_func: Callable[[Request], str | None] | None = None,
    ) -> Callable[[T], T]:
        return rate_limit(requests, per=per, scope=scope, key_func=key_func)

    @override
    def add_route(
        self,
        path: str,
        endpoint: Endpoint,
        *,
        methods: Iterable[str] = ("GET",),
        name: str | None = None,
        cors: CORSConfig | Literal[False] | None = None,
        public: bool = False,
        response_model: object = None,
        dependencies: Sequence[Depends] = (),
    ) -> None:
        """
        Register an HTTP route with its endpoint, methods, access policy, and response configuration.

        Parameters:
            path (str): URL path for the route.
            endpoint (Endpoint): Callable that handles matching requests.
            methods (Iterable[str]): HTTP methods accepted by the route.
            name (str | None): Optional unique name used for URL generation.
            cors (CORSConfig | Literal[False] | None): CORS configuration, disabled explicitly with `False`, or inherited from the
                application with `None`.
            public (bool): Whether the route can be accessed without authentication.
            response_model (object): Optional model used to validate endpoint responses.
            dependencies (Sequence[Depends]): Dependencies resolved for the endpoint.

        Raises:
            TypeError: If `public` or `cors` has an invalid type.
            ValueError: If a method, path, or response model configuration is invalid.
        """
        if not isinstance(public, bool):
            raise TypeError("public must be a bool.")
        if cors is not None and cors is not False and not isinstance(cors, CORSConfig):
            raise TypeError("Route cors must be a CORSConfig instance, False, or None.")
        reserved_paths: set[str] = set()
        if self.settings.METRICS_ENABLED:
            reserved_paths.add(self.settings.METRICS_PATH)
        if self.settings.ENABLE_DOCS:
            reserved_paths.update((self.settings.DOCS_PATH, self.settings.OPENAPI_PATH))
        if path in reserved_paths:
            raise ValueError(f"Route {path!r} conflicts with an enabled internal endpoint.")
        reject_unapplied_decorator(endpoint)
        if _BRACE_PARAMETER_RE.search(path):
            warnings.warn(
                f"Route {path!r} matches the braces literally. Write parameters as <name> or <int:name>.", RuntimeWarning, stacklevel=2
            )
        self._reject_duplicate_route_name(name, path)
        normalized_methods: set[str] = set()
        for method in route_methods(methods):
            if not isinstance(method, str) or not HTTP_TOKEN_RE.fullmatch(method):
                raise ValueError("HTTP route methods must be non-empty RFC 9110 method tokens such as GET or QUERY.")
            normalized_methods.add(method.upper())
        if not normalized_methods:
            raise ValueError("HTTP routes require at least one method.")
        normalized = frozenset(normalized_methods)
        if "GET" in normalized:
            normalized = frozenset((*normalized, "HEAD"))
        resolved_cors = self.cors if cors is None else None if cors is False else cors
        if response_model is not None:
            validate_response_model(response_model)
            unwrapped = get_args(response_model)[0] if get_origin(response_model) is Annotated else response_model
            if unwrapped is tuple or get_origin(unwrapped) is tuple:
                # A returned (1, 2) would be read as (body, status), so a tuple body can never be returned as-is.
                raise TypeError("Route response models cannot be tuples; use a list or a dataclass instead.")
        plan = compile_endpoint_plan(endpoint, path, dependencies=dependencies)
        route = Route(
            path,
            normalized,
            endpoint,
            plan,
            name=name,
            cors=resolved_cors,
            public=public,
            response_model=response_model,
        )
        conflicting = next(
            (
                existing
                for existing in self._routes
                if (
                    existing.contract_shape == route.contract_shape
                    and (existing.parameter_names != route.parameter_names or existing.methods & route.methods)
                )
                or (
                    existing.methods & route.methods
                    and existing.specificity == route.specificity
                    and routes_overlap(existing.raw_path, route.raw_path)
                )
            ),
            None,
        )
        if conflicting is not None:
            raise ValueError(
                f"HTTP route {path!r} duplicates or conflicts with an existing route pattern: {conflicting.raw_path!r}. Routes that differ "
                "only in their parameters need the same parameter names and different methods."
            )
        self._auth_for(endpoint, public=public)  # Raises for conflicting backends before the route exists.
        self._served.add(endpoint, newest=self._auth_snapshot(endpoint) is None)
        self._auth_placement_checked = -1
        self._routes.append(route)
        self._rate_limit_scopes = None
        self._routes.sort(key=self._route_precedence, reverse=True)
        if resolved_cors is not None:
            self._has_cors_routes = True
        self._openapi_dirty = True

    def register_blueprint(self, blueprint: Blueprint) -> None:
        """
        Register a blueprint's routes and authorization configuration atomically.

        Parameters:
                blueprint (Blueprint): The blueprint whose routes should be registered.

        Raises:
                TypeError: If `blueprint` is not a `Blueprint` instance.
                ValueError: If registration creates duplicate route names or HTTP routes.
        """
        from .blueprints import Blueprint

        if not isinstance(blueprint, Blueprint):
            raise TypeError("Expected a Blueprint.")
        routes = list(self._routes)
        auth = dict(self._route_auth)
        snapshots = dict(self._auth_snapshots)
        served = self._served.snapshot()
        had_cors = self._has_cors_routes
        try:
            # add_route rejects duplicate names and conflicting routes, so a failure part-way through is rolled back.
            for endpoint in blueprint._endpoints():
                self._served.add(endpoint, newest=False)
            blueprint._register(self)
        except Exception:
            self._routes = routes
            self._route_auth = auth
            self._auth_snapshots = snapshots
            self._served.restore(served)
            self._rate_limit_scopes = None
            self._has_cors_routes = had_cors
            raise

    def _reject_duplicate_route_name(self, name: str | None, path: str) -> None:
        """Explicit route names identify one URL for ``url_for``, so only routes for the same path can share one."""
        if name is not None and any(route.name == name and route.raw_path != path for route in (*self._routes, *self._websocket_routes)):
            raise ValueError(f"Route name {name!r} is a duplicate; HTTP and WebSocket routes for different paths need different names.")

    def url_for(self, endpoint: str, **values: Any) -> str:
        """
        Generate a URL for a uniquely identified HTTP or WebSocket route.

        Parameters:
                endpoint (str): The route name or endpoint function name.
                **values (Any): Values used to populate the route parameters.

        Returns:
                str: The generated URL, including the active application's root path when applicable.

        Raises:
                ValueError: If the endpoint does not identify exactly one path.
        """
        paths = {
            route.raw_path
            for route in (*self._routes, *self._websocket_routes)
            if (route.name or getattr(route.endpoint, "__name__", None)) == endpoint
        }
        if not paths:
            raise ValueError(f"No route is named {endpoint!r}. Use its function name, its name=..., or 'blueprint.name'.")
        if len(paths) > 1:
            raise ValueError(f"URL generation requires exactly one path, but {endpoint!r} names {sorted(paths)}. Set name=... on them.")
        result = build_url(paths.pop(), values)
        active = _request_ctx.get()
        if active is not None and active.scope.get("flasgo.app") is self:
            result = _mount_prefix(active.scope) + result
        return result

    @contextmanager
    def override_dependencies(self, overrides: Mapping[Provider, Provider]) -> Generator[None]:
        """
        Temporarily override dependency providers within the current execution context.

        Parameters:
            overrides (Mapping[Provider, Provider]): A mapping from original callable
                providers to replacement callable providers.

        Raises:
            TypeError: If any key or value in `overrides` is not callable.
        """
        if not all(callable(key) and callable(value) for key, value in overrides.items()):
            raise TypeError("Dependency overrides must map callables to callables.")
        token = self._dependency_overrides.set({**self._dependency_overrides.get(), **overrides})
        try:
            yield
        finally:
            self._dependency_overrides.reset(token)

    def policy_snapshot(self) -> dict[str, Any]:
        """Return a snapshot of the application's authorization policy.

        Returns:
                dict[str, Any]: The current authorization policy snapshot.
        """
        from .policy import policy_snapshot

        return policy_snapshot(self)

    def run(
        self,
        *,
        host: str = "127.0.0.1",
        port: int = 8000,
        reload: bool | None = None,
        reload_dirs: Sequence[str | Path] | None = None,
    ) -> None:
        """
        Start the development server for the application.

        Parameters:
                host (str): Host address on which to listen.
                port (int): Port on which to listen.
                reload (bool | None): Whether to reload the server when source files change; defaults to the debug setting when
                    omitted.
                reload_dirs (Sequence[str | Path] | None): Directories to monitor for reload-triggering changes.
        """
        configure_logging(format=self.settings.LOG_FORMAT, level=self.settings.LOG_LEVEL)
        # Uvicorn has already shut down cleanly when it passes Ctrl+C on, and the reloader when SIGTERM cancels it.
        with suppress(KeyboardInterrupt, asyncio.CancelledError):
            asyncio.run(
                run_dev_server(
                    self,
                    host,
                    port,
                    reload=bool(self.settings.DEBUG) if reload is None else reload,
                    reload_dirs=reload_dirs,
                    websocket_max_message_bytes=self.settings.WEBSOCKET_MAX_MESSAGE_BYTES,
                    limit_concurrency=self.settings.SERVER_LIMIT_CONCURRENCY,
                    max_request_head_bytes=self.security.max_request_head_bytes,
                )
            )

    def configure_templates(
        self,
        template_dirs: str | Path | Sequence[str | Path],
        *,
        globals: Mapping[str, Any] | None = None,
        filters: Mapping[str, Callable[..., Any]] | None = None,
        tests: Mapping[str, Callable[..., Any]] | None = None,
        enable_async: bool = False,
        max_template_bytes: int = 262_144,
    ) -> JinjaTemplates:
        """
        Configure Jinja template loading and return the initialized template environment.

        Parameters:
            template_dirs: A template directory or sequence of template directories.
            globals: Optional template-global values.
            filters: Optional custom template filters.
            tests: Optional custom template tests.
            enable_async: Whether to enable asynchronous template rendering.
            max_template_bytes: Maximum permitted template size in bytes.

        Returns:
            The configured Jinja template environment.
        """
        configured = JinjaTemplates(
            template_dirs,
            globals=globals,
            filters=filters,
            tests=tests,
            enable_async=enable_async,
            max_template_bytes=max_template_bytes,
        )
        self._add_url_for(configured)
        configured.environment.auto_reload = self.settings.DEBUG
        self.templates = configured
        return configured

    def _add_url_for(self, templates: JinjaTemplates) -> None:
        """Give templates a ``url_for`` of the application that renders them, which may share them with others."""
        apps = _template_apps.setdefault(table_key(templates.environment), weakref.WeakSet())
        apps.add(self)

        # A function, because a template could read the attributes of an object, and with them the application's settings.
        def url_for(endpoint: str, **values: Any) -> str:
            current = _app_ctx.get()
            app = current if current is not None and current in apps else self
            return app.url_for(endpoint, **values)

        cast(dict[str, Any], templates.environment.globals).setdefault("url_for", url_for)

    def render_template(self, template_name: str, context: Mapping[str, Any] | None = None) -> str:
        token = _app_ctx.set(self)
        try:
            return self._configured_templates().render(template_name, context)
        finally:
            _app_ctx.reset(token)

    async def render_template_async(self, template_name: str, context: Mapping[str, Any] | None = None) -> str:
        """Render with templates configured via ``configure_templates(..., enable_async=True)``."""
        token = _app_ctx.set(self)
        try:
            return await self._configured_templates().render_async(template_name, context)
        finally:
            _app_ctx.reset(token)

    def _configured_templates(self) -> JinjaTemplates:
        if self.templates is None:
            raise RuntimeError("Templates are not configured. Call app.configure_templates(...) or pass templates=... first.")
        return self.templates

    def configure_static(
        self,
        directory: str | Path,
        *,
        url_path: str = "/static",
        cache_max_age: int = 3600,
    ) -> None:
        """Configure a static-file directory and register its public route.

        Parameters:
                directory (str | Path): The directory containing files to serve.
                url_path (str): The URL path prefix for the static files.
                cache_max_age (int): The maximum cache lifetime in seconds.
        """
        static_directory = resolve_static_directory(
            directory,
            url_path=url_path,
            cache_max_age=cache_max_age,
        )
        # A root mount ("/") would otherwise register "//<path:filename>", which never matches.
        self.add_route(
            f"{static_directory.url_path.rstrip('/')}/<path:filename>",
            self._build_static_endpoint(static_directory),
            methods=("GET",),
            name=f"static:{static_directory.url_path}",
            public=True,
        )

    def test_client(self) -> TestClient:
        """Create a test client for the application.

        Returns:
            TestClient: A client configured to send requests to this application.
        """
        from .testing import TestClient

        return TestClient(self)

    def resolve_outbound_url(self, url: str) -> SSRFResolvedURL:
        """Validate an outbound URL and return a pinned connection target.

        DNS resolution blocks the calling thread. Inside async handlers, use
        :meth:`aresolve_outbound_url` so resolution stays off the event loop.
        """

        return self.ssrf.resolve_url(url)

    async def aresolve_outbound_url(self, url: str) -> SSRFResolvedURL:
        """Validate an outbound URL without blocking the event loop.

        Resolution is bounded by ``SSRF_RESOLUTION_TIMEOUT_SECONDS`` and fails
        closed on timeout even when ``SSRF_ALLOW_UNRESOLVABLE_HOSTS`` is enabled.
        Connect to ``result.url`` and send
        ``result.host_header`` as the Host header; re-validate every redirect hop.
        """

        return await self.ssrf.aresolve_url(url)

    def _request_id_for_scope(self, scope: Scope) -> str:
        """
        Return a trusted incoming request ID or generate a new one for the scope.

        Parameters:
                scope (Scope): The ASGI scope containing optional request headers.

        Returns:
                str: The accepted request ID or a newly generated identifier.
        """
        if self.settings.TRUST_INCOMING_REQUEST_ID:
            for key, value in scope.get("headers", []):
                if key.lower() != b"x-request-id":
                    continue
                try:
                    candidate = value.decode("ascii")
                except UnicodeDecodeError:
                    break
                if _REQUEST_ID_RE.fullmatch(candidate):
                    return candidate
                break
        return uuid4().hex

    def _move_rate_limit_headers(self, req: Request, sent: Response | None) -> None:
        """Keep one client's rate limit off the object that the application returned, which it may return again."""
        returned, headers = req.scope.pop(_RATE_LIMIT_HEADERS, (sent, {}))
        if not self._after:
            if sent is not None:
                sent.headers.update(headers)
        elif returned is not sent:
            for name, value in headers.items():
                if returned.headers.get(name) == value:
                    del returned.headers[name]

    def _track_response(self, req: Request, response: Response) -> None:
        """Track response streams for cleanup and attached background work for metrics.

        Parameters:
                req (Request): The current request.
                response (Response): The response to track.
        """
        if self._metrics is not None and req.path != self.settings.METRICS_PATH and response.background is not None:
            tracked_background = req.scope.setdefault("flasgo.background_tasks", {})
            if response.background not in tracked_background:
                tracked_background[response.background] = response.background._observe(self._metrics)
        if not isinstance(response, StreamingResponse):
            return
        tracked = req.scope.setdefault("flasgo.streams", set())
        if id(response) not in tracked:
            tracked.add(id(response))
            dependencies = req.scope["flasgo.dependencies"]
            dependencies.request_stack.open().push_async_callback(response._aclose_after_response)

    async def _prepare_response(self, req: Request, response: Response, *, persist_session: bool = True) -> None:
        """Prepare an HTTP response with request, security, CORS, session, CSRF, and finalization metadata."""
        if isinstance(response, StreamingResponse) and response.receive is None:
            await self._bind_stream_receive(req, response)
        if persist_session and response.allow_public_cache:
            self._check_public_response(req, response)
        response.headers.setdefault("x-request-id", req.request_id)
        apply_security_headers(response, self.security)
        is_cors_preflight = req.scope.get("flasgo.cors_preflight") is True
        is_metrics_response = self._metrics is not None and req.path == self.settings.METRICS_PATH
        cors = req.scope.get("flasgo.cors")
        if isinstance(cors, CORSConfig) and not is_cors_preflight:
            _apply_cors_response_headers(req, response, cors)
        response.prepare()
        if (
            not response.allow_public_cache
            and not is_cors_preflight
            and not is_metrics_response
            and not req.scope.get("flasgo.storage_failed")
        ):
            session_token = (
                await self._persist_session(req, response)
                if persist_session
                else _single_cookie_value(req, self.security.session_cookie_name)
            )
            if self.security.csrf_enabled:
                ensure_csrf_cookie(req, response, self.security, session_token=session_token)
        response.prepare()

    def _check_public_response(self, req: Request, response: Response) -> None:
        """Handle a session change that a publicly cacheable response would drop, because it must not set cookies."""
        if any(req.scope.get(key) for key in ("flasgo.static_file", "flasgo.cors_preflight", "flasgo.storage_failed")):
            return  # Hooks often touch the session on every request, including those for static files.
        current = req.scope.get("session")
        if not isinstance(current, Session) or not current.modified:
            return
        if not current.data and req.cookie_values(self.security.session_cookie_name):
            # A logout must take effect, so this response is not public after all.
            response.allow_public_cache = False
            response.headers["cache-control"] = "no-store"
            return
        self._log_security_event(logging.WARNING, "session-change-dropped", req=req)

    async def _handle_metrics_request(self, req: Request) -> Response | None:
        """Authenticate a metrics scrape before collecting and encoding it in a worker thread."""
        if self._metrics is None or req.path != self.settings.METRICS_PATH:
            return None
        if req.method not in {"GET", "HEAD"}:
            return Response.text(
                "Method Not Allowed",
                status_code=405,
                headers={"allow": "GET, HEAD"},
            )
        if self._security_failure_is_limited(req):
            self._log_security_event(logging.WARNING, "metrics-auth-throttled", req=req)
            return _security_rate_limit_response()
        authorization_values = req.header_values("authorization")
        token = extract_bearer_token(authorization_values[0]) if len(authorization_values) == 1 else None
        expected = self.settings.METRICS_BEARER_TOKEN or ""
        try:
            token_bytes = token.encode("ascii") if token is not None else None
            expected_bytes = expected.encode("ascii")
        except UnicodeEncodeError:
            token_bytes = None
            expected_bytes = b""
        if token_bytes is None or not secrets.compare_digest(token_bytes, expected_bytes):
            self._log_security_event(logging.WARNING, "metrics-auth-failed", req=req)
            if self._register_security_failure(req):
                return _security_rate_limit_response()
            return Response.text(
                "Unauthorized",
                status_code=401,
                headers={"www-authenticate": "Bearer"},
            )
        body, content_type = await asyncio.to_thread(self._metrics.render, req.headers.get("accept"))
        return Response(
            body=body,
            headers={"vary": "accept"},
            content_type=content_type,
        )

    async def _handle_docs_request(self, req: Request) -> Response | None:
        if not self.settings.ENABLE_DOCS:
            return None

        docs_path = self.settings.DOCS_PATH
        openapi_path = self.settings.OPENAPI_PATH
        if req.path not in {docs_path, openapi_path}:
            return None
        if req.method not in {"GET", "HEAD"}:
            return Response.text(
                "Method Not Allowed. Use GET or HEAD for the documentation endpoints.",
                status_code=405,
                headers={"allow": "GET, HEAD"},
            )

        auth_response = await self._authorize_docs_request(req)
        if auth_response is not None:
            return auth_response

        if req.path == openapi_path:
            return Response.json(self.openapi_spec())

        # The browser resolves the spec URL against the public path, so it must include the ASGI mount prefix.
        return swagger_ui_response(openapi_path=_mount_prefix(req.scope) + openapi_path, title=self.settings.API_TITLE)

    async def _authorize_docs_request(self, req: Request) -> Response | None:
        """Apply configured documentation authentication, permissions, and failure throttling."""
        backend_name = self.settings.DOCS_AUTH_BACKEND
        if backend_name is None:
            return None
        auth = RouteAuth(backend_name.strip(), (IsAuthenticated(),))
        denial = await self._authorize_with(req, auth, set_user_ctx=True, events=_DOCS_AUTH_EVENTS)
        return None if denial is None else _auth_denial_response(denial)

    def openapi_spec(self) -> dict[str, Any]:
        """Return the cached OpenAPI document for the registered routes."""

        if self._openapi_cache is not None and not self._openapi_dirty:
            return self._openapi_cache
        spec = build_openapi_spec(
            routes=self._routes,
            route_auth=lambda route: self._auth_for(route.endpoint, public=route.public),
            rate_limited=lambda route: bool(self._rate_limits_for(route.endpoint)),
            auth_schemes=self._auth_backend_schemes,
            title=self.settings.API_TITLE,
            version=self.settings.API_VERSION,
            description=self.settings.API_DESCRIPTION,
            servers=self.settings.API_SERVERS,
            csrf_enabled=self.security.csrf_enabled,
            csrf_safe_methods=self.security.csrf_safe_methods,
        )
        self._openapi_cache = spec
        self._openapi_dirty = False
        return spec

    async def _dispatch(self, req: Request) -> Response:
        """
        Dispatch an HTTP request through security checks, middleware, routing, authorization, rate limiting, and response processing.

        Parameters:
                req (Request): The incoming HTTP request.

        Returns:
                Response: The response generated for the request.
        """
        if not self._host_header_allowed(req.scope):
            self._log_security_event(logging.WARNING, "host-check-failed", req=req)
            if self._register_request_check_failure(req):
                return _security_rate_limit_response()
            return Response.text(
                "Invalid Host header. Send a Host value in ALLOWED_HOSTS or update settings.ALLOWED_HOSTS.",
                status_code=400,
            )

        metrics_response = await self._handle_metrics_request(req)
        if metrics_response is not None:
            req.scope["route_template"] = self.settings.METRICS_PATH
            return metrics_response

        docs_response = await self._handle_docs_request(req)
        if docs_response is not None:
            req.scope["route_template"] = req.path
            return docs_response

        debug_css_response = Debug.handle_debug_css(req, self.settings.DEBUG)
        if debug_css_response is not None:
            return debug_css_response

        preflight = _parse_cors_preflight(req)
        if preflight is not None:
            if preflight.error is not None or preflight.method is None:
                if self._path_has_cors(req.path):
                    self._log_security_event(logging.WARNING, "cors-preflight-invalid", req=req)
                    req.scope["flasgo.cors_preflight"] = True
                    return _cors_preflight_denied_response(status_code=400)
            else:
                match, _ = self._match_route(req.path, preflight.method)
                if match is not None and match.cors is not None:
                    req.scope["route_template"] = match.route_path
                    req.scope["flasgo.cors"] = match.cors
                    req.scope["flasgo.cors_preflight"] = True
                    response = _build_cors_preflight_response(match.cors, preflight)
                    if response.status_code >= 400:
                        self._log_security_event(logging.WARNING, "cors-preflight-denied", req=req)
                    return response
                if self._path_has_cors(req.path):
                    self._log_security_event(logging.WARNING, "cors-preflight-denied", req=req)
                    req.scope["flasgo.cors_preflight"] = True
                    return _cors_preflight_denied_response()

        route_match: tuple[MatchResult | None, set[str]] | None = None
        route_match_target: tuple[str, str] | None = None
        if self._has_cors_routes:
            route_match_target = (req.path, req.method)
            route_match = self._match_route(*route_match_target)
            cors_match = route_match[0]
            if cors_match is not None and cors_match.cors is not None:
                req.scope["route_template"] = cors_match.route_path
                req.scope["flasgo.cors"] = cors_match.cors

        if self.security.csrf_enabled and (failed_check := csrf_failure(req, self.security)) is not None:
            self._log_security_event(logging.WARNING, "csrf-check-failed", req=req, outcome=failed_check)
            if self._register_request_check_failure(req):
                return _security_rate_limit_response()
            return Response.text(
                "CSRF validation failed. Send matching CSRF cookie and header values plus a trusted Origin/Referer.",
                status_code=403,
            )

        for fn in self._before:
            value = await request_thread(req).call(fn, req)
            if value is not None:
                response = to_response(value)
                return await self._run_after_middleware(req, response)

        # Reuse the CORS-phase match unless before-middleware rewrote the route target.
        if route_match is None or route_match_target != (req.path, req.method):
            route_match = self._match_route(req.path, req.method)
        match, allowed_methods = route_match
        if match is None and allowed_methods:
            route_template = self._otel_route_template(req.path)
            if route_template is not None:
                req.scope["route_template"] = route_template
            not_allowed = Response.text(
                f"Method Not Allowed. Use one of: {', '.join(sorted(allowed_methods))}.",
                status_code=405,
                headers={"allow": ", ".join(sorted(allowed_methods))},
            )
            return await self._run_after_middleware(req, not_allowed)
        if match is None:
            not_found = Response.text(
                f"No route matches {req.path!r}. Check the URL or register a handler for this path.",
                status_code=404,
            )
            return await self._run_after_middleware(req, not_found)

        req.scope["route_template"] = match.route_path
        req.scope["flasgo.route_id"] = match.route_id
        if match.cors is not None:
            req.scope["flasgo.cors"] = match.cors
        else:
            req.scope.pop("flasgo.cors", None)
        route_auth = self._auth_for(match.endpoint, public=match.public)
        rate_phase = "pre_auth" if route_auth is not None else "all"
        rate_limit_result = await self._check_rate_limits(req, match.endpoint, phase=rate_phase)
        if isinstance(rate_limit_result, Response):
            return await self._run_after_middleware(req, rate_limit_result)

        auth_response = await self._authorize_request(req, match.endpoint, public=match.public)
        if auth_response is not None:
            return await self._run_after_middleware(req, auth_response)

        if route_auth is not None:
            authenticated_rate_limit = await self._check_rate_limits(req, match.endpoint, phase="post_auth")
            if isinstance(authenticated_rate_limit, Response):
                return await self._run_after_middleware(req, authenticated_rate_limit)
            # Advertise whichever phase's quota is closest to exhaustion, not simply the last one checked.
            rate_limit_result = _most_restrictive([item for item in (rate_limit_result, authenticated_rate_limit) if item is not None])

        raw_response = await self._call_endpoint(req, match)
        if isinstance(raw_response, Response):
            self._track_response(req, raw_response)
        response = (
            contract_response(raw_response, match.response_model, req) if match.response_model is not None else to_response(raw_response)
        )
        if rate_limit_result is not None:
            headers = rate_limit_success_headers(rate_limit_result)
            req.scope[_RATE_LIMIT_HEADERS] = response, headers
            if self._after:  # Hooks may read and change them.
                response.headers.update(headers)
        return await self._run_after_middleware(req, response)

    def _rate_limits_for(self, endpoint: Endpoint | WebSocketEndpoint) -> tuple[RateLimitRule, ...]:
        return endpoint_rate_limits(endpoint, self._served.outer_rules(endpoint))

    def _shared_scopes(self) -> dict[str, SharedScope]:
        """Return what each shared rate-limit scope must remember, over all routes."""
        if self._rate_limit_scopes is None:
            scopes: dict[str, SharedScope] = {}
            for route in (*self._routes, *self._websocket_routes):
                for rule in self._rate_limits_for(route.endpoint):
                    if rule.scope is not None:
                        scopes[rule.scope] = SharedScope.of(rule).merge(scopes.get(rule.scope))
            self._rate_limit_scopes = scopes
        return self._rate_limit_scopes

    async def _check_rate_limits(
        self,
        req: Request,
        endpoint: Endpoint | WebSocketEndpoint,
        *,
        phase: str = "all",
    ) -> RateLimitDecision | Response | None:
        """
        Check the applicable rate limits for a request endpoint.

        Parameters:
            phase (str): Rate-limit phase to evaluate: ``"all"``, ``"pre_auth"``, or
                ``"post_auth"``.

        Returns:
            RateLimitDecision | Response | None: The most restrictive allowing decision, a denial
                response when a limit is exceeded, or ``None`` when no rule applies in this phase.
        """
        indexed_rules = [
            (index, rule)
            for index, rule in enumerate(self._rate_limits_for(endpoint))
            if phase == "all" or (phase == "pre_auth" and rule.key_func is None) or (phase == "post_auth" and rule.key_func is not None)
        ]
        if not indexed_rules:
            return None

        # Check all rules atomically using batch method
        stable_id = str(req.scope.get("flasgo.route_id", req.scope.get("route_template", req.path)))
        protocol = "websocket" if req.scope.get("flasgo.websocket_upgrade") else "http"
        rules_with_ids = [
            (
                rule,
                f"{id(endpoint)}:{index}" if isinstance(self._rate_limiter, RateLimiter) else f"{protocol}:{stable_id}:{index}",
            )
            for index, rule in indexed_rules
        ]
        req.scope[SHARED_SCOPES_KEY] = self._shared_scopes()
        with self._backend_operation(req, "rate_limit", "check_batch"):
            decisions = await self._rate_limiter.check_batch(rules_with_ids, req)

        # Process decisions
        allowed_decisions = []
        for decision in decisions:
            if not decision.allowed:
                self._log_security_event(logging.WARNING, "rate-limit-exceeded", req=req)
                return build_rate_limit_response(decision)
            allowed_decisions.append(decision)

        return _most_restrictive(allowed_decisions)

    async def _run_after_middleware(self, req: Request, response: Response) -> Response:
        """
        Apply registered after-request middleware to a response.

        Parameters:
                req (Request): The request associated with the response.
                response (Response): The initial response to process.

        Returns:
                Response: The response produced by the after-request middleware chain.
        """
        current = response
        self._track_response(req, current)
        for fn in self._after:
            result = await request_thread(req).call(fn, req, current)
            if result is not None:  # A hook that returns nothing keeps the response, including any changes it made.
                current = to_response(result)
            self._track_response(req, current)
        return current

    async def _call_endpoint(self, req: Request, match: MatchResult) -> ResponseValue:
        """
        Invoke the matched endpoint with resolved request arguments.

        Parameters:
                req (Request): The current request.
                match (MatchResult): The matched route and endpoint information.

        Returns:
                ResponseValue: The endpoint's response value.
        """
        arguments = await resolve_endpoint_arguments(match.endpoint_plan, req, match.params)
        return await request_thread(req).call(match.endpoint, **arguments)

    def _build_static_endpoint(self, directory: StaticDirectory) -> Endpoint:
        async def endpoint(*, request: Request, filename: str) -> Response:
            request.scope["flasgo.static_file"] = True
            return await build_static_response(directory, filename, request=request)

        return endpoint

    def _match_route(self, path: str, method: str) -> tuple[MatchResult | None, set[str]]:
        allowed_methods: set[str] = set()
        upper_method = method.upper()
        for route in self._routes:
            if not path.startswith(route.literal_prefix):
                continue
            if upper_method in route.methods:
                result = route.match(path, method)
                if result is not None:
                    # Allowed methods only matter for the 405 response when nothing matched.
                    return result, set()
            # A method-matching route that failed above cannot match the path, so skip re-matching it.
            elif route.path_matches(path):
                allowed_methods.update(route.methods)
        return None, allowed_methods

    def _path_has_cors(self, path: str) -> bool:
        return any(route.cors is not None and path.startswith(route.literal_prefix) and route.path_matches(path) for route in self._routes)

    def _otel_route_template(self, path: str) -> str | None:
        """
        Finds the route template matching a request path for telemetry.

        Parameters:
                path (str): The request path to match.

        Returns:
                str | None: The matching route template, or `None` when no route matches.
        """
        fallback: str | None = None
        for route in self._routes:
            if path.startswith(route.literal_prefix) and route.path_matches(path):
                if route.raw_path in self.settings.OTEL_EXCLUDED_PATHS:
                    return route.raw_path
                fallback = fallback or route.raw_path
        return fallback

    async def _handle_error(self, req: Request, exc: Exception) -> Response:
        """
        Map an exception to an appropriate HTTP response.

        Parameters:
            req (Request): The request associated with the exception.
            exc (Exception): The exception to handle.

        Returns:
            Response: The HTTP response representing the exception.
        """
        self._observe_rejection_exception(req, exc)
        if isinstance(exc, StoreUnavailable):
            req.scope["flasgo.storage_failed"] = True
            self._log_security_event(logging.ERROR, "shared-storage-unavailable", req=req, exc=exc)
            release_traceback(exc)
            return Response.text("Service Unavailable", status_code=503)
        handler = self._find_error_handler(exc)
        if handler is not None:
            try:
                answer = await request_thread(req).call_error_handler(handler, req, exc)
                response = self._http_exception_response(req, answer) if isinstance(answer, HTTPException) else to_response(answer)
                req.scope["flasgo.error_handler_succeeded"] = True
                return response
            except Exception as handler_error:
                # A failing error handler must never escape the app: fall back to the
                # built-in responses so security headers and safe bodies still apply.
                self._log_security_event(logging.ERROR, "error-handler-failed", req=req, exc=handler_error)
                if handler_error is not exc:  # That one may be logged again below.
                    release_traceback(handler_error, chain=False)

        if isinstance(exc, RequestValidationError):
            return Response.json(
                {
                    "error": "validation_error",
                    "detail": "Request validation failed.",
                    "errors": [issue.as_dict() for issue in exc.issues],
                },
                status_code=422,
            )
        if isinstance(exc, HTTPException):
            return self._http_exception_response(req, exc)

        self._log_security_event(logging.ERROR, "unhandled-exception", req=req, exc=exc)
        debug_response = Debug.render_template_debug_error(req, exc, self.settings.DEBUG)
        release_traceback(exc)
        if debug_response is not None:
            return debug_response

        return Response.text(
            "Internal Server Error. Check the application logs for the original failure.",
            status_code=500,
        )

    def _http_exception_response(self, req: Request, exc: HTTPException) -> Response:
        if not _is_final_status(exc.status_code):
            self._log_security_event(logging.ERROR, "invalid-http-exception-status", req=req)
            return Response.text("Internal Server Error. Check the application logs for the original failure.", status_code=500)
        response = _http_exception_response(exc.status_code, exc.detail)
        response.headers.update({key.lower(): value for key, value in exc.headers.items()})
        return response

    def _find_error_handler(self, exc: Exception) -> ErrorHandler | None:
        """Find the registered error handler for an exception.

        Parameters:
                exc (Exception): The exception whose handler should be found.

        Returns:
                ErrorHandler | None: The matching error handler, or `None` if no handler is registered.
        """
        for klass in type(exc).__mro__:
            handler = self._error_handlers.get(klass)
            if handler is not None:
                return handler
        return None

    async def _load_session(self, req: Request) -> Session:
        """
        Load the session associated with a request.

        An empty session is returned when no session cookie is present, the cookie is invalid, or the request host is disallowed.
        Server-side sessions are loaded through the configured session backend; otherwise, the signed session cookie is used.

        Returns:
                Session: The request's session data.
        """
        tokens = req.cookie_values(self.security.session_cookie_name)
        token = tokens[0] if len(tokens) == 1 else None
        if self._session_backend is not None:
            if not self._host_header_allowed(req.scope):
                return Session({})
            with self._backend_operation(req, "session", "load"):
                return await self._session_backend.load(token)
        if not token:
            return Session({})
        data = self._session_signer.loads(token, max_age=self.security.session_cookie_max_age)
        return Session(data or {})

    async def _persist_session(self, req: Request, response: Response) -> str | None:
        """
        Persist the modified session and update the response session cookie.

        Parameters:
                req (Request): Request containing the session and existing session cookie.
                response (Response): Response to receive the updated or cleared session cookie.

        Returns:
                str | None: The session token, an empty string when the session is cleared, or the existing cookie value when no
                persistence is needed.
        """
        current = req.scope.get("session")
        if not isinstance(current, Session) or not current.modified:
            return _single_cookie_value(req, self.security.session_cookie_name)
        if self._session_backend is not None:
            with self._backend_operation(req, "session", "save"):
                token = await self._session_backend.save(current, max_age=self.security.session_cookie_max_age) or ""
        else:
            token = self._session_signer.dumps(current.data) if current.data else ""
        if len(self.security.session_cookie_name) + len(token) > _MAX_BROWSER_COOKIE_BYTES:
            self._log_security_event(logging.WARNING, "session-cookie-too-large", req=req)
        # An empty token clears the cookie (Max-Age=0).
        response.set_cookie(
            self.security.session_cookie_name,
            token,
            max_age=self.security.session_cookie_max_age if token else 0,
            secure=self.security.session_cookie_secure,
            http_only=self.security.session_cookie_http_only,
            same_site=self.security.session_cookie_same_site,
        )
        return token

    async def _authorize(
        self,
        req: Request,
        endpoint: Endpoint | WebSocketEndpoint,
        *,
        set_user_ctx: bool,
        public: bool = False,
    ) -> _AuthDenial | None:
        """Shared authorization core; returns None on success or a transport-agnostic denial."""

        auth = self._auth_for(endpoint, public=public)
        if auth is None:
            return None
        return await self._authorize_with(req, auth, set_user_ctx=set_user_ctx, events=_ROUTE_AUTH_EVENTS)

    async def _authorize_with(
        self,
        req: Request,
        auth: RouteAuth,
        *,
        set_user_ctx: bool,
        events: _AuthEvents,
    ) -> _AuthDenial | None:
        """Authenticate with ``auth.backend`` and check its permissions, logging under ``events``' names."""
        anonymous = User.anonymous()
        backend = self._auth_backends.get(auth.backend)
        if backend is None:
            self._log_security_event(logging.ERROR, events.backend_missing, req=req)
            return _AuthDenial("backend-missing", anonymous, backend_name=auth.backend)
        async with self._credential_throttle(req).attempt(req.client_ip):
            if self._security_failure_is_limited(req):
                self._log_security_event(logging.WARNING, "security-failure-rate-limit-exceeded", req=req)
                return _AuthDenial("rate-limited", anonymous)
            return await self._authenticate(req, auth, backend, set_user_ctx=set_user_ctx, events=events)

    async def _authenticate(
        self,
        req: Request,
        auth: RouteAuth,
        backend: AuthBackend,
        *,
        set_user_ctx: bool,
        events: _AuthEvents,
    ) -> _AuthDenial | None:
        """Run the backend and permission checks, recording a denial as a security failure."""
        anonymous = User.anonymous()
        try:
            with self._backend_operation(req, "authentication", "authenticate"):
                authenticated: AuthIdentity = await request_thread(req).call(backend, req)
        except Exception as exc:
            self._log_security_event(logging.ERROR, events.backend_error, req=req, exc=exc)
            # An outage says nothing about the credentials, and counting it would lock out valid clients afterwards.
            limited = not self._is_outage_for(req, exc) and self._register_security_failure(req)
            release_traceback(exc)
            if limited:
                return _AuthDenial("rate-limited", anonymous)
            return _AuthDenial("backend-error", anonymous)

        auth_result = _normalize_auth_identity(authenticated)
        resolved_user = auth_result.user or User.anonymous()
        req.scope["user"] = resolved_user
        if set_user_ctx:
            _user_ctx.set(resolved_user)

        if not resolved_user.is_authenticated or not self._is_from_elsewhere(req):
            return await self._check_permissions(req, auth, auth_result, events)
        scope = f" {resolved_user.id!r} {req.scope.get('route_template', req.path)}"
        async with self._denied_user_throttle.attempt(req.client_ip, scope):
            if self._denied_user_throttle.is_limited(req.client_ip, scope):
                self._observe_rejection(req, "security_rate_limit")
                self._log_security_event(logging.WARNING, "security-failure-rate-limit-exceeded", req=req)
                return _AuthDenial("rate-limited", resolved_user)
            return await self._check_permissions(req, auth, auth_result, events, denied_scope=scope)

    async def _check_permissions(
        self,
        req: Request,
        auth: RouteAuth,
        auth_result: AuthResult,
        events: _AuthEvents,
        *,
        denied_scope: str | None = None,
    ) -> _AuthDenial | None:
        """Check the permissions of ``auth``. ``denied_scope`` counts a denial against this user and route only."""
        resolved_user = req.scope["user"]
        for permission in auth.permissions:
            allowed = await self._evaluate_permission(permission, req, resolved_user)
            if not allowed:
                self._log_security_event(logging.WARNING, events.denied, req=req)
                # An outage must not lock out users that the backend has authenticated. A client without a valid
                # credential is counted anyway: it can cause a timeout itself, for example by withholding its request body.
                excused = allowed is None and resolved_user.is_authenticated
                if not excused and self._register_security_failure(req, denied_scope=denied_scope):
                    return _AuthDenial("rate-limited", resolved_user)
                return _AuthDenial("permission-denied", resolved_user, challenge=auth_result.challenge)
        return None

    async def _authorize_request(self, req: Request, endpoint: Endpoint, *, public: bool = False) -> Response | None:
        denial = await self._authorize(req, endpoint, set_user_ctx=True, public=public)
        return None if denial is None else _auth_denial_response(denial)

    @staticmethod
    def _is_outage_for(req: Request, exc: BaseException) -> bool:
        """Return whether an error is an outage that the client cannot have caused, by withholding its body."""
        body = req.scope.get(_BODY)
        return _is_outage(exc) and not (isinstance(body, BodyReceive) and body.unfinished)

    def _credential_throttle(self, req: Request) -> SecurityFailureThrottle:
        """Return the throttle that both counts and limits this request's authentication failures."""
        if not self._is_from_elsewhere(req):
            return self._security_throttle
        if not self._may_carry_credential(req):
            return self._anonymous_throttle
        return self._same_site_throttle if req.headers.get("sec-fetch-site") == "same-site" else self._cross_site_throttle

    @staticmethod
    def _is_from_elsewhere(req: Request) -> bool:
        """Return whether the browser says that a page of another origin caused this request, and the app does not trust it.

        No browser lets a page choose its ``Origin``, so the front ends that the application lists count like its own pages.
        """
        if req.headers.get("sec-fetch-site") not in {"cross-site", "same-site"} or req.scope.get("flasgo.trusted_origin"):
            return False
        cors = req.scope.get("flasgo.cors")
        return not isinstance(cors, CORSConfig) or req.headers.get("origin") not in cors.allow_origins

    def _may_carry_credential(self, req: Request) -> bool:
        """Return whether a request from elsewhere has something that could identify a user.

        Browsers leave ``SameSite`` cookies out of requests that another site's page makes, but not when the visitor
        follows a link, or if the page is on another subdomain. A backend may use a cookie of its own, so any cookie counts
        then, except the CSRF cookie, which every visitor gets. Metrics accept no cookie at all.
        """
        if "authorization" in req.headers:
            return True
        if "cookie" not in req.headers or req.path == self.settings.METRICS_PATH:
            return False
        if req.cookie_values(self.security.session_cookie_name):
            return True
        if req.headers.get("sec-fetch-site") == "cross-site" and req.headers.get("sec-fetch-dest") != "document":
            return False
        return any(name != self.security.csrf_cookie_name for name in req.cookies)

    def _register_security_failure(self, req: Request, *, denied_scope: str | None = None) -> bool:
        """Register a security failure and observe any resulting throttle decision."""
        if denied_scope is not None:
            limited = self._denied_user_throttle.register(req.client_ip, denied_scope)
        else:
            limited = self._credential_throttle(req).register(req.client_ip)
        if limited:
            self._observe_rejection(req, "security_rate_limit")
            return True
        return False

    def _register_request_check_failure(self, req: Request) -> bool:
        """Register a Host/CSRF failure in its own bucket, which never gates authentication."""
        if self._request_check_throttle.register(req.client_ip):
            self._observe_rejection(req, "security_rate_limit")
            return True
        return False

    def _security_failure_is_limited(self, req: Request) -> bool:
        """Check existing failure state and observe a throttle decision without incrementing failures."""
        if self._credential_throttle(req).is_limited(req.client_ip):
            self._observe_rejection(req, "security_rate_limit")
            return True
        return False

    def _log_security_event(
        self,
        level: int,
        event: str,
        *,
        req: Request,
        exc: BaseException | None = None,
        outcome: str | None = None,
    ) -> None:
        """Record bounded security metrics independently of whether event logging is enabled."""
        if self._metrics is not None:
            if event in {"metrics-auth-failed", "metrics-auth-throttled"}:
                reason = "throttled" if event == "metrics-auth-throttled" else "invalid_credentials"
                self._metrics.metrics_auth_failures.labels(reason=reason).inc()
            elif event in _INTERNAL_ERROR_EVENTS:
                phase, reason = _INTERNAL_ERROR_EVENTS[event]
                self._metrics.internal_errors.labels(phase=phase, reason=reason).inc()
            elif event == "permission-denied":
                current = req.scope.get("user")
                reason = "permission" if isinstance(current, User) and current.is_authenticated else "authentication"
                self._observe_rejection(req, reason)
            elif event in _REJECTION_EVENTS:
                reason = _REJECTION_EVENTS[event]
                if event == "rate-limit-exceeded" and req.scope.get("flasgo.rate_limit_capacity"):
                    reason = "capacity"
                self._observe_rejection(req, reason)
        if not self.security.log_security_events:
            return
        log_event(
            self._logger,
            level,
            event,
            exc_info=exc,
            request_id=req.request_id,
            method=req.method,
            route=self._route_label(req),
            client=req.client_ip,
            outcome=outcome,
        )

    def _route_label(self, req: Request) -> str:
        """Return a request's route for logs. The path itself may contain a secret, such as a password reset token."""
        known = req.scope.get("route_template")
        if known is not None:
            return str(known)
        if req.path in {self.settings.DOCS_PATH, self.settings.OPENAPI_PATH, self.settings.METRICS_PATH}:
            return req.path
        return self._otel_route_template(req.path) or "<unmatched>"

    def _observe_rejection(self, req: Request, reason: str) -> None:
        """Count each rejection reason once per HTTP request, excluding scrapes and WebSocket upgrades."""
        if self._metrics is None or req.path == self.settings.METRICS_PATH or req.scope.get("flasgo.websocket_upgrade"):
            return
        observed = req.scope.setdefault("flasgo.metric_rejections", set())
        if reason not in observed:
            observed.add(reason)
            self._metrics.http_rejections.labels(route=str(req.scope.get("route_template", "<unmatched>")), reason=reason).inc()

    def _observe_rejection_exception(self, req: Request, exc: Exception) -> None:
        """Classify known framework exceptions without exporting their messages or request data."""
        if isinstance(exc, _RequestRejection):
            self._observe_rejection(req, exc.reason)
        elif isinstance(exc, RequestValidationError):
            self._observe_rejection(req, "validation")
        elif isinstance(exc, _StoreCapacityExceeded):
            self._observe_rejection(req, "capacity")

    async def _evaluate_permission(
        self,
        permission: PermissionLike,
        req: Request,
        current_user: User,
    ) -> bool | None:
        """Return whether a permission allows the user, or ``None`` if a service that the check needs is unreachable."""
        try:
            if type(permission) in _BUILTIN_PERMISSIONS:
                # These only compare values already in memory, so a worker thread would add cost for no benefit.
                return bool(cast(Permission, permission).has_permission(req, current_user))
            check = permission.has_permission if isinstance(permission, Permission) else permission
            answer = await request_thread(req).call(check, req, current_user)
            if returned_status(answer) is not None or isinstance(answer, BaseException):
                # Meant as a refusal, but every object like this is true.
                name = getattr(permission, "__qualname__", type(permission).__qualname__)
                raise TypeError(f"The permission {name!r} returned {type(answer).__name__!r}. Return False, or raise HTTPException.")
            return bool(answer)
        except Exception as exc:
            self._log_security_event(logging.ERROR, "permission-check-error", req=req, exc=exc)
            allowed = None if self._is_outage_for(req, exc) else False
            release_traceback(exc)
            return allowed


# Browsers ignore longer cookies without an error, so changes to the session would be lost.
_MAX_BROWSER_COOKIE_BYTES = 4_096
_RATE_LIMIT_HEADERS = "flasgo.rate_limit_headers"
_BRACE_PARAMETER_RE = re.compile(r"\{[A-Za-z_]\w*(:\w+)?\}")


def _check_permission(permission: PermissionLike) -> None:
    """Reject a permission that can never run, such as the endpoint itself when ``@app.authorize`` lacks its parentheses."""
    check = permission.has_permission if isinstance(permission, Permission) else permission
    if is_served(permission):
        name = getattr(permission, "__name__", type(permission).__name__)
        raise TypeError(f"{name!r} is an endpoint, not a permission. Write @app.authorize() with parentheses.")
    if inspect.isclass(check) or inspect.isclass(permission) or not callable(check):
        raise TypeError(f"Permissions must be instances or functions, not {permission!r}. Create one, as in IsAuthenticated().")
    reject_dependencies(check, "permission")
    try:
        signature = inspect.signature(check, follow_wrapped=False, annotation_format=Format.FORWARDREF)
        if any(item.kind in {item.VAR_POSITIONAL, item.VAR_KEYWORD} for item in signature.parameters.values()):
            # A decorator that forwards everything would hide that the function inside is an endpoint.
            signature = inspect.signature(check, annotation_format=Format.FORWARDREF)
        signature.bind(None, None)
    except ValueError:  # Some built-in callables have no signature.
        return
    except TypeError as exc:
        name = getattr(permission, "__name__", type(permission).__name__)
        raise TypeError(
            f"The permission {name!r} must accept (request, user). If it is an endpoint, write @app.authorize() with parentheses."
        ) from exc


def _normalize_auth_identity(identity: AuthIdentity) -> AuthResult:
    if isinstance(identity, AuthResult):
        return identity
    if isinstance(identity, User):
        return AuthResult(user=identity, challenge=None)
    return AuthResult(user=None, challenge=None)


def _single_cookie_value(req: Request, name: str) -> str | None:
    """Return one unambiguous wire-level cookie value."""
    values = req.cookie_values(name)
    return values[0] if len(values) == 1 else None


def _was_emptied(current: Session, before: Session | None) -> bool:
    return before is not None and bool(before.data) and current.modified and not current.data


def _copy_session(current: Session) -> Session:
    """Copy loaded session state so failed dispatch can roll back before error handling."""
    data = current.data
    return Session(
        # Most requests carry no session data, and deepcopy is costly even for an empty dictionary.
        copy.deepcopy(data) if data or type(data) is not dict else {},
        modified=current.modified,
        _session_id=current._session_id,
        _stored=current._stored,
        _rotate=current._rotate,
    )


def _mount_prefix(scope: Scope) -> str:
    """Return the percent-encoded ASGI ``root_path`` to prepend to generated URLs, or ``""`` when unmounted."""
    root = str(scope.get("root_path", "")).rstrip("/")
    return build_url(root, {}) if root else ""


def _strip_root_path(scope: Scope) -> None:
    """Make ``path`` relative to the mount point; ASGI servers include ``root_path`` in it.

    URL generation adds ``root_path`` back, and a path outside the mount (older servers
    that already strip it) is left unchanged.
    """
    root_path = str(scope.get("root_path", "")).rstrip("/")
    path = str(scope.get("path", "/"))
    if root_path and (path == root_path or path.startswith(f"{root_path}/")):
        scope["path"] = path[len(root_path) :] or "/"


def _request_head_size(scope: Scope) -> int:
    """Return a conservative byte count for an ASGI HTTP request head."""

    method = str(scope.get("method", "GET")).encode("ascii", "replace")
    raw_path = scope.get("raw_path")
    path = raw_path if isinstance(raw_path, bytes) else str(scope.get("path", "/")).encode("utf-8")
    query = scope.get("query_string", b"")
    query_bytes = query if isinstance(query, bytes) else b""
    target_size = len(path) + (1 + len(query_bytes) if query_bytes else 0)
    version = str(scope.get("http_version", "1.1")).encode("ascii", "replace")
    size = len(method) + 1 + target_size + len(b" HTTP/") + len(version) + len(b"\r\n")
    for name, value in scope.get("headers", []):
        if not isinstance(name, bytes) or not isinstance(value, bytes):
            continue
        size += len(name) + len(b": ") + len(value) + len(b"\r\n")
    return size + len(b"\r\n")


def _is_final_status(status_code: object) -> bool:
    """Return whether ``status_code`` can be the status of a final HTTP response."""
    return isinstance(status_code, int) and not isinstance(status_code, bool) and 200 <= status_code <= 599


def _denies_handshake(exc: Exception) -> TypeIs[HTTPException]:
    return isinstance(exc, HTTPException) and _is_final_status(exc.status_code) and exc.status_code >= 400


def _http_exception_response(status_code: int, detail: str) -> Response:
    """Build the plain-text response for an HTTP error status, leaving 204 and 304 responses bodiless."""
    if not status_allows_body(status_code):
        return Response(b"", status_code=status_code)
    return Response.text(detail or _status_text(status_code), status_code=status_code)


def _status_text(status_code: int) -> str:
    try:
        return HTTPStatus(status_code).phrase
    except ValueError:
        return str(status_code)


def _security_rate_limit_response() -> Response:
    return Response.text(
        "Too many failed security checks from this client. Wait a moment before retrying.",
        status_code=429,
    )


def _auth_denial_response(denial: _AuthDenial) -> Response:
    """Build the HTTP response for a failed authorization check (routes and documentation alike)."""
    if denial.reason == "rate-limited":
        return _security_rate_limit_response()
    if denial.reason == "backend-missing":
        return Response.text(
            f"Authentication backend {denial.backend_name!r} is not configured. Register it with app.register_auth_backend(...).",
            status_code=500,
        )
    if denial.reason == "backend-error":
        # A failing backend is a server fault; a 401 would invite clients to retry credentials that may be valid.
        return Response.text("Internal Server Error", status_code=500)
    return _permission_denied_response(denial.user, challenge=denial.challenge)


def _most_restrictive(decisions: Sequence[RateLimitDecision]) -> RateLimitDecision | None:
    """Pick the allowing decision with the fewest remaining requests (then the longest wait) for response headers."""
    if not decisions:
        return None
    return min(decisions, key=lambda decision: (decision.remaining, -decision.reset_after))


def _websocket_rate_limit_headers(response: Response) -> dict[str, str]:
    return {
        name: value for name, value in response.headers.items() if name == "retry-after" or name.startswith(("ratelimit-", "x-ratelimit-"))
    }


def _permission_denied_response(user: User, *, challenge: str | None) -> Response:
    if not user.is_authenticated:
        headers = {"www-authenticate": challenge} if challenge else {}
        return Response.text(
            "Authentication required. Provide valid credentials and retry.",
            status_code=401,
            headers=headers,
        )
    return Response.text(
        "Forbidden. The authenticated user does not have permission to access this route.",
        status_code=403,
    )
