import inspect
import re
import warnings
from collections.abc import Iterable, Iterator, Sequence
from dataclasses import dataclass
from functools import wraps
from typing import TYPE_CHECKING, Any, Literal, override

from ._callables import ServedCallables, reject_unapplied_decorator
from ._threads import call_returns_immediately
from .auth import PermissionLike
from .cors import CORSConfig
from .params import Depends
from .ratelimit import RateLimitRule, endpoint_rate_limits, set_endpoint_rate_limits
from .registration import RouteDecorators, route_methods
from .routing import Endpoint, _validate_route
from .routing import build_url as build_url  # re-exported for backward compatibility

if TYPE_CHECKING:
    from .app import Flasgo


@dataclass(frozen=True, slots=True)
class _Registration:
    path: str
    endpoint: Endpoint
    methods: tuple[str, ...]
    name: str
    cors: CORSConfig | Literal[False] | None
    public: bool
    response_model: object
    dependencies: tuple[Depends, ...]


class Blueprint(RouteDecorators):
    """Reusable HTTP routes with additive permissions and dependencies.

    Registration snapshots the blueprint. Register public routes separately from
    protected groups; a child cannot remove its parent's permissions.
    """

    def __init__(
        self,
        name: str,
        *,
        url_prefix: str = "",
        permissions: Sequence[PermissionLike] = (),
        backend: str | None = None,
        dependencies: Sequence[Depends] = (),
        rate_limits: Sequence[RateLimitRule] = (),
        cors: CORSConfig | Literal[False] | None = None,
    ) -> None:
        """
        Initialize a reusable group of HTTP routes with shared configuration.

        Parameters:
                name (str): A valid Python identifier used to name the blueprint.
                url_prefix (str): A literal path prefix applied to the blueprint's routes.
                permissions (Sequence[PermissionLike]): Permissions inherited by routes in the blueprint.
                backend (str | None): Authentication backend for the permissions, or `None` for `"default"`. If it is given, every
                    route needs a permission or `public=True`, because a backend alone protects nothing.
                dependencies (Sequence[Depends]): Dependencies inherited by routes in the blueprint.
                rate_limits (Sequence[RateLimitRule]): Rate-limit rules inherited by routes in the blueprint.
                cors (CORSConfig | Literal[False] | None): CORS configuration inherited by routes, or `False` to disable inherited
                    CORS.
        """
        if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", name):
            raise ValueError("Blueprint names must be Python identifiers without dots.")
        if url_prefix:
            _validate_route(url_prefix, None)
            if url_prefix.endswith("/") or "<" in url_prefix or "?" in url_prefix or "#" in url_prefix:
                raise ValueError("Blueprint prefixes must be literal paths without a trailing slash, query or fragment.")
        if backend is not None and not backend.strip():
            raise ValueError("Blueprint backend must not be empty.")
        if cors is not None and cors is not False and not isinstance(cors, CORSConfig):
            raise TypeError("Blueprint cors must be a CORSConfig, False, or None.")
        # An iterator can be read only once, so checking it first would leave nothing to use.
        dependencies, rate_limits = tuple(dependencies), tuple(rate_limits)
        if not all(isinstance(item, Depends) for item in dependencies):
            raise TypeError("Blueprint dependencies must be Depends instances.")
        if not all(isinstance(item, RateLimitRule) for item in rate_limits):
            raise TypeError("Blueprint rate_limits must be RateLimitRule instances.")
        self.name = name
        self.url_prefix = url_prefix
        self.permissions = tuple(permissions)
        self.backend = "default" if backend is None else backend.strip()
        self._names_backend = backend is not None
        self.dependencies = dependencies
        self.rate_limits = rate_limits
        self.cors: CORSConfig | Literal[False] | None = cors
        self._registrations: list[_Registration | Blueprint] = []
        self._served = ServedCallables()
        self._registered = False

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
        Register an endpoint route with the blueprint.

        Parameters:
            path (str): The route path.
            endpoint (Endpoint): The callable that handles the route.
            methods (Iterable[str]): HTTP methods accepted by the route.
            name (str | None): The route name; required when the endpoint has no name.
            cors (CORSConfig | Literal[False] | None): Route-specific CORS configuration.
            public (bool): Whether the route is publicly accessible.
            response_model (object): The model used to describe or validate responses.
            dependencies (Sequence[Depends]): Dependencies applied to the route.
        """
        reject_unapplied_decorator(endpoint)
        method_names = route_methods(methods)
        if path or not self.url_prefix:  # An empty path serves the prefix itself.
            _validate_route(path, name)
        if self._registered:
            warnings.warn(
                f"Blueprint {self.name!r} is already registered. Applications that registered it do not serve {path!r}.",
                RuntimeWarning,
                stacklevel=2,
            )
        endpoint_name = name or getattr(endpoint, "__name__", "")
        if not endpoint_name:
            raise ValueError("Blueprint callable objects require an explicit route name.")
        self._registrations.append(
            _Registration(
                path,
                endpoint,
                method_names,
                endpoint_name,
                cors,
                public,
                response_model,
                tuple(dependencies),
            )
        )
        self._served.add(endpoint)

    def register_blueprint(self, blueprint: Blueprint) -> None:
        """
        Register a nested blueprint.

        Parameters:
                blueprint (Blueprint): The blueprint to register.
        """
        if not isinstance(blueprint, Blueprint):
            raise TypeError("Expected a Blueprint.")
        if blueprint._contains(self):
            raise ValueError("Blueprint registration must not contain cycles.")
        self._registrations.append(blueprint)

    def _contains(self, target: Blueprint) -> bool:
        """Determine whether this blueprint contains the target blueprint, directly or through nested registrations.

        Parameters:
                target (Blueprint): The blueprint to search for.

        Returns:
                bool: `true` if the target is this blueprint or a nested blueprint, `false` otherwise.
        """
        return self is target or any(item._contains(target) for item in self._registrations if isinstance(item, Blueprint))

    def _endpoints(self) -> Iterator[Endpoint]:
        """Yield every endpoint in this blueprint and its nested blueprints."""
        for item in self._registrations:
            if isinstance(item, Blueprint):
                yield from item._endpoints()
            else:
                yield item.endpoint

    def _register(
        self,
        app: Flasgo,
        *,
        prefix: str = "",
        namespace: str = "",
        permissions: tuple[PermissionLike, ...] = (),
        backend: str | None = None,
        named_backend: str | None = None,
        dependencies: tuple[Depends, ...] = (),
        rate_limits: tuple[RateLimitRule, ...] = (),
        cors: CORSConfig | Literal[False] | None = None,
    ) -> None:
        """
        Register this blueprint and its nested blueprints with an application.

        Parameters:
                app (Flasgo): The application receiving the routes.
                prefix (str): URL prefix inherited from parent blueprints.
                namespace (str): Route-name namespace inherited from parent blueprints.
                permissions (tuple[PermissionLike, ...]): Permissions inherited from parent blueprints.
                backend (str | None): Authentication backend inherited from parent blueprints.
                named_backend (str | None): Backend that a parent blueprint names, whether or not it has permissions.
                dependencies (tuple[Depends, ...]): Dependencies inherited from parent blueprints.
                rate_limits (tuple[RateLimitRule, ...]): Rate-limit rules inherited from parent blueprints.
                cors (CORSConfig | Literal[False] | None): CORS configuration inherited from parent blueprints.
        """
        if permissions and self.permissions and backend != self.backend:
            raise ValueError("Nested protected blueprints must use the same authentication backend.")
        backend = backend if permissions else self.backend
        named_backend = self.backend if self._names_backend else named_backend
        permissions = (*permissions, *self.permissions)
        dependencies = (*dependencies, *self.dependencies)
        rate_limits = (*rate_limits, *self.rate_limits)
        cors = self.cors if self.cors is not None else cors
        self._registered = True
        prefix += self.url_prefix
        namespace += self.name + "."
        for item in self._registrations:
            if isinstance(item, Blueprint):
                item._register(
                    app,
                    prefix=prefix,
                    namespace=namespace,
                    permissions=permissions,
                    backend=backend,
                    named_backend=named_backend,
                    dependencies=dependencies,
                    rate_limits=rate_limits,
                    cors=cors,
                )
                continue
            endpoint = _copy_endpoint(item.endpoint)
            outer_auth = app._outer_auth(item.endpoint, public=item.public)
            original_auth = app._auth_for(item.endpoint, public=True) or (outer_auth[0][1] if outer_auth else None)
            effective_permissions = permissions
            effective_backend = backend
            if original_auth is not None:
                if permissions and original_auth.backend != backend:
                    raise ValueError("A protected blueprint route cannot change its authentication backend.")
                effective_permissions = (*permissions, *original_auth.permissions)
                effective_backend = original_auth.backend
            if item.public and effective_permissions:
                raise ValueError("A protected blueprint route cannot declare public=True.")
            if named_backend is not None and not effective_permissions and not item.public:
                # A child has its own backend, so permissions without one would be checked with "default" and lock everyone out.
                raise ValueError(
                    f"The routes of blueprint {self.name!r} have the backend {named_backend!r} but no permissions, so anyone could call "
                    f"{prefix + item.path!r}. Pass permissions=[IsAuthenticated()], backend={named_backend!r} to Blueprint({self.name!r}), "
                    f"use authorize(backend={named_backend!r}) on the route, or register it with public=True."
                )
            # Not app.authorize(): the copy wraps the blueprint's own function, which must not inherit this
            # blueprint's permissions where it is routed elsewhere. The copy's authorization is a snapshot, so
            # authorizing the original function later does not change this route.
            app._auth_snapshots[endpoint] = outer_auth
            if effective_permissions:
                app._set_route_auth(endpoint, effective_permissions, (effective_backend or "default").strip() or "default")
            app._served.copy_outer_rules(endpoint, source=self._served, original=item.endpoint)
            # Set on the copy alone: rate_limit() would also add the blueprint's rules to the function it wraps.
            set_endpoint_rate_limits(endpoint, (*endpoint_rate_limits(item.endpoint), *rate_limits))
            app.add_route(
                prefix + item.path,
                endpoint,
                methods=item.methods,
                name=namespace + item.name,
                cors=item.cors if item.cors is not None else cors,
                public=item.public,
                response_model=item.response_model,
                dependencies=(*dependencies, *item.dependencies),
            )


def _copy_endpoint(endpoint: Endpoint) -> Endpoint:
    """
    Create a callable wrapper that preserves an endpoint's metadata while forwarding keyword arguments to it.

    Parameters:
        endpoint (Endpoint): The endpoint to wrap.

    Returns:
        Endpoint: A wrapped endpoint retaining the original endpoint's metadata.
    """

    if call_returns_immediately(endpoint):
        # Keep the copy recognizably async; a plain function would be sent to a worker thread.
        @wraps(endpoint, updated=())
        async def registered_async(**kwargs: Any) -> Any:
            result = endpoint(**kwargs)
            return await result if inspect.isawaitable(result) else result

        return registered_async

    @wraps(endpoint, updated=())
    def registered(**kwargs: Any) -> Any:
        return endpoint(**kwargs)

    return registered
