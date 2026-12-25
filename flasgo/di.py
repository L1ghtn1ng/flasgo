import inspect
from collections.abc import Mapping, Sequence
from contextlib import AsyncExitStack, asynccontextmanager
from types import TracebackType
from typing import Any, Self, Union, cast, get_args, get_origin, is_protocol

from ._callables import provider_key
from ._request import Request
from ._threads import RequestThread
from .exceptions import HTTPException
from .params import (
    Depends,
    EndpointPlan,
    ParameterBinding,
    Provider,
    _validate_dependency_scopes,
    binding_wire_name,
    compile_endpoint_plan,
)
from .response import returned_status
from .validation import (
    FormValidationError,
    RequestValidationError,
    ValidationBudget,
    ValidationIssue,
    extend_validation_issues,
    is_collection_annotation,
    validate_form_model,
    validate_text_values,
    validate_value,
)


class _DependencyStack:
    """Exit stack created on first use, because most requests never open a dependency resource."""

    __slots__ = ("_stack",)

    def __init__(self) -> None:
        self._stack: AsyncExitStack | None = None

    def open(self) -> AsyncExitStack:
        """Return the underlying stack for registering resources, creating it when needed."""
        if self._stack is None:
            self._stack = AsyncExitStack()
        return self._stack

    def __getattr__(self, name: str) -> Any:
        """Forward the ``AsyncExitStack`` methods, such as ``push_async_callback``, for code that registers its own cleanup."""
        if name.startswith("_"):  # copy and pickle probe these before the object is initialised
            raise AttributeError(name)
        return getattr(self.open(), name)

    async def __aenter__(self) -> Self:
        return self

    async def __aexit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        traceback: TracebackType | None,
    ) -> bool:
        """
        Prevent dependency providers from suppressing application exceptions.

        Returns:
                bool: Always `False`; raises `RuntimeError` if an exception was suppressed by a dependency provider.
        """
        if self._stack is not None and await self._stack.__aexit__(exc_type, exc, traceback):
            raise RuntimeError("Dependency providers must not suppress application exceptions.")
        return False


class DependencyContext:
    """Own request resources and a snapshot of context-local testing overrides."""

    def __init__(self, thread: RequestThread, overrides: Mapping[Provider, Provider] | None = None) -> None:
        """
        Initialize dependency resource stacks, provider overrides, and resolution tracking.

        Parameters:
                thread (RequestThread): Runs the request's synchronous providers, including generator setup and teardown.
                overrides (Mapping[Provider, Provider] | None): Optional provider replacements used during dependency resolution.
        """
        self.thread = thread
        self.function_stack = _DependencyStack()
        self.request_stack = _DependencyStack()
        self.overrides = dict(overrides or {})
        self.resolving: set[tuple[object, str]] = set()

    def provider_for(self, marker: Depends) -> Provider:
        """Return the override for a marker's provider, or the provider itself."""
        if not self.overrides:
            return marker.provider
        try:
            return self.overrides.get(marker.provider, marker.provider)
        except TypeError:  # An unhashable provider, such as a plain dataclass instance, cannot be a key.
            return marker.provider

    async def enter(self, result: Any, marker: Depends) -> Any:
        """
        Register a dependency result with the appropriate resource scope.

        Parameters:
            result (Any): The dependency result, which may be a synchronous or asynchronous generator, awaitable, or regular value.
            marker (Depends): Dependency metadata specifying the resource scope.

        Returns:
            Any: The resolved dependency value.
        """
        stack = self.function_stack if marker.scope == "function" else self.request_stack
        if inspect.isasyncgen(result):
            return await stack.open().enter_async_context(asynccontextmanager(lambda: result)())
        if inspect.isgenerator(result):
            return await stack.open().enter_async_context(self.thread.generator_context(result))
        return await result if inspect.isawaitable(result) else result

    async def close_request(self, exc: BaseException | None = None) -> None:
        """Close all request-scoped dependency resources."""
        await self.request_stack.__aexit__(type(exc) if exc else None, exc, exc.__traceback__ if exc else None)


async def resolve_endpoint_arguments(
    plan: EndpointPlan,
    request: Request,
    path_params: dict[str, Any],
) -> dict[str, Any]:
    """
    Resolve the arguments required to invoke an endpoint.

    Parameters:
        path_params (dict[str, Any]): Values captured from the request path.

    Returns:
        dict[str, Any]: Resolved endpoint argument values.
    """
    if not plan.dependencies and not plan.bindings:
        return {}
    cache: dict[tuple[object, str], object] = {}
    body_cache: dict[str, object] = {}
    budget = ValidationBudget(
        max_depth=_scope_limit(request, "max_validation_depth", 64),
        max_work=_scope_limit(request, "max_validation_work", 10_000),
        max_issues=_scope_limit(request, "max_validation_issues", 100),
    )
    return await _resolve_plan(
        plan,
        request=request,
        path_params=path_params,
        cache=cache,
        body_cache=body_cache,
        budget=budget,
    )


def _reject_ignored_refusal(value: object, binding: ParameterBinding, *, is_used: bool) -> None:
    """Fail if a dependency returned an error response that nothing sends, because it is probably a check that refused.

    A provider may still return one on purpose for a parameter that expects it.
    """
    status = returned_status(value)
    if status is None or status < 300:
        return
    if is_used and _accepts(binding.annotation, value):
        return
    if isinstance(value, HTTPException):
        raise value
    provider = cast(Depends, binding.marker).provider
    name = getattr(provider, "__qualname__", type(provider).__qualname__)
    raise TypeError(
        f"The dependency {name!r} returned a response with status {status}, which is not sent. Use abort() or raise HTTPException."
    )


def _accepts(annotation: object, value: object) -> bool:
    """Return whether a parameter may expect ``value``. In doubt it does."""
    if get_origin(annotation) is Union:
        return any(_accepts(item, value) for item in get_args(annotation))
    if annotation is None:
        return False
    if not inspect.isclass(annotation) or annotation is Any or is_protocol(annotation):
        return True
    try:
        return isinstance(value, annotation)
    except TypeError:  # For example a TypedDict.
        return False


async def _resolve_plan(
    plan: EndpointPlan,
    *,
    request: Request,
    path_params: dict[str, Any],
    cache: dict[tuple[object, str], object],
    body_cache: dict[str, object],
    budget: ValidationBudget,
) -> dict[str, Any]:
    """
    Resolve dependencies and request-bound values for an endpoint plan.

    Parameters:
        plan (EndpointPlan): Endpoint dependency and parameter bindings to resolve.
        request (Request): Incoming request providing bound values and dependency context.
        path_params (dict[str, Any]): Values captured from the request path.
        cache (dict[tuple[object, str], object]): Cache for scoped dependency results.
        body_cache (dict[str, object]): Cache for parsed request body and form data.
        budget (ValidationBudget): Limits for collecting validation issues.

    Returns:
        dict[str, Any]: Resolved values for the endpoint's non-dependency bindings.

    Raises:
        RequestValidationError: If request or dependency values fail validation.
        FormValidationError: If form data is invalid.
        RuntimeError: If dependency resolution lacks a context, encounters a cycle, or uses an unknown binding source.
    """
    resolved: dict[str, Any] = {}
    issues: list[ValidationIssue] = []
    for index, binding in enumerate((*plan.dependencies, *plan.bindings)):
        try:
            if binding.source == "request":
                value = request
            elif binding.source == "fixed":
                value = binding.default
            elif binding.source == "path":
                raw = path_params[binding.name]
                # Untyped ``<name>`` segments arrive as text and need text coercion (``"5"`` -> ``5``), while
                # converter segments such as ``<int:name>`` are already typed.
                if isinstance(raw, str):
                    value = validate_text_values(binding.annotation, [raw], location=("path", binding.name), budget=budget)
                else:
                    value = validate_value(binding.annotation, raw, location=("path", binding.name), budget=budget)
            elif binding.source == "query":
                key = binding_wire_name(binding)
                values = request.query_params.get(key, [])
                if not values:
                    if not binding.required:
                        value = binding.default
                    else:
                        raise RequestValidationError((ValidationIssue(("query", key), "missing", "Field is required."),))
                else:
                    value = validate_text_values(binding.annotation, values, location=("query", key), budget=budget)
            elif binding.source == "header":
                key = binding_wire_name(binding)
                values = request.header_values(key)
                if is_collection_annotation(binding.annotation):
                    values = tuple(item.strip(" \t") for value in values for item in value.split(","))
                value = _resolve_text_binding(binding, values, location=("header", key), budget=budget)
            elif binding.source == "cookie":
                key = binding_wire_name(binding)
                values = request.cookie_values(key)
                if len(values) > 1:
                    raise RequestValidationError((ValidationIssue(("cookie", key), "multiple_values", "Expected one cookie value."),))
                value = _resolve_text_binding(binding, values, location=("cookie", key), budget=budget)
            elif binding.source == "body":
                value = await _resolve_body(binding, request, body_cache, budget)
            elif binding.source == "form":
                value = await _resolve_form(binding, request, body_cache, budget)
            elif binding.source == "dependency" and binding.dependency is not None:
                # Dependency bindings are always compiled with a Depends marker.
                marker = cast(Depends, binding.marker)
                context = request.scope.get("flasgo.dependencies")
                if not isinstance(context, DependencyContext):
                    raise RuntimeError("Dependency resolution requires a DependencyContext in request.scope['flasgo.dependencies'].")
                provider = context.provider_for(marker)
                cache_key = (provider_key(marker.provider), marker.scope)
                if marker.use_cache and cache_key in cache:
                    value = cache[cache_key]
                else:
                    if cache_key in context.resolving:
                        raise RuntimeError("Dependency override introduces a cycle.")
                    context.resolving.add(cache_key)
                    try:
                        dependency = binding.dependency
                        if provider is not marker.provider:
                            dependency = compile_endpoint_plan(provider, request.scope.get("route_template", request.path), is_route=False)
                            _validate_dependency_scopes(dependency, parent_scope=marker.scope)
                        arguments = await _resolve_plan(
                            dependency,
                            request=request,
                            path_params=path_params,
                            cache=cache,
                            body_cache=body_cache,
                            budget=budget,
                        )
                        result = await context.thread.invoke(provider, **arguments)
                        value = await context.enter(result, marker)
                        if marker.use_cache:
                            cache[cache_key] = value
                    finally:
                        context.resolving.remove(cache_key)
                _reject_ignored_refusal(value, binding, is_used=index >= len(plan.dependencies))
                # Provider results are trusted application values, injected exactly as returned: running them through
                # request validation copied shared containers, rejected Callable/Protocol/Sequence annotations and
                # duck-typed test overrides, and reported provider bugs to the client as 422s.
            else:
                raise RuntimeError(f"Unknown endpoint binding source: {binding.source}")
            if index >= len(plan.dependencies):
                resolved[binding.name] = value
        except FormValidationError:
            raise
        except RequestValidationError as exc:
            if any(issue.code == "validation_limit" for issue in exc.issues):
                raise
            extend_validation_issues(issues, exc.issues, location=("request",), budget=budget)
            if issues[-1].code == "too_many_errors":
                break
    if issues:
        raise RequestValidationError(issues)
    return resolved


def _resolve_text_binding(
    binding: ParameterBinding,
    values: Sequence[str],
    *,
    location: tuple[str, str],
    budget: ValidationBudget,
) -> object:
    if not values:
        if not binding.required:
            return binding.default
        raise RequestValidationError((ValidationIssue(location, "missing", "Field is required."),))
    return validate_text_values(binding.annotation, values, location=location, budget=budget)


async def _resolve_body(
    binding: ParameterBinding,
    request: Request,
    cache: dict[str, object],
    budget: ValidationBudget,
) -> object:
    if "body" in cache:
        return cache["body"]
    if not await request.body():
        if not binding.required:
            return binding.default
        raise RequestValidationError((ValidationIssue(("body",), "missing", "Request body is required."),))
    content_type = request.content_type
    if content_type != "application/json" and not content_type.endswith("+json"):
        from .exceptions import HTTPException

        raise HTTPException(415, "Body() requires Content-Type: application/json.")
    payload = await request.json()
    value = validate_value(binding.annotation, payload, location=("body",), budget=budget)
    cache["body"] = value
    return value


async def _resolve_form(
    binding: ParameterBinding,
    request: Request,
    cache: dict[str, object],
    budget: ValidationBudget,
) -> object:
    if "form" in cache:
        return cache["form"]
    is_form_content = request.content_type in {"application/x-www-form-urlencoded", "multipart/form-data"}
    # An empty URL-encoded body is a valid form with no fields (for example, only unchecked checkboxes), so it is
    # validated like any other form and the model decides which fields are missing.
    if not await request.body() and not (binding.required and request.content_type == "application/x-www-form-urlencoded"):
        if not binding.required:
            return binding.default
        from ._request import FormData

        raise FormValidationError(
            (ValidationIssue(("form",), "missing", "Form data is required."),),
            FormData(),
        )
    if not is_form_content:
        from .exceptions import HTTPException

        raise HTTPException(415, "Form() requires URL-encoded or multipart form data.")
    form = await request.form()
    value = validate_form_model(binding.annotation, form, budget=budget)
    cache["form"] = value
    return value


def _scope_limit(request: Request, name: str, default: int) -> int:
    value = request.scope.get(name)
    return max(1, int(value)) if isinstance(value, int | float) and not isinstance(value, bool) and value > 0 else default
