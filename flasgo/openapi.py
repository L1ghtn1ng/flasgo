import inspect
import re
import types
from collections.abc import Callable, Collection, Iterable, Mapping, Sequence
from typing import Annotated, Any, Union, cast, get_args, get_origin

from .auth import HasScope
from .params import EndpointPlan, ParameterBinding, binding_wire_name, walk_bindings
from .response import Response
from .routing import _PARAM_PATTERN, Route
from .streaming import EventSourceResponse, NDJSONResponse, StreamingResponse
from .validation import SchemaRegistry, contains_uploaded_file

_UNSAFE_OPERATION_ID_CHARS = re.compile(r"[^A-Za-z0-9_]+")
_FIXED_PATH_ITEM_METHODS = frozenset({"DELETE", "GET", "HEAD", "OPTIONS", "PATCH", "POST", "PUT", "QUERY", "TRACE"})


def build_openapi_spec(
    *,
    routes: list[Route],
    route_auth: Callable[[Route], object],
    rate_limited: Callable[[Route], bool],
    auth_schemes: Mapping[str, dict[str, Any]],
    title: str,
    version: str,
    description: str = "",
    servers: Iterable[str] = (),
    csrf_enabled: bool = False,
    csrf_safe_methods: Collection[str] = ("GET", "HEAD", "OPTIONS", "TRACE"),
) -> dict[str, Any]:
    paths: dict[str, dict[str, Any]] = {}
    operation_ids: set[str] = set()
    registry = SchemaRegistry()
    used_security_schemes: set[str] = set()
    safe_methods = {method.upper() for method in csrf_safe_methods}

    for route in routes:
        openapi_path = _to_openapi_path(route.raw_path)
        route_item = paths.setdefault(openapi_path, {})
        plan = route.endpoint_plan
        for method in sorted(route.methods):
            if method == "HEAD" and "GET" in route.methods:
                continue
            operation, security_name = _build_operation(
                route,
                plan=plan,
                method=method,
                known_operation_ids=operation_ids,
                registry=registry,
                route_auth=route_auth,
                rate_limited=rate_limited,
                auth_schemes=auth_schemes,
                csrf_enabled=csrf_enabled,
                csrf_safe_methods=safe_methods,
            )
            if method in _FIXED_PATH_ITEM_METHODS:
                route_item[method.lower()] = operation
            else:
                route_item.setdefault("additionalOperations", {})[method] = operation
            if security_name is not None:
                used_security_schemes.add(security_name)

    document: dict[str, Any] = {
        "openapi": "3.2.0",
        "jsonSchemaDialect": "https://json-schema.org/draft/2020-12/schema",
        "info": {"title": title, "version": version, "description": description},
        "paths": paths,
    }
    server_entries = [{"url": url} for url in servers]
    if server_entries:
        document["servers"] = server_entries
    components: dict[str, Any] = {}
    if registry.schemas:
        components["schemas"] = registry.schemas
    if used_security_schemes:
        components["securitySchemes"] = {name: auth_schemes[name] for name in sorted(used_security_schemes)}
    if components:
        document["components"] = components
    return document


def _build_operation(
    route: Route,
    *,
    plan: EndpointPlan,
    method: str,
    known_operation_ids: set[str],
    registry: SchemaRegistry,
    route_auth: Callable[[Route], object],
    rate_limited: Callable[[Route], bool],
    auth_schemes: Mapping[str, dict[str, Any]],
    csrf_enabled: bool,
    csrf_safe_methods: Collection[str],
) -> tuple[dict[str, Any], str | None]:
    """
    Build an OpenAPI operation definition for a route and HTTP method.

    Parameters:
        route (Route): Route whose operation is being described.
        plan (EndpointPlan): Endpoint plan containing request bindings and response annotations.
        method (str): HTTP method for the operation.
        known_operation_ids (set[str]): Operation IDs already assigned, used to ensure uniqueness.
        registry (SchemaRegistry): Schema registry used to generate component references.
        route_auth (Callable[[Route], object]): Returns the route's authentication configuration, or None if public.
        rate_limited (Callable[[Route], bool]): Tells whether a route has a rate limit.
        auth_schemes (Mapping[str, dict[str, Any]]): Available OpenAPI security schemes.
        csrf_enabled (bool): Whether CSRF responses should be included for unsafe methods.
        csrf_safe_methods (Collection[str]): Methods exempt from CSRF protection.

    Returns:
        tuple[dict[str, Any], str | None]: The operation definition and the name of its security scheme, if authentication applies.
    """
    bindings = walk_bindings(plan)
    parameters = _path_parameters(route.raw_path, bindings, registry=registry)
    parameters.extend(_bound_parameters(bindings, path=route.raw_path, registry=registry))

    operation_id = _operation_id(route, method=method, known_operation_ids=known_operation_ids)
    summary, description = _summary_and_description(route.endpoint.__doc__)
    response_annotation = route.response_model if route.response_model is not None else plan.return_annotation
    success: dict[str, Any]
    if response_annotation is None or response_annotation is types.NoneType:
        # Handlers returning None produce an empty 204 response at runtime.
        success = {"204": {"description": "No Content"}}
    else:
        success = {
            "200": {
                "description": "Successful Response",
                "content": _response_content(response_annotation, registry=registry, is_model=route.response_model is not None),
            }
        }
    operation: dict[str, Any] = {"operationId": operation_id, "responses": success}
    body_binding = next((item for item in bindings if item.source in {"body", "form"}), None)
    if body_binding is not None:
        operation["requestBody"] = _request_body(body_binding, registry=registry)
        operation["responses"]["413"] = {"description": "Payload Too Large"}
        operation["responses"]["415"] = {"description": "Unsupported Media Type"}
    if parameters:
        operation["parameters"] = parameters
    if any(item.source in {"query", "header", "cookie", "body", "form"} for item in bindings):
        operation["responses"]["422"] = {
            "description": "Request Validation Error",
            "content": {
                "application/json": {
                    "schema": _validation_error_schema(registry),
                }
            },
        }
    if summary:
        operation["summary"] = summary
    if description:
        operation["description"] = description

    if csrf_enabled and method.upper() not in csrf_safe_methods:
        operation["responses"].setdefault("403", {"description": "Forbidden"})
    if rate_limited(route):
        operation["responses"]["429"] = {"description": "Too Many Requests"}

    security_name: str | None = None
    auth = route_auth(route)
    backend_name = getattr(auth, "backend", None)
    if isinstance(backend_name, str):
        operation["responses"].setdefault("401", {"description": "Unauthorized"})
        operation["responses"].setdefault("403", {"description": "Forbidden"})
        if backend_name in auth_schemes:
            permissions = getattr(auth, "permissions", ())
            required_scopes = sorted({permission.scope for permission in permissions if isinstance(permission, HasScope)})
            operation["security"] = [{backend_name: required_scopes}]
            security_name = backend_name
    return operation, security_name


def _bound_parameters(
    bindings: tuple[ParameterBinding, ...],
    *,
    path: str,
    registry: SchemaRegistry,
) -> list[dict[str, Any]]:
    parameters: list[dict[str, Any]] = []
    seen: dict[tuple[str, str], dict[str, Any]] = {}
    for binding in bindings:
        if binding.source not in {"query", "header", "cookie"}:
            continue
        name = binding_wire_name(binding)
        identity = (binding.source, name.lower() if binding.source == "header" else name)
        schema = registry.schema_for(binding.annotation)
        existing = seen.get(identity)
        if existing is not None:
            if existing["schema"] != schema:
                raise ValueError(
                    f"OpenAPI has conflicting schemas for duplicate {binding.source} parameter {name!r} of {path!r} "
                    "across the endpoint dependency graph."
                )
            existing["required"] = bool(existing["required"] or binding.required)
            continue
        parameter = {
            "name": name,
            "in": binding.source,
            "required": binding.required,
            "schema": schema,
        }
        seen[identity] = parameter
        parameters.append(parameter)
    return parameters


def _request_body(binding: ParameterBinding, *, registry: SchemaRegistry) -> dict[str, Any]:
    schema = registry.schema_for(binding.annotation, input_model=True)
    if binding.source == "body":
        content = {"application/json": {"schema": schema}}
    else:
        content = {"multipart/form-data": {"schema": schema}}
        if not contains_uploaded_file(binding.annotation):
            content["application/x-www-form-urlencoded"] = {"schema": schema}
    return {"required": binding.required, "content": content}


def _response_content(annotation: object, *, registry: SchemaRegistry, is_model: bool = False) -> dict[str, Any]:
    """
    Map a response annotation to its OpenAPI content definition.

    Parameters:
        annotation (object): The response annotation to convert.
        registry (SchemaRegistry): The schema registry used for annotations requiring generated schemas.
        is_model (bool): Whether the annotation is a route's ``response_model``, which is always sent as JSON.

    Returns:
        dict[str, Any]: An OpenAPI content mapping with the appropriate media type and schema.
    """
    if get_origin(annotation) is Annotated:
        annotation = get_args(annotation)[0]
    if is_model:
        return {"application/json": {"schema": registry.schema_for(annotation)}}
    annotation = _strip_response_tuple(annotation)
    if get_origin(annotation) in {Union, types.UnionType}:
        return _union_content([_strip_response_tuple(item) for item in get_args(annotation)], registry=registry)
    stream_types: dict[type, str] = {
        StreamingResponse: "application/octet-stream",
        EventSourceResponse: "text/event-stream",
        NDJSONResponse: "application/x-ndjson",
    }
    stream_type = next((media_type for item, media_type in stream_types.items() if annotation is item), None)
    if stream_type is not None:
        return {stream_type: {"schema": {"type": "string"}}}
    if annotation is str or annotation is bytes or _is_response(annotation):
        # Matches to_response(), which sends str and bytes bodies as text/plain.
        return {"text/plain": {"schema": {"type": "string"}}}
    return {"application/json": {"schema": registry.schema_for(annotation)}}


def _is_response(annotation: object) -> bool:
    return isinstance(annotation, type) and issubclass(annotation, Response)


def _union_content(members: list[object], *, registry: SchemaRegistry) -> dict[str, Any]:
    """Describe each media type of a union. What a ``Response`` contains is unknown, so it is left out if there is more."""
    known = [item for item in members if not _is_response(item)]
    data = [item for item in known if item is not str and item is not bytes]
    content: dict[str, Any] = {}
    if any(item is not types.NoneType for item in data):
        content["application/json"] = {"schema": registry.schema_for(cast(Any, Union)[tuple(data)])}
    if len(data) < len(known) or not content:
        content |= _response_content(str, registry=registry)
    return content


def _validation_error_schema(registry: SchemaRegistry) -> dict[str, Any]:
    name = registry.validation_error_name
    if name is None:
        base = "RequestValidationError"
        name = base
        index = 2
        while name in registry.schemas:
            name = f"{base}{index}"
            index += 1
        registry.validation_error_name = name
    registry.schemas.setdefault(
        name,
        {
            "type": "object",
            "additionalProperties": False,
            "required": ["error", "detail", "errors"],
            "properties": {
                "error": {"type": "string", "const": "validation_error"},
                "detail": {"type": "string"},
                "errors": {
                    "type": "array",
                    "items": {
                        "type": "object",
                        "additionalProperties": False,
                        "required": ["location", "code", "message"],
                        "properties": {
                            "location": {
                                "type": "array",
                                "items": {"anyOf": [{"type": "string"}, {"type": "integer"}]},
                            },
                            "code": {"type": "string"},
                            "message": {"type": "string"},
                        },
                    },
                },
            },
        },
    )
    return {"$ref": f"#/components/schemas/{name}"}


def _operation_id(route: Route, *, method: str, known_operation_ids: set[str]) -> str:
    endpoint_name = getattr(route.endpoint, "__name__", route.endpoint.__class__.__name__)
    # Code generators reject punctuation such as the ":" and "/" in "static:/static".
    base = _UNSAFE_OPERATION_ID_CHARS.sub("_", f"{route.name or endpoint_name}_{method.lower()}")
    candidate = base
    suffix = 1
    while candidate in known_operation_ids:
        suffix += 1
        candidate = f"{base}_{suffix}"
    known_operation_ids.add(candidate)
    return candidate


def _summary_and_description(doc: str | None) -> tuple[str | None, str | None]:
    """Split a docstring into its first line and the remaining text, keeping paragraphs and indentation."""
    if doc is None:
        return None, None
    cleaned = inspect.cleandoc(doc)
    if not cleaned:
        return None, None
    summary, _, rest = cleaned.partition("\n")
    return summary.strip(), rest.strip("\n") or None


def _to_openapi_path(path: str) -> str:
    return _PARAM_PATTERN.sub(lambda match: "{" + match.group("name") + "}", path)


def _path_parameters(path: str, bindings: Sequence[ParameterBinding], *, registry: SchemaRegistry) -> list[dict[str, Any]]:
    annotations = {binding.name: binding.annotation for binding in bindings if binding.source == "path"}
    parameters: list[dict[str, Any]] = []
    for match in _PARAM_PATTERN.finditer(path):
        name = match.group("name")
        converter = match.group("converter")
        if converter == "int":
            schema: dict[str, Any] = {"type": "integer"}
        elif converter == "float":
            schema = {"type": "number"}
        elif converter is None and name in annotations:
            # Untyped segments are coerced to the handler's annotation, so document that type. Without an
            # annotation (or with Any) the value stays a string.
            schema = registry.schema_for(annotations[name]) or {"type": "string"}
        else:
            schema = {"type": "string"}
        parameters.append({"name": name, "in": "path", "required": True, "schema": schema})
    return parameters


def _strip_response_tuple(annotation: object) -> object:
    if get_origin(annotation) is tuple:
        args = get_args(annotation)
        if args:
            return args[0]
    return annotation
