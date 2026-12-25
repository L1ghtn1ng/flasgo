import ast
import builtins
import functools
import inspect
import re
import sys
from annotationlib import Format, ForwardRef, call_annotate_function, get_annotations
from collections import deque
from collections.abc import Callable, Collection, Mapping, Sequence
from contextlib import suppress
from dataclasses import InitVar, dataclass, is_dataclass, replace
from enum import Enum
from functools import partial
from itertools import islice
from types import BuiltinFunctionType, CellType, FunctionType, MemberDescriptorType, MethodType, NoneType, UnionType
from typing import Annotated, Any, ClassVar, Literal, NewType, Union, cast, get_args, get_origin, get_type_hints

from ._callables import (
    annotated_declarations,
    bound_arguments,
    bound_objects,
    provider_key,
    publishes_signature,
    signature_path,
    wrapped_function,
    wrapped_functions,
    writes_constructor,
)
from ._request import Request, UploadedFile
from .response import HTTP_TOKEN_RE
from .routing import Endpoint, _route_parameter_names
from .validation import (
    _VARIADIC,
    _model_hints,
    expand_type_alias,
    is_collection_annotation,
    is_recursive_alias,
    is_type_alias,
    unsupported_request_type,
)

type Provider = Callable[..., Any]

_RESERVED_OPENAPI_HEADERS = frozenset({"accept", "authorization", "content-type", "cookie"})


@dataclass(frozen=True, slots=True)
class Body:
    """Inject and validate one JSON request body."""


@dataclass(frozen=True, slots=True)
class Query:
    """Inject and validate one query-string value."""

    alias: str | None = None

    def __post_init__(self) -> None:
        if self.alias is not None and not self.alias:
            raise ValueError("Query aliases must not be empty.")


@dataclass(frozen=True, slots=True)
class Header:
    """Inject and validate one HTTP request header."""

    alias: str | None = None

    def __post_init__(self) -> None:
        if self.alias is not None:
            _validate_wire_name(self.alias, kind="Header")
            _reject_reserved_header(self.alias)


@dataclass(frozen=True, slots=True)
class Cookie:
    """Inject and validate one HTTP request cookie."""

    alias: str | None = None

    def __post_init__(self) -> None:
        if self.alias is not None:
            _validate_wire_name(self.alias, kind="Cookie")


@dataclass(frozen=True, slots=True)
class Form:
    """Inject and validate one URL-encoded or multipart form body."""


@dataclass(frozen=True, slots=True)
class Depends:
    """Resolve a callable dependency for one request."""

    provider: Provider
    use_cache: bool = True
    scope: Literal["function", "request"] = "request"

    def __post_init__(self) -> None:
        """Validate the dependency provider, scope, and cache configuration.

        Raises:
            TypeError: If the provider is not callable or `use_cache` is not a boolean.
            ValueError: If the scope is not `"function"` or `"request"`.
        """
        if not callable(self.provider):
            raise TypeError("Depends provider must be callable.")
        if self.scope not in {"function", "request"}:
            raise ValueError("Depends scope must be 'function' or 'request'.")
        if not isinstance(self.use_cache, bool):
            raise TypeError("Depends use_cache must be a bool.")


type ParameterMarker = Body | Query | Header | Cookie | Form | Depends
_MARKER_TYPES = (Body, Query, Header, Cookie, Form, Depends)
# What can carry the configuration of a class made inside a function.
_CLASS_CONTENTS = frozenset({FunctionType, classmethod, staticmethod, property, dict, list, tuple, set, frozenset, str, int, float, bool})


@dataclass(frozen=True, slots=True)
class ParameterBinding:
    name: str
    annotation: object
    source: str
    default: object
    marker: ParameterMarker | None = None
    dependency: EndpointPlan | None = None

    @property
    def required(self) -> bool:
        return self.default is inspect.Parameter.empty


@dataclass(frozen=True, slots=True)
class EndpointPlan:
    endpoint: Provider
    bindings: tuple[ParameterBinding, ...]
    return_annotation: object = inspect.Signature.empty
    dependencies: tuple[ParameterBinding, ...] = ()


def compile_endpoint_plan(
    endpoint: Endpoint,
    route_path: str,
    *,
    dependencies: Sequence[Depends] = (),
    is_route: bool = True,
) -> EndpointPlan:
    """Compile an endpoint and its dependency graph into a stable parameter-binding plan.

    Parameters:
        endpoint (Endpoint): The endpoint callable to compile.
        route_path (str): The route pattern used to identify path parameters.
        dependencies (Sequence[Depends]): Route-level dependency markers to include in the plan.
        is_route (bool): Whether a route serves the callable itself, rather than using it as a dependency.

    Returns:
        EndpointPlan: The compiled endpoint plan.
    """

    path_names = set(_route_parameter_names(route_path))
    plan = _compile_callable(endpoint, path_names=path_names, stack=(), is_route=is_route)
    extra = []
    for index, marker in enumerate(dependencies):
        if not isinstance(marker, Depends):
            raise TypeError("Route dependencies must be Depends instances.")
        extra.append(
            ParameterBinding(
                str(index),
                Any,
                "dependency",
                inspect.Parameter.empty,
                marker=marker,
                dependency=_compile_callable(marker.provider, path_names=path_names, stack=(endpoint,)),
            )
        )
    plan = replace(plan, dependencies=tuple(extra))
    _validate_dependency_scopes(plan)
    if sum(binding.source in {"body", "form"} for binding in walk_bindings(plan)) > 1:
        endpoint_name = _callable_name(endpoint)
        raise TypeError(
            f"Endpoint {endpoint_name!r} declares multiple Body()/Form() inputs across its dependency graph. "
            "Use one request-body model and pass its value to dependencies explicitly."
        )
    return plan


def _compile_callable(
    endpoint: Provider,
    *,
    path_names: set[str],
    stack: tuple[Provider, ...],
    is_route: bool = False,
) -> EndpointPlan:
    """
    Compile a callable into an endpoint plan with validated parameter bindings and dependencies.

    Parameters:
        endpoint (Provider): Callable whose signature and annotations are compiled.
        path_names (set[str]): Route parameter names that must be bound from the path.
        stack (tuple[Provider, ...]): Providers currently being compiled for cycle detection.
        is_route (bool): Whether a route serves the callable itself.

    Returns:
        EndpointPlan: The compiled endpoint plan, including parameter bindings and return annotation.

    Raises:
        TypeError: If the callable has unsupported parameters, invalid annotations or markers,
            an invalid dependency, or a dependency cycle.
    """
    if any(provider_key(endpoint) == provider_key(item) for item in stack):
        chain = " -> ".join(getattr(item, "__name__", repr(item)) for item in (*stack, endpoint))
        raise TypeError(f"Dependency cycle detected: {chain}")

    # FORWARDREF: under PEP 649 the default VALUE format raises NameError for any unresolvable annotation
    # (for example a TYPE_CHECKING-only import) before the resolution fallback below can run.
    signature = inspect.signature(endpoint, annotation_format=Format.FORWARDREF)
    evaluated: _Evaluated = {}
    declared = _declared_annotations(endpoint, evaluated)
    published = publishes_signature(endpoint)
    bound = bound_arguments(endpoint)
    _add_decorator_dependencies(endpoint, declared, evaluated, signature.parameters.keys())

    bindings: list[ParameterBinding] = []
    for parameter in signature.parameters.values():
        if parameter.kind in {inspect.Parameter.POSITIONAL_ONLY, inspect.Parameter.VAR_POSITIONAL}:
            raise TypeError(f"Endpoint parameter {parameter.name!r} on {_callable_name(endpoint)!r} must be keyword-compatible.")
        if parameter.kind is inspect.Parameter.VAR_KEYWORD:
            if any(_may_be_dependency(item) for item in [*declared.get(parameter.name, []), parameter.annotation]):
                raise TypeError(f"Parameter **{parameter.name} on {_callable_name(endpoint)!r} cannot use Depends().")
            continue
        if isinstance(parameter.default, _MARKER_TYPES):
            raise TypeError(
                f"Parameter {parameter.name!r} on {_callable_name(endpoint)!r} uses a marker as its default. "
                "Use Annotated[T, Marker()] so static type checking remains correct."
            )

        try:
            annotation = _choose_annotation(
                declared.get(parameter.name, []),
                _without_init_var(parameter.annotation),
                partial(_declared_texts, endpoint, parameter.name) if published else None,
                partial(_changing_parts, endpoint, parameter.name),
            )
        except TypeError as exc:
            raise TypeError(f"Parameter {parameter.name!r} on {_callable_name(endpoint)!r}: {exc}") from exc
        marker: ParameterMarker | None = None
        cause: NameError | None = None
        # Before the split, an unknown name may still be part of a dependency.
        unresolved = _is_unresolved(annotation) and not (parameter.name == "request" and _is_request(annotation))
        if not unresolved:
            try:
                annotation, marker = _split_marker(annotation, endpoint=endpoint, parameter=parameter.name)
                unresolved = _is_unresolved(annotation) and (parameter.name != "request" or marker is not None)
            except NameError as exc:  # A ``type`` alias is evaluated when it is first used.
                unresolved, cause = True, exc
        if unresolved:
            if (problem := _annotation_error(endpoint)) is not None:
                raise TypeError(f"Could not evaluate the annotations of {_callable_name(endpoint)!r}: {problem}") from problem
            # The name could stand for a dependency such as a permission check, which must not be ignored.
            raise TypeError(
                f"Could not resolve the annotation of parameter {parameter.name!r} on {_callable_name(endpoint)!r}. "
                "Import the names it uses at runtime, at module scope, or wrap the callable in a function that needs no such names."
            ) from cause
        default = parameter.default

        source = next((item for item in bound if item.supplies(parameter)), None)
        if source is not None and not isinstance(marker, Depends) and (not is_route or parameter.name not in path_names):
            # Set by the application, as in ``partial(require_role, role="admin")``, so a client must not replace it. Pass it
            # along: a wrapper, or the function itself, may have a different default.
            bindings.append(ParameterBinding(parameter.name, annotation, "fixed", source.keywords[parameter.name]))
            continue
        if parameter.name in path_names:
            if marker is not None:
                raise TypeError(f"Path parameter {parameter.name!r} cannot also use {type(marker).__name__}().")
            bindings.append(ParameterBinding(parameter.name, annotation, "path", default))
            continue
        if annotation is Request and marker is not None:
            raise TypeError(f"Request parameter {parameter.name!r} cannot use {type(marker).__name__}().")
        if (annotation is Request or parameter.name == "request") and marker is None:
            bindings.append(ParameterBinding(parameter.name, Request, "request", default))
            continue
        if isinstance(marker, Depends):
            dependency = _compile_callable(marker.provider, path_names=path_names, stack=(*stack, endpoint))
            bindings.append(
                ParameterBinding(
                    parameter.name,
                    annotation,
                    "dependency",
                    default,
                    marker=marker,
                    dependency=dependency,
                )
            )
            continue
        if isinstance(marker, Body | Form):
            reject_model_dependencies(annotation, endpoint)
        if isinstance(marker, Body):
            bindings.append(ParameterBinding(parameter.name, annotation, "body", default, marker=marker))
            continue
        if isinstance(marker, Header):
            name = marker.alias or parameter.name.replace("_", "-")
            _validate_wire_name(name, kind="Header")
            _reject_reserved_header(name)
            bindings.append(ParameterBinding(parameter.name, annotation, "header", default, marker=marker))
            continue
        if isinstance(marker, Cookie):
            name = marker.alias or parameter.name
            _validate_wire_name(name, kind="Cookie")
            if _contains_collection(annotation):
                raise TypeError(
                    f"Cookie parameter {parameter.name!r} on {_callable_name(endpoint)!r} must be scalar. "
                    "Duplicate cookie names are rejected as ambiguous."
                )
            bindings.append(ParameterBinding(parameter.name, annotation, "cookie", default, marker=marker))
            continue
        if isinstance(marker, Form):
            if not is_dataclass(annotation) or not isinstance(annotation, type):
                raise TypeError(f"Form parameter {parameter.name!r} on {_callable_name(endpoint)!r} must use a dataclass model.")
            bindings.append(ParameterBinding(parameter.name, annotation, "form", default, marker=marker))
            continue

        query = marker if isinstance(marker, Query) else Query()
        bindings.append(ParameterBinding(parameter.name, annotation, "query", default, marker=query))

    for binding in bindings:
        if binding.source in {"dependency", "request"} or not binding.required:
            continue
        unsupported = unsupported_request_type(binding.annotation)
        if unsupported is not None:
            raise TypeError(
                f"Parameter {binding.name!r} on {_callable_name(endpoint)!r} needs a value of type {unsupported}, which cannot be "
                "read from a request. Use a JSON type and convert it, or inject the value with Depends()."
            )
        if binding.source in {"query", "header", "cookie"} and _needs_body(binding.annotation):
            raise TypeError(
                f"Parameter {binding.name!r} on {_callable_name(endpoint)!r} would be read from the {binding.source}, which holds "
                "only text. Use Annotated[T, Body()] for JSON, or Annotated[T, Form()] for a form or uploaded files."
            )
    _reject_hidden_dependencies(endpoint, declared, signature)
    _reject_ignored_attributes(endpoint)
    # A class's constructor is annotated as returning None, but calling the class returns an instance.
    returned = signature.return_annotation if inspect.isclass(endpoint) else declared.get("return", [signature.return_annotation])[0]
    return EndpointPlan(
        endpoint=endpoint,
        bindings=tuple(bindings),
        return_annotation=returned,
    )


def _declared_annotations(endpoint: Provider, evaluated: _Evaluated) -> dict[str, list[object]]:
    """Return every annotation of each parameter, resolved where it is declared, outermost first.

    Decorators, constructors, and classes can each annotate the same parameter, and any of them may name a dependency.
    """
    declared: dict[str, list[object]] = {}
    for declaration in annotated_declarations(endpoint):
        is_class = inspect.isclass(declaration)
        try:
            found = _class_hints(declaration) if is_class else _function_hints(declaration, evaluated)[0]
        except (NameError, TypeError) as exc:
            raise TypeError(f"Could not resolve annotations for {_callable_name(endpoint)!r}: {exc}") from exc
        for name, annotation in found.items():
            if is_class and name in declared and _is_unresolved(annotation) and _is_only_a_type(annotation):
                continue  # An attribute that merely has the name of a parameter that the constructor annotates.
            declared.setdefault(name, []).append(_without_init_var(annotation))
    return declared


def _reject_hidden_dependencies(
    endpoint: Provider, declared: dict[str, list[object]], signature: inspect.Signature, present: Collection[str] = ()
) -> None:
    """Refuse a declared ``Depends()`` that no parameter receives, because it may be a permission check that never runs.

    A decorator's ``__signature__`` can leave the parameter out, and a class without ``@dataclass`` does not take its attributes.
    The names in ``present`` have a value already.
    """
    received = [item for name, parameter in signature.parameters.items() for item in (parameter.annotation, *declared.get(name, []))]
    providers = [item.provider for item in map(_outer_dependency, received) if item is not None]
    hidden = {name: annotations for name, annotations in declared.items() if name != "return"}
    supplied = _positionally_bound(endpoint) | {name for bound in bound_arguments(endpoint) for name in bound.keywords} | set(present)
    attributes: set[str] = set()
    for cls in filter(inspect.isclass, annotated_declarations(endpoint)):
        own_constructor = False
        for base in cls.__mro__[:-1]:
            names = get_annotations(base, format=Format.FORWARDREF).keys()
            if own_constructor:  # In a subclass, which supplies what the constructor of this base takes.
                taken = _constructor_parameters(base)
                supplied |= {name for name in names - attributes if name in taken or _public_name(name, base) in taken}
            attributes |= names
            own_constructor = own_constructor or writes_constructor(base)
            if _declares_fields(cls) and not _declares_fields(base) and not names <= hidden.keys():
                # An ordinary class that a dataclass inherits from. Its attributes are not fields, so they are not in ``declared``.
                hidden = {name: [annotation] for name, annotation in _own_hints(base).items()} | hidden
    for name, annotations in hidden.items():
        if name in signature.parameters or name in supplied:
            continue
        for annotation in filter(_names_dependency, annotations):
            dependency = _outer_dependency(annotation)
            # An attribute can have the same annotation as the parameter it is set from, or be a private one of ``attrs``.
            if dependency is not None and any(provider_key(dependency.provider) == provider_key(item) for item in providers):
                continue
            advice = (
                "Add @dataclass, take it as a parameter of __init__, or annotate the attribute without Depends()"
                if name in attributes
                else "Keep the parameter in the __signature__ that the decorator sets, or remove Depends() from it"
            )
            raise TypeError(
                f"{_callable_name(endpoint)!r} declares {name!r} with Depends(), but does not take it as a parameter, so the dependency "
                f"would never run. {advice}."
            )


def reject_model_dependencies(annotation: object, endpoint: Provider) -> None:
    """Refuse ``Depends()`` on a field of a request model: it never runs, and the client sets the value instead."""
    pending: list[object] = [annotation]
    aliases: list[object] = []
    models: set[object] = set()
    while pending:
        item = pending.pop()
        try:
            if is_recursive_alias(item, aliases):
                continue
            kind, _metadata = _flatten(item)
        except NameError:  # A ``type`` alias for something that is not defined yet.
            continue
        pending.extend(get_args(kind))
        model = get_origin(kind) or kind
        if not (inspect.isclass(model) and is_dataclass(model)) or model in models:
            continue
        models.add(model)
        for name, declared in _model_hints(model, keep_partial=False).items():
            hint = _without_init_var(declared)
            if get_origin(hint) is ClassVar:
                continue
            if _names_dependency(hint):
                raise TypeError(
                    f"The field {name!r} of {model.__name__!r} uses Depends(), which has no effect in a request body: it never runs, "
                    f"and the client can set the value. Remove the field, and take it as a parameter of {_callable_name(endpoint)!r}."
                )
            pending.append(hint)


def reject_dependencies(function: Provider, kind: str) -> None:
    """Refuse ``Depends()`` on a function that is called without its dependencies, where a default would hide that."""
    try:
        parameters = inspect.signature(function, annotation_format=Format.FORWARDREF).parameters
        declared = _declared_annotations(function, {})
        bound = bound_arguments(function)
        own = inspect.signature(function, follow_wrapped=False, annotation_format=Format.FORWARDREF).parameters
    except Exception:  # Anything unusual about this function does not matter here.
        return
    for name, parameter in parameters.items():
        if any(item.supplies(parameter) for item in bound):
            continue
        if name not in own and (parameter.default is parameter.empty or not any(item.kind in _VARIADIC for item in own.values())):
            continue  # A decorator hides the parameter, so it passes the value itself. Otherwise the call would fail.
        if _is_marker(parameter.default, Depends) or any(map(_names_dependency, [*declared.get(name, []), parameter.annotation])):
            raise TypeError(
                f"Parameter {name!r} of the {kind} {_callable_name(function)!r} uses Depends(), which only works in endpoints and "
                "dependencies, so it would never run. Call the function yourself."
            )


def _names_dependency(annotation: object) -> bool:
    """Return whether an annotation has ``Depends()``, also in a part that cannot be resolved."""
    if _holds_dependency(annotation) is True:
        return True
    try:
        kind, metadata = _flatten(annotation)
    except NameError:
        return False
    # Other text in the metadata is documentation.
    texts = [_annotation_text(kind), *(item.__forward_arg__ for item in metadata if isinstance(item, ForwardRef))]
    return any(item is _UNKNOWN_DEPENDENCY for item in metadata) or any(text and _DEPENDS_CALL_RE.search(text) for text in texts)


def _annotation_error(endpoint: Provider) -> Exception | None:
    """Return the error, other than an unknown name, that an annotation raises, such as ``Query(ge=1)``."""
    for declaration in annotated_declarations(endpoint):
        try:
            get_annotations(declaration, eval_str=True)
        except NameError:
            continue
        except Exception as exc:
            return exc
    return None


def _public_name(name: str, cls: type) -> str:
    """Return ``db`` for the attributes ``_db`` and ``__db``, which Python stores as ``_Class__db``."""
    return name.removeprefix(f"_{cls.__name__.lstrip('_')}__").lstrip("_")


def _constructor_parameters(cls: type) -> set[str]:
    with suppress(TypeError, ValueError):
        return set(inspect.signature(cls, annotation_format=Format.FORWARDREF).parameters)
    return set()


def _reject_ignored_attributes(endpoint: Provider) -> None:
    """Do the same for the object of a method, or a callable object. It exists before the request, so it never gets the values."""
    for item in bound_objects(endpoint):
        cls = item if inspect.isclass(item) else type(item)
        try:
            if not any(_names_dependency(hint) for base in cls.__mro__[:-1] for hint in _own_hints(base).values()):
                continue
            signature = inspect.signature(cls, annotation_format=Format.FORWARDREF)
            declared = _declared_annotations(cls, {})
        except Exception:  # noqa: S112 - anything unusual about this class did not matter so far
            continue
        # What the application has set on the object is not missing.
        present = set() if item is cls else {name for name in _attribute_names(cls) if _has_value(item, name)}
        _reject_hidden_dependencies(cls, declared, signature, present)


def _attribute_names(cls: type) -> set[str]:
    return {name for base in cls.__mro__[:-1] for name in get_annotations(base, format=Format.FORWARDREF)}


def _has_value(item: object, name: str) -> bool:
    """Return whether an object itself, or a property, has a value for an attribute. One on the class may be a default."""
    if name in getattr(item, "__dict__", {}):
        return True
    with suppress(AttributeError):
        descriptor = inspect.getattr_static(type(item), name)
        if type(descriptor) is MemberDescriptorType:  # From __slots__.
            descriptor.__get__(item)
            return True
        return isinstance(descriptor, property | functools.cached_property)
    return False


def _own_hints(cls: type) -> dict[str, Any]:
    """Resolve the annotations in the body of one class."""
    names = get_annotations(cls, format=Format.FORWARDREF)
    found = _resolve_hints(cls, vars(sys.modules.get(cls.__module__, builtins))) if names else {}
    return {name: found[name] for name in names if name in found}


def _positionally_bound(endpoint: Provider) -> set[str]:
    """Return the parameters that a ``functools.partial`` or ``partialmethod`` fills with positional arguments."""
    names: set[str] = set()
    for bound in bound_arguments(endpoint):
        method = getattr(bound.source, "__partialmethod__", None)
        item = bound.source if method is None else method
        with suppress(TypeError, ValueError):
            parameters = list(inspect.signature(item.func, annotation_format=Format.FORWARDREF).parameters)
            names.update(parameters[: len(item.args)] if method is None else parameters[1 : 1 + len(item.args)])
    return names


def _without_init_var(annotation: object) -> object:
    return annotation.type if isinstance(annotation, InitVar) else annotation


_UNKNOWN_DEPENDENCY = ForwardRef("unknown")
_DEPENDS_CALL_RE = re.compile(r"\bDepends\s*\(")


def _resolve_hints(declaration: Any, names: dict[str, Any]) -> dict[str, Any]:
    """Resolve annotations with the ``names`` of the module they are in."""
    module_names = None if inspect.isclass(declaration) or not names else names
    try:
        return get_type_hints(declaration, module_names, include_extras=True)
    except NameError, TypeError:
        hints = get_type_hints(declaration, module_names, include_extras=True, format=Format.FORWARDREF)
    # A placeholder for an unknown name can end up inside a dependency, as in ``Depends(role(Role.ADMIN))``, unnoticed.
    guarded = [name for name, hint in hints.items() if _holds_dependency(hint)]
    texts = _written_annotations(declaration) if guarded else {}
    for name in guarded:
        if _has_unknown_name(texts.get(name), hints[name], declaration, names):
            hints[name] = Annotated[Any, _UNKNOWN_DEPENDENCY]
    return hints


def _has_unknown_name(text: str | None, annotation: object, declaration: Any, names: dict[str, Any]) -> bool:
    """Return whether an annotation with a dependency uses a name that does not exist at runtime."""
    if _contains_forward_ref(annotation):
        return True
    if text is None:
        return any(_holds_placeholder(item) for item in _all_metadata(annotation))
    nodes = list(ast.walk(ast.parse(text, mode="eval")))
    used = {node.id for node in nodes if isinstance(node, ast.Name)}
    known = {node.arg for node in nodes if isinstance(node, ast.arg)}
    known |= {node.id for node in nodes if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Store)}
    known |= {item.__name__ for item in getattr(declaration, "__type_params__", ())}
    annotate = getattr(declaration, "__annotate__", None)
    if inspect.isfunction(annotate):
        known |= annotate.__globals__.keys()
        for name, cell in zip(annotate.__code__.co_freevars, annotate.__closure__ or (), strict=False):
            with suppress(ValueError):  # Not assigned yet.
                known |= cell.cell_contents.keys() if name == "__classdict__" else {name}
    if inspect.isclass(declaration):
        known |= vars(declaration).keys()
    return not used <= known | names.keys() | vars(builtins).keys()


def _written_annotations(declaration: Any) -> dict[str, str]:
    """Return annotations as text, without those that Python cannot restore, for example because they contain an f-string."""
    texts: dict[str, str] = {}
    with suppress(Exception):
        texts = {name: text for name, text in get_annotations(declaration, format=Format.FORWARDREF).items() if isinstance(text, str)}
    with suppress(Exception):  # The annotations are run with placeholders for all names, so any code in them may fail.
        texts = {**get_annotations(declaration, format=Format.STRING), **texts}
    return {name: text.strip() for name, text in texts.items() if _is_expression(text.strip())}


def _is_expression(text: str) -> bool:
    try:
        ast.parse(text, mode="eval")
    except SyntaxError:
        return False
    return True


def _all_metadata(annotation: object) -> list[object]:
    kind, metadata = _flatten(annotation)
    return [*metadata, *(item for member in get_args(kind) for item in _all_metadata(member))] if metadata or get_args(kind) else []


def _holds_placeholder(value: object) -> bool:
    """Search what a dependency was created with for the placeholder of an unknown name."""
    pending, visited = [value], 0
    while pending and visited < 200:
        visited += 1
        current = pending.pop()
        if type(current) is ForwardRef:
            return True
        pending.extend(_contents(current).values())
    return False


def _contents(value: Any) -> dict[object, Any]:
    """Return what a function, collection, or object holds, at most 100 items.

    Nothing here may run code of the object: a proxy could connect to a database.
    """
    kind = type(value)
    for collection in (list, tuple, set, frozenset, deque):
        if issubclass(kind, collection):  # Subclasses may replace __iter__, so do not use it.
            return dict(enumerate(islice(collection.__iter__(value), 100)))
    if issubclass(kind, dict):
        return dict(islice(dict.items(value), 100))
    if kind is functools.partial:
        return {"func": value.func, "args": value.args, "keywords": value.keywords}
    if kind is MethodType:
        return {"function": value.__func__, "object": value.__self__}
    if kind is FunctionType:
        # Annotations can hold another dependency, and are functions with variables of their own.
        functions = (value, value.__annotate__)
        cells = [_cell_value(cell) for item in functions if type(item) is FunctionType for cell in item.__closure__ or ()]
        return {"cells": cells, "defaults": value.__defaults__, "keyword defaults": value.__kwdefaults__, "attributes": value.__dict__}
    if kind in {classmethod, staticmethod}:
        return {"function": value.__func__}
    if kind is property:
        return {"get": value.fget}
    if kind is Depends:
        return {"provider": value.provider}
    if issubclass(kind, type) and "<locals>" in value.__qualname__:  # Each call of the function around it makes another one.
        return {name: item for name, item in islice(value.__dict__.items(), 100) if type(item) in _CLASS_CONTENTS}
    if issubclass(kind, type) or kind.__module__ in {"builtins", "types", "typing"}:
        return {}
    contents: dict[object, Any] = {"class": kind} if "<locals>" in kind.__qualname__ else {}
    with suppress(AttributeError):
        contents.update(islice(object.__getattribute__(value, "__dict__").items(), 100))
    for base in kind.__mro__:
        for name, slot in base.__dict__.items():
            if type(slot) is MemberDescriptorType:
                with suppress(AttributeError):
                    contents[name] = slot.__get__(value)
    return contents


def _class_hints(cls: type) -> dict[str, Any]:
    """Resolve the annotations of a class, each in the module of the class that declares it."""
    hints: dict[str, Any] = {}
    for base in reversed(cls.__mro__[:-1]):
        # An annotation in an ordinary class between two dataclasses is not a field and does not change the constructor.
        if _declares_fields(base) or not _declares_fields(cls):
            hints |= _own_hints(base)
    for field in getattr(cls, "__attrs_attrs__", ()):
        if field.name in hints:
            hints[field.alias or field.name] = hints[field.name]  # The constructor calls "_name" "name".
    return hints


def _declares_fields(cls: type) -> bool:
    return "__dataclass_params__" in cls.__dict__ or "__attrs_attrs__" in cls.__dict__


# Where a value is inside a dependency, for example its attribute and the position in a list.
type _Path = tuple[object, ...]
# The annotations of the functions seen while one endpoint is compiled, by the function's id.
type _Evaluated = dict[int, tuple[dict[str, Any], dict[str, dict[str, Any]]]]


def _function_hints(function: Any, evaluated: _Evaluated) -> tuple[dict[str, Any], dict[str, dict[str, Any]]]:
    """Resolve a function's annotations, each in the module it was written in, and return those modules' names too.

    A decorator may copy the annotations of the function it wraps, and other decorators may copy them further. Each function is
    evaluated only once, because evaluating ``Depends(RateLimit(5))`` again creates another guard.
    """
    if id(function) not in evaluated:
        evaluated[id(function)] = _evaluate_function(function, evaluated)
    return evaluated[id(function)]


def _evaluate_function(function: Any, evaluated: _Evaluated) -> tuple[dict[str, Any], dict[str, dict[str, Any]]]:
    module_names = getattr(function, "__globals__", None)
    if module_names is None:
        return _resolve_hints(function, {}), {}
    wrapped = wrapped_function(function)
    if wrapped is not None and function.__annotate__ is not None and function.__annotate__ is wrapped.__annotate__:
        return _function_hints(wrapped, evaluated)  # Copied by ``functools.wraps``.
    hints = _resolve_hints(function, module_names)
    modules = dict.fromkeys(hints, module_names)
    if wrapped is None:
        return hints, modules
    texts, wrapped_texts = (get_annotations(item, format=Format.FORWARDREF) for item in (function, wrapped))
    same = [name for name, text in texts.items() if isinstance(text, str) and wrapped_texts.get(name) is text]
    if not same:
        return hints, modules
    code = function.__code__
    declared = {*code.co_varnames[: code.co_argcount + code.co_kwonlyargcount], "return"}
    # Having all annotations of the wrapped function, including those of parameters that this one does not declare, shows that
    # they were copied.
    copied = wrapped_texts.keys() <= set(same) and not declared.issuperset(same)
    wrapped_hints, wrapped_modules = _function_hints(wrapped, evaluated)
    for name in same:
        own, original, origin = hints[name], wrapped_hints[name], wrapped_modules[name]
        # Python shares equal short strings, so for a parameter that both functions declare, either may have written it.
        if not copied and name in declared and own != original:
            if _is_unresolved(original):
                continue
            conflict = not _is_unresolved(own) and (_holds_dependency(own) or _holds_dependency(original))
            if conflict and not _means_the_same(str(texts[name]), module_names, origin):
                raise TypeError(
                    f"{texts[name]!r}, the annotation of {name!r}, means something else in {module_names['__name__']!r} "
                    f"than in {origin['__name__']!r}, where the wrapped function is"
                )
        hints[name], modules[name] = original, origin
    return hints, modules


def _evaluate_again(declaration: Any, name: str) -> object:
    """Evaluate one annotation anew, to find out whether that gives an equal result."""
    if inspect.isfunction(annotate := getattr(declaration, "__annotate__", None)):
        annotation = call_annotate_function(annotate, Format.FORWARDREF, owner=declaration).get(name)
        if not isinstance(annotation, str):
            return annotation
    return _resolve_hints(declaration, getattr(declaration, "__globals__", {})).get(name)


def _changing_parts(endpoint: Provider, name: str) -> set[_Path]:
    """Return which parts of a parameter's dependencies differ each time they are created, such as a random id."""
    changing: set[_Path] = set()
    for declaration in annotated_declarations(endpoint):
        with suppress(Exception):  # Some can be created only once, for example because they register a unique name.
            first, second = (_outer_dependency(_evaluate_again(declaration, name)) for _ in range(2))
            if first is not None and second is not None:
                changing |= _differences(first.provider, second.provider)
    return changing


def _means_the_same(text: str, *modules: dict[str, Any]) -> bool:
    """Return whether every name in an annotation refers to the same object in each module."""
    names = {node.id for node in ast.walk(ast.parse(text, mode="eval")) if isinstance(node, ast.Name)}
    return all(len({id(module.get(name)) for module in modules}) == 1 for name in names)


def _is_unresolved(annotation: object) -> bool:
    return isinstance(annotation, str) or _contains_forward_ref(annotation)


def _choose_annotation(
    declared: list[object],
    published: object,
    written: Callable[[], set[str]] | None,
    changing_parts: Callable[[], set[_Path]],
) -> object:
    """Choose a parameter's annotation from its declarations and the signature.

    Any of them can add a dependency, for example a decorator that sets ``__signature__``, but none can remove one, because
    it may be a permission check. An annotation that may hide a dependency is returned, and is then rejected.

    ``written`` returns the declarations as text. It is ``None`` if nothing replaced the signature.
    """
    dependencies = [item.provider for item in map(_outer_dependency, declared if written is None else [*declared, published]) if item]
    differences = set().union(*(_differences(dependencies[0], item) for item in dependencies[1:]))
    if differences and differences - changing_parts():
        raise TypeError("is annotated with different dependencies, in the function, its class, its decorators, or __signature__")
    text = _annotation_text(published)
    if text is not None and written is not None and _normal_text(text) not in written():
        declared = [*declared, published]  # Text from another module, which may name a dependency there.
    uncertain = [item for item in declared if _holds_dependency(item) is not False]
    if uncertain:
        # A plain type that is unknown is allowed for the request, so anything that may be a dependency goes first.
        return next((item for item in uncertain if not _is_only_a_type(item)), uncertain[0])
    # Another marker also counts wherever it is, so that a header is not read from the URL.
    first = next((item for item in declared if _has_marker(item)), declared[0] if declared else published)
    if text is not None:
        return first
    try:
        published_type, metadata = _flatten(published)
    except NameError:
        return published
    if _holds_dependency(published) or any(_contains_forward_ref(item) for item in metadata):
        return published
    return published if _has_marker(published) and not _is_unresolved(published_type) and not _has_marker(first) else first


def _has_marker(annotation: object) -> bool:
    return any(_is_marker(item) for item in _flatten(annotation)[1])


def _differences(first: object, second: object) -> set[_Path]:
    """Return where two dependencies differ, as far as that can be seen without running their code.

    The empty path stands for the dependency itself: another function or class.
    """
    if first is second:
        return set()
    parts, others = _describe(first), _describe(second)
    return {path for path in parts.keys() | others.keys() if path not in parts or path not in others or parts[path] != others[path]}


def _describe(dependency: object, *, inside_set: bool = False) -> dict[tuple[object, ...], object]:
    """Describe a dependency by its code and plain values. Of other objects it holds, such as locks, only the type counts.

    ``inside_set`` leaves out the contents of further sets, which may lead back to the first one.
    """
    parts: dict[tuple[object, ...], object] = {}
    pending: list[tuple[tuple[object, ...], Any, tuple[object, ...]]] = [((), dependency, ())]
    while pending and len(parts) < 1000:
        path, value, parents = pending.pop(0)
        kind = type(value)
        if kind in {str, bytes, int, float, bool, complex, NoneType} or issubclass(kind, Enum):
            parts[path] = kind, value
        elif issubclass(kind, str | int):
            parts[path] = kind.__module__, kind.__qualname__, str.__str__(value) if issubclass(kind, str) else int.__index__(value)
        elif kind.__module__ in {"datetime", "decimal", "fractions", "uuid", "re"}:
            parts[path] = kind, repr(value)
        elif kind is bytearray:
            parts[path] = kind, bytes(value)
        else:
            if issubclass(kind, type):
                plain = {name: item for name, item in value.__dict__.items() if type(item) in {str, int, float, bool} and name[:2] != "__"}
                parts[path] = value.__module__, value.__qualname__, plain
            else:
                code = value.__code__ if kind is FunctionType else value.__qualname__ if kind is BuiltinFunctionType else None
                parts[path] = kind.__module__, kind.__qualname__, code
            if len(path) < 10 and not any(value is item for item in parents) and not (inside_set and kind in {set, frozenset}):
                items = list(_contents(value).items())
                if kind in {set, frozenset}:  # Sets have no order.
                    items = list(enumerate(sorted((item for _index, item in items), key=_sort_key)))
                for key, item in items:
                    name = key if type(key) in {str, int} else repr(key) if isinstance(key, Enum) else type(key).__qualname__
                    pending.append(((*path, name), item, (*parents, value)))
    # What a partial or method calls is as important as a function given directly.
    head = dependency
    for _ in range(5):
        head = head.func if type(head) is functools.partial else head.__func__ if type(head) is MethodType else head
    if head is not dependency:
        parts[()] = parts[()], _describe(head)[()]
    return parts


def _sort_key(item: object) -> str:
    """Order the items of a set in the same way each time. Without that, objects in it seem to change by themselves."""
    return repr(item) if type(item) in {str, int, float} else repr(sorted(map(repr, _describe(item, inside_set=True).items())))


def _needs_body(annotation: object) -> bool:
    """Return whether only a request body can hold a value of this type."""
    kind, _metadata = _flatten(annotation)
    if get_origin(kind) in {Union, UnionType}:
        return all(_needs_body(item) for item in get_args(kind) if item is not NoneType)
    kind = get_origin(kind) or kind
    return isinstance(kind, type) and (is_dataclass(kind) or kind is UploadedFile or issubclass(kind, Mapping))


def _may_be_dependency(annotation: object) -> bool:
    return _holds_dependency(annotation) is not False and not _is_only_a_type(annotation)


def _is_only_a_type(annotation: object) -> bool:
    """Return whether an annotation, though unresolved, has no part that could be a dependency, apart from unknown aliases."""
    text = _annotation_text(annotation)
    if text is not None:
        for node in ast.walk(ast.parse(_normal_text(text), mode="eval")):
            if isinstance(node, ast.Call):
                return False
            is_annotated = isinstance(node, ast.Subscript) and ast.unparse(node.value).endswith("Annotated")
            if is_annotated and not all(isinstance(item, ast.Constant) for item in getattr(node.slice, "elts", [])[1:]):
                return False
        return True
    try:
        kind, metadata = _flatten(annotation)
        if any(_is_marker(item) or _contains_forward_ref(item) for item in metadata) or _has_nested_marker(kind, (Depends,), []):
            return False
    except NameError:
        return False
    return _annotation_text(kind) is None or _is_only_a_type(kind)


def _is_request(annotation: object) -> bool:
    """Return whether an unresolved annotation is ``Request``. Another name could stand for a dependency."""
    if not _is_only_a_type(annotation):
        return False
    kind = _flatten(annotation)[0]
    text = _annotation_text(kind)
    if text is None:
        return get_origin(kind) is Union and all(item is NoneType or _is_request(item) for item in get_args(kind))
    node = ast.parse(_normal_text(text), mode="eval").body
    if isinstance(node, ast.Subscript) and isinstance(node.slice, ast.Tuple):  # Annotated[Request, "text"]
        node = node.slice.elts[0]
    members = [node.left, node.right] if isinstance(node, ast.BinOp) else [node]
    names = [ast.unparse(item).rpartition(".")[2] for item in members if not (isinstance(item, ast.Constant) and item.value is None)]
    return names == ["Request"]


def _add_decorator_dependencies(
    endpoint: Provider, declared: dict[str, list[object]], evaluated: _Evaluated, parameters: Collection[str]
) -> None:
    """Add the dependencies that class-based decorators declare in ``__call__``.

    Python derives the signature from the function they wrap, so a dependency on another parameter would never run.
    """
    for item in [*signature_path(endpoint), *wrapped_functions(endpoint)]:
        call = getattr(type(item), "__call__", None)  # noqa: B004 - reads the method itself
        if inspect.isclass(item) or not inspect.isfunction(call) or not (hasattr(item, "__wrapped__") or hasattr(item, "__signature__")):
            continue
        for parameter in inspect.signature(call, annotation_format=Format.FORWARDREF).parameters.values():
            if _is_marker(parameter.default):
                raise TypeError(
                    f"The decorator {type(item).__name__!r} on {_callable_name(endpoint)!r} uses a marker as the default of "
                    f"{parameter.name!r}, where it would be ignored. Use Annotated[T, Depends(...)] and set __signature__."
                )
        for name, annotation in _function_hints(call, evaluated)[0].items():
            if not _may_be_dependency(annotation):
                continue
            if name not in parameters:
                raise TypeError(
                    f"The decorator {type(item).__name__!r} on {_callable_name(endpoint)!r} uses Depends() for {name!r}, which is not "
                    "part of the endpoint's signature and would be ignored. Add the parameter by setting __signature__."
                )
            if not any(annotation is other for other in declared.get(name, [])):
                declared.setdefault(name, []).append(annotation)


def _holds_dependency(annotation: object) -> bool | None:
    """Return whether an annotation has ``Depends()`` anywhere, or ``None`` if a part of it could not be resolved."""
    try:
        kind, metadata = _flatten(annotation)
        if any(_is_marker(item, Depends) for item in (kind, *metadata)) or _has_nested_marker(kind, (Depends,), []):
            return True
    except NameError:
        return None
    return None if _is_unresolved(kind) or any(_contains_forward_ref(item) for item in metadata) else False


def _outer_dependency(annotation: object) -> Depends | None:
    try:
        return next((item for item in _flatten(annotation)[1] if isinstance(item, Depends)), None)
    except NameError:
        return None


def _is_marker(item: object, *types: type) -> bool:
    """Return whether an object is a marker, or a marker class that someone forgot to call."""
    types = types or _MARKER_TYPES
    return isinstance(item, types) or any(item is kind for kind in types)


def _cell_value(cell: CellType) -> object:
    try:
        return cell.cell_contents
    except ValueError:
        return None


def _annotation_text(annotation: object) -> str | None:
    return annotation.__forward_arg__ if isinstance(annotation, ForwardRef) else annotation if isinstance(annotation, str) else None


def _normal_text(text: str) -> str:
    """Remove differences in spacing and quotes, also quotes around the whole annotation."""
    try:
        node = ast.parse(text.strip(), mode="eval").body
    except SyntaxError:
        return text
    return _normal_text(node.value) if isinstance(node, ast.Constant) and isinstance(node.value, str) else ast.unparse(node)


def _declared_texts(endpoint: Provider, name: str) -> set[str]:
    """Return a parameter's annotations as written, wherever it is declared."""
    texts: set[str] = set()
    for declaration in annotated_declarations(endpoint):
        fields = {field.alias or field.name: field.name for field in getattr(declaration, "__attrs_attrs__", ())}
        for item in declaration.__mro__[:-1] if inspect.isclass(declaration) else (declaration,):
            text = _written_annotations(item).get(fields.get(name, name))
            if text is not None:
                texts.add(_normal_text(text))
    return texts


def _flatten(annotation: object) -> tuple[object, list[object]]:
    """Return the type behind ``Annotated``, ``NewType``, and ``type`` aliases, and all metadata around it."""
    metadata: list[object] = []
    for _ in range(1000):
        if get_origin(annotation) is Annotated:
            annotation, *extra = get_args(annotation)
            metadata.extend(extra)
        elif isinstance(annotation, NewType):
            annotation = annotation.__supertype__
        elif is_type_alias(annotation):
            annotation = expand_type_alias(annotation)
        else:
            return annotation, metadata
    raise TypeError(f"The type alias {annotation} only refers to itself.")


def _split_marker(annotation: object, *, endpoint: Provider, parameter: str) -> tuple[object, ParameterMarker | None]:
    annotation, metadata = _flatten(annotation)
    markers = [Query() if item is Query else item for item in metadata if _is_marker(item)]
    misplaced = _is_marker(annotation)
    if misplaced or any(isinstance(item, type) for item in markers):
        raise TypeError(
            f"Parameter {parameter!r} on {_callable_name(endpoint)!r} uses a Flasgo marker incorrectly, so it would be ignored. "
            "Call the marker and put it in the metadata, e.g. Annotated[User, Depends(get_user)]."
        )
    if len(markers) > 1:
        raise TypeError(f"Parameter {parameter!r} on {_callable_name(endpoint)!r} has more than one Flasgo marker.")
    marker = cast("ParameterMarker | None", markers[0] if markers else None)
    # Below ``Depends()`` the type only describes the provider's result. Below another marker, only a dependency would be lost.
    ignored = _MARKER_TYPES if marker is None else (Depends,)
    if not isinstance(marker, Depends) and _has_nested_marker(annotation, ignored, []):
        raise TypeError(
            f"Parameter {parameter!r} on {_callable_name(endpoint)!r} nests a Flasgo marker inside another type, "
            "where it would be ignored. Put the marker on the outside, e.g. Annotated[str | None, Header()]."
        )
    return annotation, marker


def _has_nested_marker(annotation: object, types: tuple[type, ...], aliases: list[object]) -> bool:
    for member in get_args(annotation):
        if is_recursive_alias(member, aliases):
            continue
        item, metadata = _flatten(member)
        if isinstance(item, str) and item is not member:
            raise NameError(f"type alias for the string {item!r}")
        if any(_is_marker(meta, *types) for meta in metadata) or _has_nested_marker(item, types, aliases):
            return True
    return False


def _contains_forward_ref(annotation: object) -> bool:
    """Return whether a name in an annotation, its metadata, or a ``Depends()`` in it could not be resolved."""
    if isinstance(annotation, Depends):
        annotation = annotation.provider
    return isinstance(annotation, ForwardRef) or any(_contains_forward_ref(item) for item in get_args(annotation))


def websocket_parameter(endpoint: Provider, connection_type: type) -> str | None:
    """Find the WebSocket handler parameter that receives the connection: by its type, or by the name ``websocket``.

    Raises:
        TypeError: If a parameter uses ``Depends()``, which WebSocket handlers do not support.
    """
    _reject_ignored_attributes(endpoint)
    parameters = inspect.signature(endpoint, annotation_format=Format.FORWARDREF).parameters
    try:
        declared = _declared_annotations(endpoint, {})
    except Exception:
        if "websocket" not in parameters:
            raise
        declared = {}  # The name is enough, and annotations are not needed for anything else.
    with suppress(NameError):
        _add_decorator_dependencies(endpoint, declared, {}, parameters.keys())
    found: str | None = None
    for name, parameter in parameters.items():
        annotations = [*declared.get(name, []), _without_init_var(parameter.annotation)]
        if any(_may_be_dependency(item) for item in annotations):
            raise TypeError(
                f"Parameter {name!r} on {_callable_name(endpoint)!r} uses Depends(), which WebSocket handlers do not support. "
                "Call the function in the handler, or use authorize()."
            )
        if found is None and any(_is_connection(item, connection_type) for item in annotations):
            found = name
    return "websocket" if "websocket" in parameters else found


def _is_connection(annotation: object, connection_type: type) -> bool:
    with suppress(NameError):
        kind, _metadata = _flatten(annotation)
        members = get_args(kind) if get_origin(kind) is Union else (kind,)
        return any(item is connection_type or _annotation_text(item) == connection_type.__name__ for item in members)
    return False


def walk_bindings(plan: EndpointPlan) -> tuple[ParameterBinding, ...]:
    """Return all unique bindings in an endpoint dependency graph."""

    collected: list[ParameterBinding] = []
    seen: set[object] = set()

    def visit(current: EndpointPlan) -> None:
        endpoint_id = provider_key(current.endpoint)
        if endpoint_id in seen:
            return
        seen.add(endpoint_id)
        for binding in (*current.dependencies, *current.bindings):
            collected.append(binding)
            if binding.dependency is not None:
                visit(binding.dependency)

    visit(plan)
    return tuple(collected)


def _callable_name(value: Provider) -> str:
    return str(getattr(value, "__name__", value.__class__.__name__))


def binding_wire_name(binding: ParameterBinding) -> str:
    """Return the external name used by a query, header, or cookie binding."""

    marker = binding.marker
    if isinstance(marker, Query | Cookie):
        return marker.alias or binding.name
    if isinstance(marker, Header):
        return marker.alias or binding.name.replace("_", "-")
    return binding.name


def _validate_wire_name(value: str, *, kind: str) -> None:
    if not value or not HTTP_TOKEN_RE.fullmatch(value):
        raise ValueError(f"{kind} aliases must be non-empty HTTP token names without whitespace or separators.")


def _reject_reserved_header(value: str) -> None:
    if value.lower() not in _RESERVED_OPENAPI_HEADERS:
        return
    raise ValueError(
        f"Header name {value!r} is reserved by OpenAPI. Use request negotiation, Body()/Form(), "
        "an authentication backend, or Cookie() instead."
    )


def _contains_collection(annotation: object) -> bool:
    """Determine whether an annotation contains a list, set, or tuple type."""
    return is_collection_annotation(annotation)


def _validate_dependency_scopes(
    plan: EndpointPlan,
    *,
    parent_scope: str | None = None,
    _seen: set[tuple[int, str | None]] | None = None,
) -> None:
    """
    Validate dependency scope nesting throughout an endpoint plan.

    Parameters:
        plan (EndpointPlan): The dependency plan to validate.
        parent_scope (str | None): Scope inherited from the parent dependency.

    Raises:
        TypeError: If a request-scoped dependency depends on a function-scoped dependency.
    """
    seen = _seen if _seen is not None else set()
    key = (id(plan.endpoint), parent_scope)
    if key in seen:
        return
    seen.add(key)
    for binding in (*plan.dependencies, *plan.bindings):
        marker = binding.marker
        if not isinstance(marker, Depends) or binding.dependency is None:
            continue
        if parent_scope == "request" and marker.scope == "function":
            raise TypeError("A request-scoped dependency cannot depend on a function-scoped dependency.")
        _validate_dependency_scopes(binding.dependency, parent_scope=marker.scope, _seen=seen)
