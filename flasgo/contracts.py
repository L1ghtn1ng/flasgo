import inspect
import math
from collections.abc import Iterable, Mapping
from dataclasses import MISSING, dataclass, fields, is_dataclass
from dataclasses import field as dataclass_field
from datetime import date, datetime
from enum import Enum
from itertools import chain
from typing import Annotated, Any, Literal, Union, cast, get_args, get_origin
from uuid import UUID

from ._request import Request
from .params import _contains_forward_ref
from .response import Response, ResponseValue, to_response
from .validation import (
    RequestValidationError,
    ValidationBudget,
    _model_hints,
    _origin_and_args,
    _problem,
    to_jsonable,
    validate_value,
)

RESPONSE_WORK_MULTIPLIER = 100
RESPONSE_DEPTH_MULTIPLIER = 4
_CONTAINERS = (dict, list, tuple, set, frozenset, Mapping)
_SEQUENCES = (list, tuple, set, frozenset)

# What ``json.loads`` returns. Subclasses are not plain: they may be enum members, or dataclasses with private fields.
_PLAIN_TYPES = frozenset({str, int, bool, float, type(None), dict, list})
_STRING_KEYS = frozenset({str})
_EXACT_SCALARS = frozenset({str, int, bool})


@dataclass(slots=True, frozen=True)
class _Failure:
    error: Exception


@dataclass(slots=True)  # not frozen: one is built per container, and a frozen __init__ is several times slower
class _Projected:
    """A memoized projection: its result, the nodes it expands to in the output, and its height below its root."""

    result: Any
    size: int
    height: int


@dataclass(slots=True)
class _Memo:
    """State shared by one ``project_response`` call.

    ``entries`` maps (id(model), id(value)) to (model, value, _Projected or _Failure); holding the model and value keeps
    their ids from being reused while the projection runs. ``size`` counts the nodes of the output built so far,
    expanding every reuse of a memoized subtree, and ``deepest`` is the deepest nesting level reached in it.
    """

    entries: dict[tuple[int, int], tuple[object, object, _Projected | _Failure]] = dataclass_field(default_factory=dict)
    size: int = 0
    deepest: int = 0


class ResponseValidationError(Exception):
    """Application output did not satisfy its declared public response contract."""

    def __init__(self) -> None:
        super().__init__("Response does not satisfy the declared response model.")


def validate_response_model(model: object, *, _seen: set[type[Any]] | None = None) -> None:
    """
    Validate that a response model contains only supported response types.

    Raises:
        TypeError: If the model contains unresolved references, unsupported types, or mapping keys other than `str` or `Any`.
    """
    if _contains_forward_ref(model) or isinstance(model, str):
        raise TypeError("Response models must use resolved Python types.")
    if get_origin(model) is Annotated:
        validate_response_model(get_args(model)[0], _seen=_seen)
        return
    if is_dataclass(model) and isinstance(model, type):
        seen = _seen if _seen is not None else set()
        if model in seen:
            return
        seen.add(model)
        hints = _model_hints(model)
        for field in fields(model):
            if not field.name.startswith("_"):
                validate_response_model(hints.get(field.name, field.type), _seen=seen)
        return
    # Union members may carry unhashable Annotated metadata, so compare instead of hashing.
    if model in (
        Any,
        object,
        str,
        int,
        float,
        bool,
        dict,
        list,
        tuple,
        set,
        frozenset,
        None,
        type(None),
        date,
        datetime,
        UUID,
    ):
        return
    if isinstance(model, type) and issubclass(model, Enum):
        for member in model:
            validate_response_model(type(member.value), _seen=_seen)
        return
    origin = get_origin(model)
    if origin is Literal:
        for value in get_args(model):
            validate_response_model(type(value), _seen=_seen)
        return
    if origin in {list, tuple, set, frozenset, dict, Mapping, Union}:
        args = get_args(model)
        if origin in {dict, Mapping} and args and args[0] not in {str, Any}:
            raise TypeError("Response model mappings must use str or Any keys.")
        for member in args:
            if member is not Ellipsis:
                validate_response_model(member, _seen=_seen)
        return
    raise TypeError("Unsupported response model; use JSON types or a dataclass.")


def response_budget(request: Request | None) -> ValidationBudget:
    """
    Create the validation budget for projecting a handler's response.

    ``MAX_VALIDATION_WORK`` is sized for request input, so a response gets ``RESPONSE_WORK_MULTIPLIER`` times as much:
    enough for responses with hundreds of thousands of values, while still bounding the work a response shaped by request
    data can cause. It may also be ``RESPONSE_DEPTH_MULTIPLIER`` times as deep. Otherwise one client could send a value
    that is accepted, but then fails every response that contains it.

    Parameters:
        request (Request | None): The request providing the validation limits, or ``None`` for the default ones.

    Returns:
        ValidationBudget: The configured validation budget.
    """
    default = ValidationBudget()
    scope = request.scope if request is not None else {}
    return ValidationBudget(
        # Untyped input may be nested as deeply as MAX_JSON_NESTING, whatever the limit for typed input is.
        max_depth=max(int(scope.get("max_validation_depth", 0)), default.max_depth) * RESPONSE_DEPTH_MULTIPLIER,
        max_work=int(scope.get("max_validation_work", default.max_work)) * RESPONSE_WORK_MULTIPLIER,
        max_issues=int(scope.get("max_validation_issues", default.max_issues)),
    )


def project_response(model: object, value: object, budget: ValidationBudget) -> Any:
    """Project a response value according to its declared model.

    Parameters:
        model (object): The response model used for validation and conversion.
        value (object): The response value to project.
        budget (ValidationBudget): Limits applied during validation.

    Returns:
        Any: The validated and converted response value. It may share lists and dictionaries with ``value``.

    Raises:
        ResponseValidationError: If the value does not satisfy the model or validation fails.
    """
    try:
        return _project(model, value, budget, 0, _Memo())
    except Exception as exc:
        raise ResponseValidationError from exc


def contract_response(value: ResponseValue, model: object, request: Request) -> Response:
    """
    Convert a response value into a JSON response while applying its declared model, status, and headers.

    Parameters:
        value (ResponseValue): The response body, or a tuple containing the body, status, and optional headers.
        model (object): The declared response model used to validate and serialize the body.
        request (Request): The request providing response validation limits.

    Returns:
        Response: The constructed JSON response.

    Raises:
        ResponseValidationError: If `value` is already a response or its body violates the declared model.
    """
    if isinstance(value, Response):
        raise ResponseValidationError
    body = value
    status = 200
    headers = None
    if isinstance(value, tuple) and len(value) in {2, 3}:
        body, status = value[:2]
        headers = value[2] if len(value) == 3 else None
    payload = project_response(model, body, response_budget(request))
    response = Response.json(payload)
    return to_response((response, status, headers))


def _project(model: object, value: object, budget: ValidationBudget, depth: int, memo: _Memo) -> Any:
    """Project ``value`` once per (model, container) pair.

    Union members are tried in turn, so without the memo a recursive union model re-projects the same subtree for
    every member at every level: exponential in the nesting depth. A memoized subtree still counts toward the limits
    wherever it is reused: its expanded size toward the work limit, since ``Response.json`` writes it out at every
    occurrence, and its height toward the depth limit.
    """
    kind = type(value)
    if (
        (model is kind or model is Any)
        and (kind is str or kind is int or kind is bool or value is None or (kind is float and math.isfinite(cast(float, value))))
        and depth <= budget.max_depth
        and budget.work + 2 <= budget.max_work
        and memo.size < budget.max_work
    ):
        # An exact JSON scalar passes unchanged. Charge what the full path does: one unit here and one in
        # ``validate_value``. When any limit would be exceeded, the full path below raises the error.
        budget.work += 2
        memo.size += 1
        memo.deepest = max(memo.deepest, depth)
        return value
    size_before = memo.size
    if not isinstance(value, _CONTAINERS) and not (is_dataclass(value) and not isinstance(value, type)):
        try:
            result = _project_value(model, value, budget, depth, memo)
        except BaseException:
            memo.size = size_before
            raise
        _count_output(memo, budget, size=1, depth=depth, height=0)
        return result
    key = (id(model), id(value))
    cached = memo.entries.get(key)
    if cached is not None:
        entry = cached[2]
        if isinstance(entry, _Failure):
            raise entry.error
        _count_output(memo, budget, size=entry.size, depth=depth, height=entry.height)
        return entry.result
    deepest_before = memo.deepest
    memo.deepest = depth
    try:
        result = _project_value(model, value, budget, depth, memo)
    except RequestValidationError as exc:
        _restore(memo, size_before, deepest_before)
        if not any(issue.code == "validation_limit" for issue in exc.issues):
            memo.entries[key] = (model, value, _Failure(exc))
        raise
    except ResponseValidationError as exc:
        _restore(memo, size_before, deepest_before)
        memo.entries[key] = (model, value, _Failure(exc))
        raise
    except BaseException:
        _restore(memo, size_before, deepest_before)
        raise
    _count_output(memo, budget, size=1, depth=depth, height=0)
    projected = _Projected(result, memo.size - size_before, memo.deepest - depth)
    memo.deepest = max(deepest_before, memo.deepest)
    memo.entries[key] = (model, value, projected)
    return result


def _accepts_data(model: object, value: dict[Any, Any] | list[Any]) -> bool:
    """Return whether a model allows anything in a dictionary or list of this kind."""
    if model is Any or model is object or model is type(value) or model is inspect.Signature.empty:
        return True
    args = get_args(model)
    kinds = (dict, Mapping) if type(value) is dict else (list,)
    return bool(args) and get_origin(model) in kinds and (args[-1] is Any or args[-1] is object)


def _is_plain_data(value: dict[Any, Any] | list[Any], budget: ValidationBudget, depth: int, memo: _Memo) -> bool:
    """Return whether a value is what ``json.loads`` could have returned, so that it needs no conversion.

    A client may have chosen how much there is, and streams check it again for every subscriber. So this goes level by level
    instead of value by value. Its size counts toward the response budget, with every reuse of a shared object, since
    writing the response takes that long.
    """
    dicts, lists = ([value], []) if type(value) is dict else ([], [value])
    size = height = 0
    while dicts or lists:
        # Count a level before building it: one object that a response reuses can make it far larger than the request was.
        added = sum(map(len, dicts)) + sum(map(len, lists))
        size += added
        height += bool(added)
        if size > budget.max_work or depth + height > budget.max_depth:
            break
        if not _STRING_KEYS.issuperset(map(type, chain.from_iterable(dicts))):
            return False
        items = [*chain.from_iterable(lists), *chain.from_iterable(map(dict.values, dicts))]
        types = set(map(type, items))
        if not types <= _PLAIN_TYPES or (float in types and not all(math.isfinite(item) for item in items if type(item) is float)):
            return False
        dicts = [item for item in items if type(item) is dict] if dict in types else []
        lists = [item for item in items if type(item) is list] if list in types else []
    _count_output(memo, budget, size=size, depth=depth, height=height)
    return True


def _restore(memo: _Memo, size: int, deepest: int) -> None:
    """Drop the output counted by a projection attempt that failed (a union member that did not match)."""
    memo.size = size
    memo.deepest = deepest


def _count_output(memo: _Memo, budget: ValidationBudget, *, size: int, depth: int, height: int) -> None:
    """Count ``size`` output nodes reaching ``height`` levels below ``depth`` against the response budget."""
    if depth + height > budget.max_depth:
        raise _problem(("response",), "validation_limit", "Response projection exceeded the configured depth limit.")
    memo.size += size
    memo.deepest = max(memo.deepest, depth + height)
    if memo.size > budget.max_work:
        raise _problem(("response",), "validation_limit", "Response projection exceeded the configured work limit.")


def _all_exactly(model: object, values: Iterable[object]) -> bool:
    """Return whether a model is a simple type that every value has, so that none needs validation of its own."""
    return isinstance(model, type) and model in _EXACT_SCALARS and {model}.issuperset(map(type, values))


def _model_of(value: object) -> object:
    """Return the model that a value without a declared one is projected with."""
    if is_dataclass(value) and not isinstance(value, type):
        return type(value)
    if isinstance(value, Mapping):
        return dict
    if isinstance(value, _SEQUENCES):
        return list
    if isinstance(value, Enum):
        return Enum
    if value is None or isinstance(value, str | bool | int | float):
        return type(value)
    raise ResponseValidationError


def _project_value(model: object, value: object, budget: ValidationBudget, depth: int, memo: _Memo) -> Any:
    """
    Project a response value according to its declared model.

    Parameters:
        model (object): The response model to validate against.
        value (object): The response value to project.
        budget (ValidationBudget): Limits applied during validation.
        depth (int): Current nesting depth of the value.

    Returns:
        Any: The validated, JSON-serializable response value.

    Raises:
        ResponseValidationError: If the value does not satisfy the model.
    """
    budget.consume(location=("response",), depth=depth)
    if type(model) is not type and get_origin(model) is Annotated:
        model = get_args(model)[0]
    if type(value) in (dict, list):
        data = cast(dict[Any, Any] | list[Any], value)
        if _accepts_data(model, data) and _is_plain_data(data, budget, depth, memo):
            return data
    if model is Any or model is object or model is inspect.Signature.empty:
        model = _model_of(value)
    if isinstance(model, type) and is_dataclass(model):
        is_mapping = isinstance(value, Mapping)
        if not is_mapping and not (is_dataclass(value) and not isinstance(value, type)):
            raise ResponseValidationError
        hints = _model_hints(model)
        result = {}
        for field in fields(model):
            if field.name.startswith("_"):
                continue
            field_value = value.get(field.name, MISSING) if is_mapping else getattr(value, field.name, MISSING)
            if field_value is MISSING:
                if field.default is not MISSING:
                    field_value = field.default
                elif field.default_factory is not MISSING:
                    field_value = field.default_factory()
                else:
                    raise ResponseValidationError
            result[field.name] = _project(hints.get(field.name, field.type), field_value, budget, depth + 1, memo)
        return result
    origin, args = _origin_and_args(model)
    if origin is Union:
        # Try the dataclass members the value is an instance of first (its own class before its bases): projecting a
        # ``Dog`` through a structurally compatible ``Cat`` listed earlier would silently drop the ``Dog``'s fields.
        if is_dataclass(value) and not isinstance(value, type):
            mro = type(value).__mro__
            matching = sorted(
                (member for member in args if is_dataclass(member) and isinstance(member, type) and isinstance(value, member)),
                # A virtual subclass (``ABC.register``) matches without being in the MRO; keep those in declared order.
                key=lambda member: mro.index(member) if member in mro else len(mro),
            )
            args = (*matching, *(member for member in args if member not in matching))
        for member in args:
            if (
                value is None
                and (member is str or member is int or member is bool or member is float)
                and depth < budget.max_depth
                and budget.work + 2 <= budget.max_work
            ):
                # ``str | None`` with null: the scalar is certain to reject it, so charge its work without raising.
                budget.work += 2
                continue
            try:
                return _project(member, value, budget, depth + 1, memo)
            except RequestValidationError as exc:
                if any(issue.code == "validation_limit" for issue in exc.issues):
                    raise
            except ResponseValidationError:
                pass
        raise ResponseValidationError
    if (model if origin is None else origin) in {list, tuple, set, frozenset}:  # A model with arguments may be unhashable.
        if not isinstance(value, _SEQUENCES):
            raise ResponseValidationError
        if origin is tuple and args and args[-1] is not Ellipsis:
            if len(value) != len(args):
                raise ResponseValidationError
            return [_project(item_type, item, budget, depth + 1, memo) for item_type, item in zip(args, value, strict=True)]
        member = args[0] if args else Any
        if _all_exactly(member, value):
            _count_output(memo, budget, size=len(value), depth=depth, height=1 if value else 0)
            return list(value)
        return [_project(member, item, budget, depth + 1, memo) for item in value]
    if origin in {dict, Mapping} or model is dict:
        if not isinstance(value, Mapping):
            raise ResponseValidationError
        item_type = args[1] if args else Any
        if type(value) is dict and _STRING_KEYS.issuperset(map(type, value)) and _all_exactly(item_type, value.values()):
            _count_output(memo, budget, size=len(value), depth=depth, height=1 if value else 0)
            return value.copy()
        result = {}
        for key, item in value.items():
            if not isinstance(key, str):
                raise ResponseValidationError
            result[key] = _project(item_type, item, budget, depth + 1, memo)
        return result
    if model is Enum:
        return _project(Any, cast(Enum, value).value, budget, depth + 1, memo)
    return to_jsonable(validate_value(model, value, location=("response",), budget=budget))
