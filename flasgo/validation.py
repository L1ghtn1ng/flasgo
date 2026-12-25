import inspect
import math
import re
import types
import weakref
from annotationlib import Format
from collections.abc import Mapping, Sequence
from dataclasses import MISSING, dataclass, fields, is_dataclass
from datetime import date, datetime
from enum import Enum
from typing import Annotated, Any, Literal, Union, cast, get_args, get_origin, get_type_hints
from uuid import UUID

from ._request import FormData, UploadedFile

type LocationPart = str | int

_LOCATION_PART_MAX_LENGTH = 64


def _safe_location_part(value: object) -> str:
    """Return a printable, bounded location component derived from request-controlled keys."""

    text = str(value)
    cleaned = "".join(char if 32 <= ord(char) < 127 else "?" for char in text)
    if len(cleaned) > _LOCATION_PART_MAX_LENGTH:
        cleaned = cleaned[:_LOCATION_PART_MAX_LENGTH] + "..."
    return cleaned


@dataclass(frozen=True, slots=True)
class ValidationIssue:
    location: tuple[LocationPart, ...]
    code: str
    message: str

    def as_dict(self) -> dict[str, object]:
        return {"location": list(self.location), "code": self.code, "message": self.message}


class RequestValidationError(Exception):
    def __init__(self, issues: Sequence[ValidationIssue]) -> None:
        self.issues = tuple(issues)
        super().__init__("Request validation failed.")


class FormValidationError(RequestValidationError):
    def __init__(self, issues: Sequence[ValidationIssue], form_data: FormData) -> None:
        self.form_data = form_data
        super().__init__(issues)

    @property
    def errors(self) -> dict[str, list[str]]:
        grouped: dict[str, list[str]] = {}
        for issue in self.issues:
            # Group by the form field, not a nested list index such as ("form", "tags", 0).
            field = str(issue.location[1]) if len(issue.location) > 1 else "__all__"
            grouped.setdefault(field, []).append(issue.message)
        return grouped


class _InvalidValue(Exception):
    def __init__(self, issues: Sequence[ValidationIssue]) -> None:
        self.issues = tuple(issues)


@dataclass(slots=True)
class ValidationBudget:
    """Shared per-request limits for typed validation work and error output."""

    max_depth: int = 64
    max_work: int = 10_000
    max_issues: int = 100
    work: int = 0

    def accept_exact(self, annotation: object, value: object, depth: int) -> bool:
        """Charge for and accept any value for ``Any``, or one that is exactly the plain scalar ``annotation``.

        This is the outcome of ``_validate_value`` for the bulk of a payload, without building an error location. It
        returns False, charging nothing, whenever full validation is needed, including when a limit would be exceeded.
        """
        if depth > self.max_depth or self.work >= self.max_work:
            return False
        if annotation is Any:
            self.work += 1
            return True
        if type(value) is not annotation:
            return False
        if annotation is str or annotation is int or annotation is bool or (annotation is float and math.isfinite(cast(float, value))):
            self.work += 1
            return True
        return False

    def consume(self, *, location: tuple[LocationPart, ...], depth: int) -> None:
        if depth > self.max_depth:
            raise _problem(
                location,
                "validation_limit",
                "Request validation exceeded the configured depth limit.",
            )
        self.work += 1
        if self.work > self.max_work:
            raise _problem(
                location,
                "validation_limit",
                "Request validation exceeded the configured work limit.",
            )


def validate_value(
    annotation: object,
    value: object,
    *,
    location: tuple[LocationPart, ...],
    budget: ValidationBudget | None = None,
) -> object:
    active_budget = budget or ValidationBudget()
    try:
        return _validate_value(
            annotation,
            value,
            location=location,
            from_text=False,
            budget=active_budget,
            depth=0,
        )
    except _InvalidValue as exc:
        raise RequestValidationError(exc.issues) from exc


def validate_text_values(
    annotation: object,
    values: Sequence[str],
    *,
    location: tuple[LocationPart, ...],
    budget: ValidationBudget | None = None,
) -> object:
    active_budget = budget or ValidationBudget()
    try:
        return _validate_text_values(annotation, values, location=location, budget=active_budget)
    except _InvalidValue as exc:
        raise RequestValidationError(exc.issues) from exc


def is_collection_annotation(annotation: object) -> bool:
    """Return whether an annotation contains a supported collection type."""

    origin, args = _origin_and_args(_unwrap_annotated(annotation))
    if origin in {list, set, tuple}:
        return True
    return any(is_collection_annotation(member) for member in args) if args else False


def validate_form_model(
    annotation: object,
    form: FormData,
    *,
    budget: ValidationBudget | None = None,
) -> object:
    active_budget = budget or ValidationBudget()
    if not is_dataclass(annotation) or not isinstance(annotation, type):
        raise RequestValidationError((ValidationIssue(("form",), "model_required", "Form() requires a dataclass model."),))
    values: dict[str, object] = {}
    issues: list[ValidationIssue] = []
    hints = _model_hints(annotation)
    input_fields = tuple(item for item in fields(annotation) if item.init)
    known = {item.name for item in input_fields}
    provided = dict.fromkeys([*form, *form.files])
    for name in provided:
        if name in known:
            continue
        if not extend_validation_issues(
            issues,
            (ValidationIssue(("form", _safe_location_part(name)), "unknown_field", "Unknown field."),),
            location=("form",),
            budget=active_budget,
        ):
            break
    for model_field in input_fields:
        if _issues_truncated(issues):
            break
        field_type = hints.get(model_field.name, model_field.type)
        file_annotation = _uploaded_file_annotation(field_type)
        file_origin = get_origin(file_annotation)
        raw_files = form.filelist(model_field.name)
        raw_values = form.getlist(model_field.name)
        if not raw_files and not raw_values:
            if model_field.default is not MISSING or model_field.default_factory is not MISSING:
                continue
            extend_validation_issues(
                issues,
                (ValidationIssue(("form", model_field.name), "missing", "Field is required."),),
                location=("form",),
                budget=active_budget,
            )
            continue
        try:
            if file_annotation is not None:
                if raw_values:
                    raise _problem(("form", model_field.name), "type_error", "Expected an uploaded file.")
                if file_origin in {list, set, tuple}:
                    values[model_field.name] = _file_collection_value(
                        file_annotation, file_origin, raw_files, location=("form", model_field.name)
                    )
                elif len(raw_files) == 1 and file_annotation is UploadedFile:
                    values[model_field.name] = raw_files[0]
                else:
                    raise _problem(("form", model_field.name), "type_error", "Expected one uploaded file.")
            else:
                values[model_field.name] = _validate_text_values(
                    field_type,
                    raw_values,
                    location=("form", model_field.name),
                    budget=active_budget,
                )
        except _InvalidValue as exc:
            if _has_validation_limit(exc.issues):
                raise FormValidationError(exc.issues, form) from exc
            extend_validation_issues(
                issues,
                exc.issues,
                location=("form",),
                budget=active_budget,
            )
    if issues:
        raise FormValidationError(issues, form)
    try:
        return annotation(**values)
    except (TypeError, ValueError) as exc:
        # A model's __post_init__ may reject a combination of individually valid fields.
        raise FormValidationError([ValidationIssue(("form",), "value_error", "Value is not valid for this model.")], form) from exc


def to_jsonable(value: object) -> object:
    """Convert supported values to JSON data without dataclass-private fields."""

    kind = type(value)
    if kind is str or kind is int or kind is float or kind is bool or value is None:
        return value
    if is_dataclass(value) and not isinstance(value, type):
        # Underscore-prefixed fields are private by convention and are never serialized.
        return {
            model_field.name: to_jsonable(getattr(value, model_field.name))
            for model_field in fields(value)
            if not model_field.name.startswith("_")
        }
    if isinstance(value, Enum):
        return to_jsonable(value.value)
    if isinstance(value, UUID):
        return str(value)
    if isinstance(value, date):  # also covers datetime
        return value.isoformat()
    if isinstance(value, Mapping):
        return {str(key): to_jsonable(item) for key, item in value.items()}
    if isinstance(value, (list, tuple, set, frozenset)):
        return [to_jsonable(item) for item in value]
    return value


def contains_uploaded_file(annotation: object, *, _seen: set[type[Any]] | None = None) -> bool:
    annotation = _unwrap_annotated(annotation)
    if annotation is UploadedFile:
        return True
    if is_dataclass(annotation) and isinstance(annotation, type):
        seen = _seen or set()
        if annotation in seen:
            return False
        seen.add(annotation)
        hints = _model_hints(annotation)
        return any(contains_uploaded_file(hints.get(item.name, item.type), _seen=seen) for item in fields(annotation) if item.init)
    return any(contains_uploaded_file(item, _seen=_seen) for item in get_args(annotation))


class SchemaRegistry:
    def __init__(self) -> None:
        self.schemas: dict[str, dict[str, Any]] = {}
        self._names: dict[tuple[type[Any], bool], str] = {}
        self._building: set[tuple[type[Any], bool]] = set()
        self.validation_error_name: str | None = None

    def schema_for(self, annotation: object, *, input_model: bool = False) -> dict[str, Any]:
        annotation = _unwrap_annotated(annotation)
        if annotation is inspect.Signature.empty or annotation is Any or annotation is object:
            return {}
        if annotation is str:
            return {"type": "string"}
        if annotation is int:
            return {"type": "integer"}
        if annotation is float:
            return {"type": "number"}
        if annotation is bool:
            return {"type": "boolean"}
        if annotation is bytes:
            return {"type": "string", "format": "binary"}
        if annotation is UUID:
            return {"type": "string", "format": "uuid"}
        if annotation is date:
            return {"type": "string", "format": "date"}
        if annotation is datetime:
            return {"type": "string", "format": "date-time"}
        if annotation is None or annotation is types.NoneType:
            return {"type": "null"}
        if annotation is UploadedFile:
            return {"type": "string", "format": "binary"}
        if isinstance(annotation, type) and issubclass(annotation, Enum):
            values = [member.value for member in annotation]
            base = _enum_type_schema(values, registry=self, input_model=input_model)
            return {**base, "enum": values}
        if is_dataclass(annotation) and isinstance(annotation, type):
            return self._dataclass_schema(annotation, input_model=input_model)

        origin = get_origin(annotation)
        args = get_args(annotation)
        if origin in {list, set}:
            schema: dict[str, Any] = {
                "type": "array",
                "items": self.schema_for(args[0] if args else Any, input_model=input_model),
            }
            if origin is set:
                schema["uniqueItems"] = True
            return schema
        if origin is tuple:
            if len(args) == 2 and args[1] is Ellipsis:
                return {
                    "type": "array",
                    "items": self.schema_for(args[0], input_model=input_model),
                }
            if args:
                return {
                    "type": "array",
                    "prefixItems": [self.schema_for(item, input_model=input_model) for item in args],
                    "minItems": len(args),
                    "maxItems": len(args),
                }
            return {"type": "array", "items": {}}
        if origin in {dict, Mapping}:
            value_type = args[1] if len(args) == 2 else Any
            return {
                "type": "object",
                "additionalProperties": self.schema_for(value_type, input_model=input_model),
            }
        if origin is Literal:
            values = list(args)
            base = _enum_type_schema(values, registry=self, input_model=input_model)
            return {**base, "enum": values}
        if origin is Union:
            return {"anyOf": [self.schema_for(arg, input_model=input_model) for arg in args]}
        return {}

    def _dataclass_schema(self, model: type[Any], *, input_model: bool) -> dict[str, Any]:
        """Build a reusable object schema for a dataclass model.

        Parameters:
                model (type[Any]): The dataclass type to represent.
                input_model (bool): Whether to generate an input schema that excludes non-initializable fields.

        Returns:
                dict[str, Any]: A reference to the generated schema component.
        """
        key = (model, input_model)
        name = self._component_name(model, input_model=input_model)
        if key in self._building or name in self.schemas:
            return {"$ref": f"#/components/schemas/{name}"}
        self._building.add(key)
        properties: dict[str, Any] = {}
        required: list[str] = []
        hints = _model_hints(model)
        for model_field in fields(model):
            if (input_model and not model_field.init) or (not input_model and model_field.name.startswith("_")):
                continue
            properties[model_field.name] = self.schema_for(
                hints.get(model_field.name, model_field.type),
                input_model=input_model,
            )
            if model_field.default is MISSING and model_field.default_factory is MISSING:
                required.append(model_field.name)
        schema: dict[str, Any] = {
            "type": "object",
            "properties": properties,
            "additionalProperties": False,
        }
        if required:
            schema["required"] = required
        self.schemas[name] = schema
        self._building.remove(key)
        return {"$ref": f"#/components/schemas/{name}"}

    def _component_name(self, model: type[Any], *, input_model: bool) -> str:
        key = (model, input_model)
        existing = self._names.get(key)
        if existing is not None:
            return existing
        base = model.__name__
        candidate = base
        index = 2
        while candidate in self.schemas or candidate in self._names.values():
            candidate = f"{base}{index}"
            index += 1
        self._names[key] = candidate
        return candidate


def _validate_value(
    annotation: object,
    value: object,
    *,
    location: tuple[LocationPart, ...],
    from_text: bool,
    budget: ValidationBudget,
    depth: int,
) -> object:
    budget.consume(location=location, depth=depth)
    if type(annotation) is not type:  # a plain class is never Annotated
        annotation = _unwrap_annotated(annotation)
    # Scalars first: they are the bulk of any payload and need none of the dataclass or typing introspection below.
    if annotation is str:
        if isinstance(value, str):
            return value
        raise _problem(location, "type_error", "Expected a string.")
    if annotation is bool:
        if isinstance(value, bool):
            return value
        if from_text and isinstance(value, str):
            normalized = value.lower()
            if normalized in {"true", "1", "on"}:
                return True
            if normalized in {"false", "0", "off"}:
                return False
        raise _problem(location, "type_error", "Expected a boolean.")
    if annotation is int:
        if isinstance(value, int) and not isinstance(value, bool):
            return value
        if from_text and isinstance(value, str) and _INTEGER_TEXT.fullmatch(value):
            try:
                return int(value, 10)
            except ValueError:
                pass
        raise _problem(location, "type_error", "Expected an integer.")
    if annotation is float:
        parsed: float | None = None
        try:
            # JSON integers are unbounded, so float() can overflow; treat that like any other non-finite number.
            if (isinstance(value, int | float) and not isinstance(value, bool)) or (
                from_text and isinstance(value, str) and _FLOAT_TEXT.fullmatch(value)
            ):
                parsed = float(value)
        except OverflowError, ValueError:
            parsed = None
        if parsed is not None and math.isfinite(parsed):
            return parsed
        raise _problem(location, "type_error", "Expected a finite number.")
    if annotation is Any or annotation is object or annotation is inspect.Signature.empty:
        return value
    if annotation is None or annotation is types.NoneType:
        if value is None:
            return None
        raise _problem(location, "type_error", "Expected null.")
    if isinstance(annotation, type) and is_dataclass(annotation):
        if isinstance(value, annotation):
            # Dependency providers hand back constructed models; rebuilding would copy managed resources.
            return value
        if not isinstance(value, Mapping):
            raise _problem(location, "type_error", "Expected an object.")
        mapped_value = cast(Mapping[str, object], value)
        hints = _model_hints(annotation)
        input_fields = [item for item in fields(annotation) if item.init]
        known = {item.name for item in input_fields}
        issues: list[ValidationIssue] = []
        for key in mapped_value:
            if key in known:
                continue
            if not extend_validation_issues(
                issues,
                (ValidationIssue((*location, _safe_location_part(key)), "unknown_field", "Unknown field."),),
                location=location,
                budget=budget,
            ):
                break
        kwargs: dict[str, object] = {}
        for model_field in input_fields:
            if issues and _issues_truncated(issues):
                break
            name = model_field.name
            if name not in mapped_value:
                if model_field.default is MISSING and model_field.default_factory is MISSING:
                    extend_validation_issues(
                        issues,
                        (ValidationIssue((*location, name), "missing", "Field is required."),),
                        location=location,
                        budget=budget,
                    )
                continue
            field_type = hints.get(name, model_field.type)
            item = mapped_value[name]
            if (field_type is Any or type(item) is field_type) and budget.accept_exact(field_type, item, depth + 1):
                kwargs[name] = item
                continue
            try:
                kwargs[name] = _validate_value(
                    field_type,
                    item,
                    location=(*location, name),
                    from_text=False,
                    budget=budget,
                    depth=depth + 1,
                )
            except _InvalidValue as exc:
                if _has_validation_limit(exc.issues):
                    raise
                extend_validation_issues(issues, exc.issues, location=location, budget=budget)
        if issues:
            raise _InvalidValue(issues)
        try:
            return annotation(**kwargs)
        except (TypeError, ValueError) as exc:
            # A model's __post_init__ may reject a combination of individually valid fields.
            raise _problem(location, "value_error", "Value is not valid for this model.") from exc

    origin, args = _origin_and_args(annotation)
    if origin is Union:
        failures: list[_InvalidValue] = []
        accepts_null = value is None and types.NoneType in args
        for member in args:
            if accepts_null and (member is str or member is int or member is bool or member is float):
                # ``str | None`` with null: the scalar is certain to reject it, so charge its work without raising.
                budget.consume(location=location, depth=depth + 1)
                continue
            try:
                return _validate_value(
                    member,
                    value,
                    location=location,
                    from_text=from_text,
                    budget=budget,
                    depth=depth + 1,
                )
            except _InvalidValue as exc:
                if _has_validation_limit(exc.issues):
                    raise
                if member is not types.NoneType:
                    failures.append(exc)
        if value is not None and len(failures) == 1:
            # ``Model | None`` with a non-null value: report the model's own field errors, not a generic mismatch.
            raise failures[0]
        raise _problem(location, "type_error", "Value does not match any allowed type.") from (failures[-1] if failures else None)
    if origin is Literal:
        # Compare types too: False == 0 and 1.0 == 1 must not satisfy Literal[0] or Literal[1].
        if any(value == allowed and type(value) is type(allowed) for allowed in args):
            return value
        if from_text and isinstance(value, str):
            for allowed in args:
                try:
                    converted = _validate_value(
                        type(allowed),
                        value,
                        location=location,
                        from_text=True,
                        budget=budget,
                        depth=depth + 1,
                    )
                except _InvalidValue:
                    continue
                if converted == allowed and type(converted) is type(allowed):
                    return converted
        raise _problem(location, "literal_error", f"Expected one of: {', '.join(map(str, args))}.")
    if origin in {list, set, tuple}:
        if not isinstance(value, list | tuple | set) or (origin is tuple and isinstance(value, set)):
            raise _problem(location, "type_error", "Expected an array.")
        fixed_tuple = origin is tuple and bool(args) and not (len(args) == 2 and args[1] is Ellipsis)
        if fixed_tuple and len(value) != len(args):
            raise _problem(location, "tuple_length", f"Expected exactly {len(args)} items.")
        item_type = args[0] if args else Any
        items: list[object] = []
        issues: list[ValidationIssue] = []
        for index, item in enumerate(value):
            if issues and _issues_truncated(issues):
                break
            member_type = args[index] if fixed_tuple else item_type
            if (member_type is Any or type(item) is member_type) and budget.accept_exact(member_type, item, depth + 1):
                items.append(item)
                continue
            try:
                items.append(
                    _validate_value(
                        member_type,
                        item,
                        location=(*location, index),
                        from_text=from_text,
                        budget=budget,
                        depth=depth + 1,
                    )
                )
            except _InvalidValue as exc:
                if _has_validation_limit(exc.issues):
                    raise
                extend_validation_issues(issues, exc.issues, location=location, budget=budget)
        if issues:
            raise _InvalidValue(issues)
        try:
            return _collection_value(origin, items)
        except TypeError as exc:
            # set[Model] with an unhashable (eq=True, non-frozen) dataclass item.
            raise _problem(location, "type_error", "Set items must be hashable.") from exc
    if origin in {dict, Mapping}:
        if not isinstance(value, Mapping):
            raise _problem(location, "type_error", "Expected an object.")
        key_type, item_type = args if len(args) == 2 else (str, Any)
        if key_type is not str:
            raise _problem(location, "type_error", "Only string-keyed mappings are supported.")
        result: dict[str, object] = {}
        issues = []
        for key, item in value.items():
            if issues and _issues_truncated(issues):
                break
            if (item_type is Any or type(item) is item_type) and budget.accept_exact(item_type, item, depth + 1):
                result[str(key)] = item
                continue
            try:
                result[str(key)] = _validate_value(
                    item_type,
                    item,
                    location=(*location, _safe_location_part(key)),
                    from_text=from_text,
                    budget=budget,
                    depth=depth + 1,
                )
            except _InvalidValue as exc:
                if _has_validation_limit(exc.issues):
                    raise
                # Report every bad value, as list and model validation do, not only the first.
                extend_validation_issues(issues, exc.issues, location=location, budget=budget)
        if issues:
            raise _InvalidValue(issues)
        return result

    if isinstance(annotation, type) and issubclass(annotation, Enum):
        if from_text and isinstance(value, str):
            for member in annotation:
                try:
                    converted = _validate_value(
                        type(member.value),
                        value,
                        location=location,
                        from_text=True,
                        budget=budget,
                        depth=depth + 1,
                    )
                except _InvalidValue:
                    continue
                if converted == member.value and type(converted) is type(member.value):
                    return member
        if isinstance(value, annotation):
            return value
        for member in annotation:
            # Enum(value) coerces across types (True -> IntEnum member 1), so require an exact-type match.
            if value == member.value and type(value) is type(member.value):
                return member
        raise _problem(location, "enum_error", "Value is not a valid enum member.")
    if annotation is UUID:
        if isinstance(value, UUID):
            return value
        try:
            if isinstance(value, str):
                return UUID(value)
        except ValueError as exc:
            raise _problem(location, "uuid_error", "Expected a UUID.") from exc
        raise _problem(location, "uuid_error", "Expected a UUID.")
    if annotation is date:
        if isinstance(value, date):
            return value
        if isinstance(value, str):
            try:
                return date.fromisoformat(value)
            except ValueError as exc:
                raise _problem(location, "date_error", "Expected an ISO date value.") from exc
        raise _problem(location, "date_error", "Expected an ISO date value.")
    if annotation is datetime:
        if isinstance(value, datetime):
            return value
        if isinstance(value, str):
            try:
                return datetime.fromisoformat(value)
            except ValueError as exc:
                raise _problem(location, "date_error", "Expected an ISO datetime value.") from exc
        raise _problem(location, "date_error", "Expected an ISO datetime value.")
    if annotation is UploadedFile and isinstance(value, UploadedFile):
        return value
    if isinstance(annotation, type) and isinstance(value, cast(type[Any], annotation)):
        return value
    # Never echo the annotation: it would expose internal type and module names to clients.
    raise _problem(location, "type_error", "Invalid value.")


def _validate_text_values(
    annotation: object,
    values: Sequence[str],
    *,
    location: tuple[LocationPart, ...],
    budget: ValidationBudget,
) -> object:
    annotation = _unwrap_annotated(annotation)
    args = get_args(annotation)
    if is_collection_annotation(annotation):
        return _validate_value(
            annotation,
            list(values),
            location=location,
            from_text=True,
            budget=budget,
            depth=0,
        )
    if len(values) != 1:
        raise _problem(location, "multiple_values", "Expected one value.")
    if values[0] == "" and _allows_none(annotation) and str not in args:
        return None
    return _validate_value(
        annotation,
        values[0],
        location=location,
        from_text=True,
        budget=budget,
        depth=0,
    )


def extend_validation_issues(
    issues: list[ValidationIssue],
    incoming: Sequence[ValidationIssue],
    *,
    location: tuple[LocationPart, ...],
    budget: ValidationBudget,
) -> bool:
    """Append issues without exceeding the configured response cardinality."""

    for issue in incoming:
        if len(issues) >= budget.max_issues - 1:
            if not _issues_truncated(issues):
                marker = (
                    issue
                    if issue.code == "too_many_errors"
                    else ValidationIssue(
                        location,
                        "too_many_errors",
                        "Additional validation errors were omitted.",
                    )
                )
                issues.append(marker)
            return False
        issues.append(issue)
    return True


def _has_validation_limit(issues: Sequence[ValidationIssue]) -> bool:
    return any(issue.code == "validation_limit" for issue in issues)


def _issues_truncated(issues: Sequence[ValidationIssue]) -> bool:
    return bool(issues and issues[-1].code == "too_many_errors")


def _allows_none(annotation: object) -> bool:
    return type(None) in get_args(annotation)


def _uploaded_file_annotation(annotation: object) -> object | None:
    annotation = _unwrap_annotated(annotation)
    if annotation is UploadedFile:
        return annotation
    origin = get_origin(annotation)
    args = get_args(annotation)
    if origin is Union:
        non_null = tuple(item for item in args if item not in {None, type(None)})
        if len(non_null) == 1:
            return _uploaded_file_annotation(non_null[0])
        return None
    if origin in {list, set, tuple} and any(contains_uploaded_file(item) for item in args):
        return annotation
    return None


def _file_collection_value(
    annotation: object,
    origin: object,
    files: Sequence[UploadedFile],
    *,
    location: tuple[LocationPart, ...],
) -> object:
    """Apply a file collection's declared tuple length and member types before building it."""
    args = get_args(annotation)
    fixed_tuple = origin is tuple and bool(args) and not (len(args) == 2 and args[1] is Ellipsis)
    if fixed_tuple and len(files) != len(args):
        raise _problem(location, "tuple_length", f"Expected exactly {len(args)} items.")
    item_type = args[0] if args else Any
    for index in range(len(files)):
        if not _accepts_uploaded_file(args[index] if fixed_tuple else item_type):
            raise _problem((*location, index), "type_error", "Expected an uploaded file.")
    return _collection_value(origin, files)


def _accepts_uploaded_file(annotation: object) -> bool:
    annotation = _unwrap_annotated(annotation)
    if annotation in {UploadedFile, Any, object}:
        return True
    return get_origin(annotation) is Union and any(_accepts_uploaded_file(item) for item in get_args(annotation))


def _collection_value(origin: object, values: Sequence[object]) -> object:
    if origin is set:
        return set(values)
    if origin is tuple:
        return tuple(values)
    return list(values)


_LITERAL_ALIAS = type(Literal[""])


def _unwrap_annotated(annotation: object) -> object:
    kind = type(annotation)
    if kind is type or kind is Union or kind is types.GenericAlias or kind is _LITERAL_ALIAS:  # never Annotated, and much cheaper to test
        return annotation
    return get_args(annotation)[0] if get_origin(annotation) is Annotated else annotation


def _origin_and_args(annotation: object) -> tuple[object, tuple[Any, ...]]:
    """Return ``get_origin(annotation), get_args(annotation)``, without those calls for the common annotation kinds."""
    if isinstance(annotation, type):
        return None, ()
    kind = type(annotation)
    if kind is types.GenericAlias:  # list[int], but not a typing or Callable alias
        alias = cast(types.GenericAlias, annotation)
        return alias.__origin__, alias.__args__
    if kind is Union:
        return Union, cast(types.UnionType, annotation).__args__
    if kind is _LITERAL_ALIAS:
        return Literal, cast(Any, annotation).__args__
    return get_origin(annotation), get_args(annotation)


# Plain ASCII decimal text only: int()/float() also accept "1_000", surrounding spaces, and non-ASCII digits.
_INTEGER_TEXT = re.compile(r"[+-]?[0-9]+")
_FLOAT_TEXT = re.compile(r"[+-]?(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)(?:[eE][+-]?[0-9]+)?")
_MODEL_HINTS: weakref.WeakKeyDictionary[type[Any], dict[str, object]] = weakref.WeakKeyDictionary()


def _model_hints(model: type[Any]) -> dict[str, object]:
    """Resolve a model's field annotations, caching complete resolutions per class.

    One unresolvable annotation (for example a name imported only under ``TYPE_CHECKING``) must not discard the
    others, so fall back to ``FORWARDREF`` and leave only that field as a ``ForwardRef``.
    """
    cached = _MODEL_HINTS.get(model)
    if cached is not None:
        return cached
    try:
        hints = get_type_hints(model, include_extras=True)
    except NameError, TypeError:
        try:
            # Partial results are not cached: the missing name may be defined later in the module.
            return get_type_hints(model, include_extras=True, format=Format.FORWARDREF)
        except NameError, TypeError:
            return {}
    _MODEL_HINTS[model] = hints
    return hints


def _enum_type_schema(
    values: list[object],
    *,
    registry: SchemaRegistry,
    input_model: bool,
) -> dict[str, Any]:
    if not values or len({type(value) for value in values}) != 1:
        return {}
    return registry.schema_for(type(values[0]), input_model=input_model)


def _problem(location: tuple[LocationPart, ...], code: str, message: str) -> _InvalidValue:
    return _InvalidValue((ValidationIssue(location, code, message),))
