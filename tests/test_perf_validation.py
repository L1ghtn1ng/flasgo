"""Validation and response-projection fast paths must charge, accept, and reject exactly what full validation does.

The work totals below are fixed numbers on purpose: they are part of what MAX_VALIDATION_WORK means to a deployment.
"""

import math
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from enum import IntEnum, StrEnum
from typing import Annotated, Any
from uuid import UUID

import pytest

from flasgo.contracts import ResponseValidationError, _Memo, _project, project_response
from flasgo.validation import RequestValidationError, ValidationBudget, is_collection_annotation, to_jsonable, validate_value


@dataclass
class _Address:
    street: str
    zip: str | None = None


@dataclass
class _User:
    name: str
    age: int
    score: float
    nickname: str | None
    address: _Address
    tags: list[str] = field(default_factory=list)
    extra: dict[str, int] = field(default_factory=dict)
    _secret: str = "hidden"


class _Text(str):
    __slots__ = ()


class _Color(StrEnum):
    RED = "red"


class _Level(IntEnum):
    LOW = 1


_PAYLOAD = {
    "name": "ada",
    "age": 3,
    "score": 1.5,
    "nickname": None,
    "address": {"street": "s", "zip": None},
    "tags": ["a", "b"],
    "extra": {"k": 1},
}


def _codes(check: Callable[[], object]) -> list[tuple[tuple[str | int, ...], str]]:
    with pytest.raises(RequestValidationError) as caught:
        check()
    return [(issue.location, issue.code) for issue in caught.value.issues]


def test_request_work_and_depth_limits_trip_at_the_same_unit() -> None:
    budget = ValidationBudget()
    validate_value(list[_User], [_PAYLOAD], location=("body",), budget=budget)
    assert budget.work == 18

    for max_work in range(1, 18):
        limited = ValidationBudget(max_work=max_work)
        issues = _codes(lambda limited=limited: validate_value(list[_User], [_PAYLOAD], location=("body",), budget=limited))
        assert [code for _, code in issues] == ["validation_limit"]
        assert limited.work == max_work + 1
    validate_value(list[_User], [_PAYLOAD], location=("body",), budget=ValidationBudget(max_work=18))

    # The deepest value is the null member of ``address.zip``: list > user > address > union > member.
    validate_value(list[_User], [_PAYLOAD], location=("body",), budget=ValidationBudget(max_depth=4))
    assert _codes(lambda: validate_value(list[_User], [_PAYLOAD], location=("body",), budget=ValidationBudget(max_depth=3))) == [
        (("body", 0, "address", "zip"), "validation_limit")
    ]


def test_limit_errors_still_name_the_scalar_that_exceeded_them() -> None:
    assert _codes(lambda: validate_value(list[int], [1, 2, 3], location=("body",), budget=ValidationBudget(max_work=3))) == [
        (("body", 2), "validation_limit")
    ]
    assert _codes(lambda: validate_value(dict[str, int], {"a": 1}, location=("body",), budget=ValidationBudget(max_depth=0))) == [
        (("body", "a"), "validation_limit")
    ]


def test_response_work_size_and_depth_are_unchanged() -> None:
    user = validate_value(_User, _PAYLOAD, location=("body",))
    budget, memo = ValidationBudget(), _Memo()
    projected = _project(list[_User], [user, user], budget, 0, memo)
    assert projected == [_PAYLOAD, _PAYLOAD]
    # The repeated user is memoized: it costs no further work, but its expanded size still counts.
    # Lists and dictionaries of plain values count toward the size only.
    assert (budget.work, memo.size, memo.deepest) == (23, 31, 4)

    for limits in ({"max_work": 30}, {"max_depth": 3}):
        with pytest.raises(ResponseValidationError):
            project_response(list[_User], [user, user], ValidationBudget(**limits))
    project_response(list[_User], [user, user], ValidationBudget(max_work=31, max_depth=4))


@pytest.mark.parametrize("model", [float, Any, float | None, list[float]])
@pytest.mark.parametrize("value", [math.nan, math.inf, -math.inf])
def test_non_finite_numbers_are_rejected(model: object, value: float) -> None:
    payload = [value] if model == list[float] else value
    with pytest.raises(ResponseValidationError):
        project_response(model, payload, ValidationBudget())
    if model is not Any:
        with pytest.raises(RequestValidationError):
            validate_value(model, payload, location=("body",))


def test_lookalike_scalars_do_not_take_the_exact_path() -> None:
    assert _codes(lambda: validate_value(list[int], [1, True, 2.0, "3", None], location=("body",))) == [
        (("body", index), "type_error") for index in (1, 2, 3, 4)
    ]
    converted = validate_value(list[float], [1], location=("body",))
    assert isinstance(converted, list)
    assert type(converted[0]) is float
    for model, value in ((int, True), (bool, 1), (str, 1), (int, "1"), (float, True)):
        with pytest.raises(ResponseValidationError):
            project_response(model, value, ValidationBudget())
    # Enum members and scalar subclasses keep their existing treatment.
    assert type(project_response(Any, _Color.RED, ValidationBudget())) is str
    assert type(project_response(_Level, _Level.LOW, ValidationBudget())) is int
    assert type(project_response(str, _Text("x"), ValidationBudget())) is _Text


def test_null_against_optional_and_non_optional_unions() -> None:
    budget = ValidationBudget()
    assert validate_value(str | int | None, None, location=("body",), budget=budget) is None
    assert budget.work == 4
    budget = ValidationBudget()
    assert project_response(str | int | None, None, budget) is None
    assert budget.work == 7
    # Without a null member the scalars must not be skipped.
    assert _codes(lambda: validate_value(str | int, None, location=("body",))) == [(("body",), "type_error")]
    with pytest.raises(ResponseValidationError):
        project_response(str | int, None, ValidationBudget())


def test_issue_order_and_truncation_are_unchanged() -> None:
    bad = {"zz": 1, "name": 1, "age": "x", "nickname": 5, "address": {"street": None}, "tags": ["a", 2]}
    expected = [
        (("body", "zz"), "unknown_field"),
        (("body", "name"), "type_error"),
        (("body", "age"), "type_error"),
        (("body", "score"), "missing"),
        (("body", "nickname"), "type_error"),
        (("body", "address", "street"), "type_error"),
        (("body", "tags", 1), "type_error"),
    ]
    assert _codes(lambda: validate_value(_User, bad, location=("body",))) == expected
    truncated = _codes(lambda: validate_value(_User, bad, location=("body",), budget=ValidationBudget(max_issues=3)))
    assert truncated == [*expected[:2], (("body",), "too_many_errors")]


def test_private_fields_stay_private() -> None:
    user = validate_value(_User, _PAYLOAD, location=("body",))
    assert "hidden" not in repr(project_response(_User, user, ValidationBudget()))
    assert "hidden" not in repr(project_response(Any, [user], ValidationBudget()))
    assert "hidden" not in repr(to_jsonable({"users": [user]}))


def test_changing_a_dataclass_definition_takes_effect() -> None:
    @dataclass
    class Dynamic:
        a: int

    model: Any = Dynamic
    assert _codes(lambda: validate_value(model, {}, location=("body",))) == [(("body", "a"), "missing")]
    model.a = 5
    del model.__init__  # dataclass() keeps an __init__ that is already defined
    dataclass(model)  # the same class object, now with a default
    assert validate_value(model, {}, location=("body",)) == model(5)
    assert project_response(model, {}, ValidationBudget()) == {"a": 5}


def test_unresolved_forward_reference_is_picked_up_once_defined(monkeypatch: pytest.MonkeyPatch) -> None:
    namespace: dict[str, Any] = {"dataclass": dataclass, "__name__": __name__}
    exec("@dataclass\nclass Late:\n    item: Later\n    count: int\n", namespace)  # noqa: S102
    late = namespace["Late"]
    assert _codes(lambda: validate_value(late, {"item": 1, "count": "x"}, location=("body",))) == [
        (("body", "item"), "type_error"),
        (("body", "count"), "type_error"),
    ]
    namespace["Later"] = int
    # A failed resolution is kept for a second, so that a request with many objects does not repeat it for each of them.
    later = time.monotonic() + 1
    monkeypatch.setattr("flasgo.validation.time.monotonic", lambda: later)
    assert validate_value(late, {"item": 1, "count": 2}, location=("body",)) == late(1, 2)


def test_collection_annotations_are_still_detected() -> None:
    for annotation in (list[int], set[str], tuple[int, ...], list[int] | None, Annotated[list[int], "x"], Annotated[list[int] | None, "x"]):
        assert is_collection_annotation(annotation)
    for annotation in (int, str | None, dict[str, int], Annotated[int, "x"], UUID, _Color, Any, None):
        assert not is_collection_annotation(annotation)
    assert is_collection_annotation(list)


type _Page[T] = list[T]
type _Name = str


@dataclass
class _Listing:
    page: _Page[int]
    names: dict[str, _Name]
    first: _Name | None = None


def test_type_aliases_are_not_mistaken_for_ordinary_generics() -> None:
    """``_Page[int]`` has the same runtime type as ``list[int]``, which the fast paths recognise."""
    payload = {"page": [1, 2], "names": {"a": "b"}, "first": None}
    assert validate_value(_Listing, payload, location=("body",)) == _Listing([1, 2], {"a": "b"})
    assert is_collection_annotation(_Page[int])
    bad = {"page": [1, "2"], "names": {"a": 1}}
    assert _codes(lambda: validate_value(_Listing, bad, location=("body",))) == [
        (("body", "page", 1), "type_error"),
        (("body", "names", "a"), "type_error"),
    ]


def test_untyped_items_are_passed_through_and_still_limited() -> None:
    items = [1, None, "s", math.nan, [1], {"k": object()}]
    for annotation, value in ((list[Any], items), (dict[str, Any], dict(zip("abcdef", items, strict=True)))):
        budget = ValidationBudget(max_work=7)
        result = validate_value(annotation, value, location=("body",), budget=budget)
        assert budget.work == 7
        assert result == value
        for limits in ({"max_work": 6}, {"max_depth": 0}):
            assert [
                code
                for _, code in _codes(
                    lambda a=annotation, v=value, x=limits: validate_value(a, v, location=("body",), budget=ValidationBudget(**x))
                )
            ] == ["validation_limit"]
