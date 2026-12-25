"""Cases that no existing test distinguishes from a broken fast path."""

import asyncio
import copy
from collections import deque
from dataclasses import dataclass
from typing import Any

import pytest

from flasgo import NDJSONResponse, Response
from flasgo._request import _parse_multipart_form, _sanitize_filename
from flasgo._threads import WorkerThreads
from flasgo.contracts import ResponseValidationError, project_response
from flasgo.di import DependencyContext
from flasgo.ratelimit import RateLimiter, RateLimitRule
from flasgo.response import ResponseHeaders
from flasgo.validation import RequestValidationError, ValidationBudget, validate_value


def test_filename_drops_del() -> None:
    assert _sanitize_filename("a\x7fb\x01.txt") == "ab.txt"


def test_bare_lf_part_without_a_blank_line_does_not_read_into_the_next_part() -> None:
    body = b'--B\nContent-Disposition: form-data; name="a"\n--B\nContent-Disposition: form-data; name="b"\n\nx\n--B--\n'
    form = _parse_multipart_form(body, "B", max_parts=9, max_fields=9)
    assert (form["a"], form["b"]) == ("", "x")


def test_projection_of_non_null_scalars_through_a_union() -> None:
    assert project_response(int | None, 5, ValidationBudget()) == 5
    assert project_response(dict[str, int | str], {"a": 1, "b": "x"}, ValidationBudget()) == {"a": 1, "b": "x"}


def test_projection_limits_apply_to_trailing_scalars() -> None:
    project_response(list[int], [1, 2], ValidationBudget(max_work=3, max_depth=1))
    with pytest.raises(ResponseValidationError):
        project_response(list[int], [1, 2], ValidationBudget(max_work=2))
    with pytest.raises(ResponseValidationError):
        project_response(list[int], [1], ValidationBudget(max_depth=0))


def test_projection_size_limit_applies_to_a_trailing_scalar_after_reuse() -> None:
    shared = [1] * 10  # each reuse adds output nodes but no work, so only the size limit trips
    value = [shared, shared, shared, 1]
    project_response(list[Any], value, ValidationBudget(max_work=35))
    with pytest.raises(ResponseValidationError):
        project_response(list[Any], value, ValidationBudget(max_work=34))


def test_scalar_model_fields_count_one_level_deeper() -> None:
    @dataclass
    class Model:
        a: int

    validate_value(Model, {"a": 1}, location=("body",), budget=ValidationBudget(max_depth=1))
    with pytest.raises(RequestValidationError):
        validate_value(Model, {"a": 1}, location=("body",), budget=ValidationBudget(max_depth=0))


def test_reset_ignores_entries_that_left_a_shorter_window() -> None:
    decision = RateLimiter._decide(RateLimitRule(5, window_seconds=10), deque([1.0, 18.0]), now=20.0)
    assert (decision.remaining, decision.reset_after) == (3, 8)


def test_ndjson_keeps_utf8_text() -> None:
    async def items() -> Any:
        yield {"a": "é"}

    sent: list[Any] = []

    async def send(message: Any) -> None:
        sent.append(message)

    asyncio.run(NDJSONResponse(items()).send(send))
    assert sent[1]["body"] == '{"a":"é"}\n'.encode()


def test_one_shot_items_iterator_is_fully_validated() -> None:
    class Lazy(ResponseHeaders):
        def items(self) -> Any:
            yield from super().items()

    response = Response.text("ok")
    response.headers = Lazy({"x": "a\r\nb"})
    with pytest.raises(ValueError, match="Invalid header value"):
        response.prepare()


def test_scope_stacks_accept_cleanup_callbacks_directly() -> None:
    ran = []

    async def run() -> None:
        async def close() -> None:
            ran.append(1)

        context = DependencyContext(WorkerThreads().for_request())
        context.request_stack.push_async_callback(close)
        await context.close_request()

    asyncio.run(run())
    assert ran == [1]
    assert copy.copy(DependencyContext(WorkerThreads().for_request())).request_stack is not None
    assert copy.copy(DependencyContext(WorkerThreads().for_request()).request_stack) is not None
