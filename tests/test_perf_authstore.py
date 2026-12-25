"""The in-process rate limiter must count exactly the requests inside each rule's window, however it finds them."""

import asyncio
import math
import random
from collections import deque
from typing import SupportsIndex, override

import pytest

from flasgo import ratelimit as ratelimit_module
from flasgo._request import Request
from flasgo.ratelimit import RateLimitDecision, RateLimiter, RateLimitRule


def _reference_decision(rule: RateLimitRule, history: list[float], *, now: float) -> RateLimitDecision:
    """Decide by scanning every recorded request, independently of the limiter's own lookup."""
    recent = [timestamp for timestamp in history if timestamp > now - rule.window_seconds]
    if len(recent) >= rule.requests:
        wait = max(1, math.ceil(sorted(recent, reverse=True)[rule.requests - 1] + rule.window_seconds - now))
        return RateLimitDecision(allowed=False, limit=rule.requests, remaining=0, reset_after=wait, retry_after=wait)
    reset = max(1, math.ceil(min(recent, default=now) + rule.window_seconds - now))
    return RateLimitDecision(True, rule.requests, rule.requests - len(recent) - 1, reset, 0)


@pytest.mark.parametrize("requests", [1, 2, 3, 4, 5, 100])
@pytest.mark.parametrize("window", [0.5, 1, 2, 3, 10])
def test_decision_matches_a_full_scan_at_window_boundaries(requests: int, window: float) -> None:
    rule = RateLimitRule(requests, window_seconds=window)
    # Repeated timestamps, and entries exactly one window old, which no longer count.
    for history in ([], [10.0], [7.0, 8.0, 8.0, 9.0, 10.0], [0.0, 0.0, 0.0], [9.0, 9.0, 9.0, 9.5, 10.0]):
        assert RateLimiter._decide(rule, deque(history), now=10.0) == _reference_decision(rule, history, now=10.0)


class _RecordingDeque(deque[float]):
    """Remembers how far back entries were read; reaching the middle of a long deque is not free."""

    furthest = 0

    @override
    def __getitem__(self, index: SupportsIndex) -> float:
        position = index.__index__()
        self.furthest = max(self.furthest, -position if position < 0 else len(self) - position)
        return super().__getitem__(position)


@pytest.mark.parametrize("window", [2, 5_000, 20_000])
def test_a_low_limit_does_not_search_a_long_shared_history(window: int) -> None:
    rule = RateLimitRule(5, window_seconds=window)
    history = _RecordingDeque(float(second) for second in range(10_000))

    decision = RateLimiter._decide(rule, history, now=10_000.0)

    assert decision == _reference_decision(rule, list(history), now=10_000.0)
    assert 0 < history.furthest <= rule.requests


def test_shared_scope_decisions_match_a_full_scan(monkeypatch: pytest.MonkeyPatch) -> None:
    """Rules with different windows on one bucket see entries that are expired for one rule but live for another."""

    async def receive() -> dict[str, object]:
        return {"type": "http.request", "body": b"", "more_body": False}

    now = 0.0
    monkeypatch.setattr(ratelimit_module.time, "monotonic", lambda: now)
    rules = [RateLimitRule(3, window_seconds=1, scope="shared"), RateLimitRule(20, window_seconds=30, scope="shared")]
    req = Request({"headers": [], "client": ("127.0.0.1", 5000)}, receive)
    limiter = RateLimiter()
    history: list[float] = []
    outcomes: set[tuple[bool, ...]] = set()
    steps = random.Random(7)  # noqa: S311 - deterministic test input, not a secret

    async def run_checks() -> None:
        nonlocal now
        for _ in range(500):
            now += steps.choice([0.0, 0.0, 0.25, 0.5, 1.0, 5.0])
            decisions = await limiter.check_batch([(rule, "endpoint") for rule in rules], req)
            assert decisions == [_reference_decision(rule, history, now=now) for rule in rules]
            outcomes.add(tuple(decision.allowed for decision in decisions))
            if all(decision.allowed for decision in decisions):
                history.append(now)

    asyncio.run(run_checks())
    assert outcomes == {(True, True), (False, True), (True, False), (False, False)}
