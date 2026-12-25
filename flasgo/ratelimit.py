import asyncio
import heapq
import inspect
import math
import time
from bisect import bisect_right
from collections import Counter, deque
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from typing import Any, Protocol, cast

from ._callables import add_outer_rule, underlying_callables
from ._clients import client_key, wider_client_key
from ._request import Request
from ._threads import call_returns_immediately
from .response import Response

_RULES_ATTR = "__flasgo_rate_limits__"
# Request scope entry with a SharedScope for each rate-limit scope that routes share.
SHARED_SCOPES_KEY = "flasgo.rate_limit_scopes"
_UNKNOWN_QUOTA = 2**31
_NETWORKS = "\0networks"
_COMPLETE_ATTR = "__flasgo_rate_limits_complete__"

# The times of a network's requests, and the last time that still counts.
type _Earlier = tuple[deque[float], float]
type RateLimitKeyFunc = Callable[[Request], str | None]


@dataclass(frozen=True, slots=True)
class RateLimitRule:
    """Per-client sliding-window rate limit for one or more routes."""

    requests: int
    window_seconds: float
    scope: str | None = None
    key_func: RateLimitKeyFunc | None = None

    def __post_init__(self) -> None:
        """
        Validate rate-limit configuration values.

        Raises:
            ValueError: If the request count or window duration is invalid, or if the
                scope is blank.
        """
        if isinstance(self.requests, bool) or not isinstance(self.requests, int) or self.requests <= 0:
            raise ValueError("Rate limit requests must be greater than 0.")
        if isinstance(self.window_seconds, bool) or not math.isfinite(self.window_seconds) or self.window_seconds <= 0:
            raise ValueError("Rate limit window_seconds must be greater than 0.")
        if self.scope is not None and not self.scope.strip():
            raise ValueError("Rate limit scope must not be empty.")
        if self.key_func is not None and call_returns_immediately(self.key_func):
            raise TypeError("A rate limit key_func must be a plain function, not an async or generator function: its result is the key.")


@dataclass(frozen=True, slots=True)
class SharedScope:
    """The longest window and largest quota of the rules that share a scope.

    No rule looks further back than its own window or at more requests than its own quota, so older entries can go.
    """

    window_seconds: float
    requests: int

    @classmethod
    def of(cls, rule: RateLimitRule) -> SharedScope:
        return cls(rule.window_seconds, rule.requests)

    def merge(self, other: SharedScope | None) -> SharedScope:
        if other is None:
            return self
        return SharedScope(max(self.window_seconds, other.window_seconds), max(self.requests, other.requests))


@dataclass(frozen=True, slots=True)
class RateLimitDecision:
    """Result returned by RateLimiter.check for one rule evaluation."""

    allowed: bool
    limit: int
    remaining: int
    reset_after: int
    retry_after: int


class RateLimitBackend(Protocol):
    async def check_batch(self, rules: list[tuple[RateLimitRule, str]], req: Request) -> list[RateLimitDecision]:
        """
        Evaluate multiple rate-limit rules atomically for a request.

        Parameters:
                rules (list[tuple[RateLimitRule, str]]): Rate-limit rules paired with their client keys.
                req (Request): The incoming request.

        Returns:
                list[RateLimitDecision]: One decision for each supplied rule.
        """


class RateLimiter:
    """In-process sliding-window limiter keyed by route scope and client identity.

    This stores recent request timestamps only. It is intentionally small and
    dependency-free for single-process apps and tests; production deployments
    with multiple workers should use a shared edge or storage-backed limiter.
    """

    def __init__(self, *, max_keys: int = 10_000) -> None:
        if isinstance(max_keys, bool) or not isinstance(max_keys, int) or max_keys <= 0:
            raise ValueError("RateLimiter max_keys must be a positive integer.")
        self.max_keys = max_keys
        self._buckets: dict[tuple[str, str], deque[float]] = {}
        self._bucket_windows: dict[tuple[str, str], float] = {}
        # The last request of the client's network from before a bucket was created, if those count for the client as well.
        self._bucket_starts: dict[tuple[str, str], float] = {}
        # The last request of each network that counts for such a client. Until they expire, those up to there are all kept.
        self._handed_over: dict[tuple[str, str], float] = {}
        # Min-heap of (expiry, bucket) with lazy deletion: an entry is stale once its bucket was extended, widened,
        # or removed. It finds expired buckets and the exact next expiry without scanning every bucket.
        # One heap per scope, whose capacity is separate so that filling one route's table cannot block the others.
        self._expiries: dict[str, list[tuple[float, tuple[str, str]]]] = {}
        self._scope_sizes: Counter[str] = Counter()
        # The largest quota seen for each scope. Buckets keep no more requests than that.
        self._scope_limits: dict[str, int] = {}
        self._lock = asyncio.Lock()

    async def check(self, rule: RateLimitRule, req: Request, *, endpoint_id: str) -> RateLimitDecision:
        """Evaluate one rule with the same bucket semantics as :meth:`check_batch`.

        Buckets can be shared through ``scope`` by rules with different windows, so expiry must honour the longest
        window ever applied to the bucket rather than this rule's window.
        """
        return (await self.check_batch([(rule, endpoint_id)], req))[0]

    async def check_batch(
        self,
        rules: list[tuple[RateLimitRule, str]],
        req: Request,
    ) -> list[RateLimitDecision]:
        """Check multiple rate limit rules atomically.

        Performs read-only evaluation for all rules first, and only appends
        timestamps if every rule would allow the request. This prevents earlier
        passing rules from consuming quota if a later rule denies.

        Args:
            rules: List of (rule, endpoint_id) tuples to check
            req: The incoming request

        Returns:
            List of RateLimitDecision objects, one per rule
        """
        if not rules:
            return []

        now = time.monotonic()

        async with self._lock:
            entries: list[tuple[tuple[str, str], RateLimitRule]] = []
            by_address: set[tuple[str, str]] = set()
            for rule, endpoint_id in rules:
                identity, is_address = rate_limit_identity(rule, req)
                bucket_key = (rule.scope or endpoint_id, identity)
                entries.append((bucket_key, rule))
                if is_address:
                    by_address.add(bucket_key)
            if full := self._full_scopes(entries, now):
                # Count new clients by their wider network instead, so that one network cannot shut out all the others.
                entries = [
                    (network_bucket(key) if key in by_address and key[0] in full and key not in self._buckets else key, rule)
                    for key, rule in entries
                ]
                if still_full := self._full_scopes(entries, now):
                    # Room in either scope is enough.
                    next_expiry = max(min(expiry, full.get(scope.removesuffix(_NETWORKS), expiry)) for scope, expiry in still_full.items())
                    req.scope["flasgo.rate_limit_capacity"] = True
                    return [self._capacity_decision(rule, next_expiry=next_expiry, now=now) for _bucket_key, rule in entries]

            # Each bucket keeps history for the longest window any rule has applied to it.
            windows: dict[tuple[str, str], float] = {}
            limits: dict[tuple[str, str], int] = {}
            for bucket_key, rule in entries:
                shared = shared_scope(rule, req)
                windows[bucket_key] = max(windows.get(bucket_key, self._bucket_windows.get(bucket_key, 0.0)), shared.window_seconds)
                self._scope_limits[bucket_key[0]] = max(self._scope_limits.get(bucket_key[0], 0), shared.requests)
                limits[bucket_key] = self._scope_limits[bucket_key[0]]
            buckets = {bucket_key: self._buckets.get(bucket_key, deque()) for bucket_key in windows}
            for bucket_key, request_times in buckets.items():
                cutoff = now - windows[bucket_key]
                while request_times and request_times[0] <= cutoff:
                    request_times.popleft()

            earlier = {key: self._earlier_requests(key, times, now) for key, times in buckets.items() if key in by_address}
            decisions = [self._decide(rule, buckets[key], now=now, earlier=earlier.get(key)) for key, rule in entries]
            if all(decision.allowed for decision in decisions):
                for bucket_key, request_times in buckets.items():
                    if not request_times:
                        self._bucket_starts.pop(bucket_key, None)
                        if (inherited := earlier.get(bucket_key)) is not None:
                            self._bucket_starts[bucket_key] = self._handed_over[network_bucket(bucket_key)] = inherited[1]
                    kept_until = self._handed_over.get(bucket_key)
                    # After those handed over, even if the clock has not moved, because it does not count for those clients.
                    request_times.append(now if kept_until is None or kept_until < now else math.nextafter(kept_until, math.inf))
                    kept = 0 if kept_until is None else bisect_right(request_times, kept_until)
                    while len(request_times) - kept > limits[bucket_key]:
                        del request_times[kept]
                    if bucket_key not in self._buckets:
                        self._scope_sizes[bucket_key[0]] += 1
                    self._buckets[bucket_key] = request_times
                    self._bucket_windows[bucket_key] = windows[bucket_key]
                    self._track_expiry(bucket_key)
            else:
                for bucket_key in buckets.keys() & self._buckets.keys():
                    if self._bucket_windows.get(bucket_key) != windows[bucket_key]:
                        self._bucket_windows[bucket_key] = windows[bucket_key]
                        self._track_expiry(bucket_key)
            return decisions

    def _full_scopes(self, entries: list[tuple[tuple[str, str], RateLimitRule]], now: float) -> dict[str, float]:
        """Return the scopes without room for the new buckets these entries need, and when each next frees some."""
        full: dict[str, float] = {}
        for scope in {key[0] for key, _rule in entries if key not in self._buckets}:
            if self._lacks_room(scope, entries):
                next_expiry = self._expire(scope, now)
                if self._lacks_room(scope, entries):
                    full[scope] = next_expiry
        return full

    def _lacks_room(self, scope: str, entries: list[tuple[tuple[str, str], RateLimitRule]]) -> bool:
        new = {key for key, _rule in entries if key[0] == scope and key not in self._buckets}
        return bool(new) and self._scope_sizes[scope] + len(new) > self.max_keys

    def _earlier_requests(self, bucket_key: tuple[str, str], request_times: deque[float], now: float) -> _Earlier | None:
        """Return the requests counted for the client's network before the client had a bucket of its own.

        They count for the client too, or it would get a second quota as soon as there is room for its bucket. What its
        neighbours do afterwards does not concern it.
        """
        networks = bucket_key[0] + _NETWORKS
        if not self._scope_sizes.get(networks):
            return None  # The usual case: the scope has not been full recently.
        until = self._bucket_starts.get(bucket_key)
        if request_times and until is None:
            return None
        self._expire(networks, now)
        network_times = self._buckets.get(network_bucket(bucket_key))
        if not network_times:
            return None
        return network_times, until if request_times and until is not None else network_times[-1]

    @staticmethod
    def _decide(rule: RateLimitRule, request_times: deque[float], *, now: float, earlier: _Earlier | None = None) -> RateLimitDecision:
        # Timestamps are appended in ascending order, so the entries still inside this rule's window form a suffix. Only the
        # newest ``rule.requests`` entries can matter. Looking no further back keeps a rule with a low limit cheap on a
        # shared scope with a long history, because a deque reaches an entry by walking there from the nearest end.
        cutoff = now - rule.window_seconds
        total = len(request_times)
        if total >= rule.requests and request_times[-rule.requests] > cutoff:
            # A shared scope can hold more entries than this rule allows; the request becomes possible once
            # enough of them expire to bring the count below the limit, not when the oldest one expires.
            retry_after = _seconds_until(request_times[-rule.requests] + rule.window_seconds, now=now)
            return RateLimitDecision(allowed=False, limit=rule.requests, remaining=0, reset_after=retry_after, retry_after=retry_after)
        first_recent = bisect_right(request_times, cutoff, lo=max(0, total - rule.requests))
        recent_count = total - first_recent
        oldest = request_times[first_recent] if recent_count else now
        if earlier is not None:
            network_times, until = earlier
            end = bisect_right(network_times, until)
            start = bisect_right(network_times, cutoff, lo=max(0, end - rule.requests), hi=end)
            missing = rule.requests - recent_count
            if end - start >= missing:
                retry_after = _seconds_until(network_times[end - missing] + rule.window_seconds, now=now)
                return RateLimitDecision(allowed=False, limit=rule.requests, remaining=0, reset_after=retry_after, retry_after=retry_after)
            if end > start:
                oldest = network_times[start]
                recent_count += end - start
        return RateLimitDecision(
            allowed=True,
            limit=rule.requests,
            remaining=max(0, rule.requests - recent_count - 1),
            reset_after=_seconds_until(oldest + rule.window_seconds, now=now),
            retry_after=0,
        )

    def _bucket_expiry(self, key: tuple[str, str]) -> float | None:
        request_times = self._buckets.get(key)
        if not request_times:
            return None
        return request_times[-1] + self._bucket_windows.get(key, 86_400)

    def _track_expiry(self, key: tuple[str, str]) -> None:
        """Record a bucket's current expiry; any earlier heap entry for it becomes stale."""
        heap = self._expiries.setdefault(key[0], [])
        expiry = self._bucket_expiry(key)
        if expiry is not None:
            heapq.heappush(heap, (expiry, key))
        if len(heap) > 2 * self._scope_sizes[key[0]] + 1024:
            # Every request pushes an entry, so rebuild from live buckets before stale entries pile up.
            live: list[tuple[float, tuple[str, str]]] = []
            for bucket_key in {bucket_key for _expiry, bucket_key in heap}:
                bucket_expiry = self._bucket_expiry(bucket_key)
                if bucket_expiry is None:
                    self._remove_bucket(bucket_key)
                else:
                    live.append((bucket_expiry, bucket_key))
            heapq.heapify(live)
            self._expiries[key[0]] = live

    def _expire(self, scope: str, now: float) -> float:
        """Remove a scope's expired buckets and return its exact earliest remaining expiry (``inf`` if none)."""
        heap = self._expiries.get(scope, [])
        while heap:
            expiry, key = heap[0]
            if key in self._buckets and not self._buckets[key]:
                # Trimmed empty without a new request: it holds no quota, so free its capacity.
                heapq.heappop(heap)
                self._remove_bucket(key)
                continue
            if self._bucket_expiry(key) != expiry:
                heapq.heappop(heap)
                continue
            if expiry > now:
                return expiry
            heapq.heappop(heap)
            self._remove_bucket(key)
        return math.inf

    def _remove_bucket(self, key: tuple[str, str]) -> None:
        if self._buckets.pop(key, None) is not None:
            self._scope_sizes[key[0]] -= 1
        self._bucket_windows.pop(key, None)
        self._bucket_starts.pop(key, None)
        self._handed_over.pop(key, None)

    @staticmethod
    def _capacity_decision(rule: RateLimitRule, *, next_expiry: float, now: float) -> RateLimitDecision:
        retry_after = _seconds_until(next_expiry, now=now) if math.isfinite(next_expiry) else 1
        return RateLimitDecision(
            allowed=False,
            limit=rule.requests,
            remaining=0,
            reset_after=retry_after,
            retry_after=retry_after,
        )


def rate_limit[T: Callable[..., Any]](
    requests: int,
    *,
    per: float,
    scope: str | None = None,
    key_func: RateLimitKeyFunc | None = None,
) -> Callable[[T], T]:
    """Attach a rate limit rule to a route handler.

    By default, requests are keyed by the ASGI client IP, or its /64 network
    for IPv6. Pass the same ``scope`` to multiple endpoints when they should
    share one quota. A limit above the route decorator, on a
    ``functools.wraps`` wrapper that has no route of its own, applies to the
    route inside it.
    """

    rule = RateLimitRule(requests=requests, window_seconds=per, scope=scope, key_func=key_func)

    def decorator(endpoint: T) -> T:
        if isinstance(endpoint, classmethod | staticmethod):
            # Routes get the function inside, or a method bound to it, never this object.
            decorator(cast(T, endpoint.__func__))
            return endpoint
        if not callable(endpoint):
            raise TypeError(f"A rate limit needs a function or method, not {type(endpoint).__name__!r}. Apply it below that decorator.")
        endpoint.__dict__[_RULES_ATTR] = (*endpoint.__dict__.get(_RULES_ATTR, ()), rule)
        add_outer_rule(endpoint, rule)
        return endpoint

    return decorator


def build_rate_limit_response(decision: RateLimitDecision) -> Response:
    headers = rate_limit_success_headers(decision)
    headers["retry-after"] = str(decision.retry_after)
    return Response.json(
        {
            "error": "too_many_requests",
            "detail": "Too many requests from this client. Wait before retrying.",
        },
        status_code=429,
        headers=headers,
    )


def rate_limit_success_headers(decision: RateLimitDecision) -> dict[str, str]:
    return {
        "ratelimit-limit": str(decision.limit),
        "ratelimit-remaining": str(decision.remaining),
        "ratelimit-reset": str(decision.reset_after),
        "x-ratelimit-limit": str(decision.limit),
        "x-ratelimit-remaining": str(decision.remaining),
        "x-ratelimit-reset": str(decision.reset_after),
    }


def rate_limit_identity(rule: RateLimitRule, req: Request) -> tuple[str, bool]:
    """Return the client identity a rule counts against, and whether it is the client's address."""
    if rule.key_func is not None:
        key = rule.key_func(req)
        if inspect.isawaitable(key):
            if inspect.iscoroutine(key):
                key.close()
            raise TypeError("The rate limit key_func returned an awaitable. It must return the key itself.")
        if key is not None:
            return str(key), False
    return (client_key(req.client_ip), True) if req.client_ip else ("unknown", False)


def network_bucket(bucket: tuple[str, str]) -> tuple[str, str]:
    """Return the bucket that counts a client's address by its wider network, for use when the scope is full.

    The networks have a scope, and so a capacity, of their own.
    """
    scope, address = bucket
    network = wider_client_key(address)
    return bucket if network is None else (scope + _NETWORKS, network)


def shared_scope(rule: RateLimitRule, req: Request) -> SharedScope:
    """Return what must be remembered for a rule's bucket: enough for every rule that shares its scope."""
    if rule.scope is None:
        return SharedScope.of(rule)
    known = req.scope.get(SHARED_SCOPES_KEY, {}).get(rule.scope)
    # Used without an application, a limiter cannot know the other rules, so it must not discard anything they may need.
    return SharedScope.of(rule).merge(known or SharedScope(0.0, _UNKNOWN_QUOTA))


def _seconds_until(deadline: float, *, now: float) -> int:
    return max(1, math.ceil(deadline - now))


def set_endpoint_rate_limits(endpoint: Callable[..., Any], rules: tuple[RateLimitRule, ...]) -> None:
    """Set an endpoint's complete rules, ignoring any on the functions it runs or wraps."""
    endpoint.__dict__[_RULES_ATTR] = rules
    endpoint.__dict__[_COMPLETE_ATTR] = True


def endpoint_rate_limits(endpoint: Callable[..., Any], outer_rules: Iterable[object] = ()) -> tuple[RateLimitRule, ...]:
    """Return every rule that applies to a routed endpoint, including ``outer_rules`` from wrappers around it."""
    found: list[RateLimitRule] = []

    def add(rules: Iterable[object]) -> None:
        # functools.wraps copies the attribute, so the same rule object can be reached more than once.
        found.extend(rule for rule in rules if isinstance(rule, RateLimitRule) and not any(rule is known for known in found))

    for candidate in underlying_callables(endpoint):
        add(getattr(candidate, _RULES_ATTR, ()))
        if candidate is endpoint and getattr(endpoint, _COMPLETE_ATTR, False):
            break
    add(outer_rules)
    return tuple(found)
