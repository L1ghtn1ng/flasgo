import json
import math
from typing import Any
from uuid import uuid4

from ._request import Request
from .ratelimit import RateLimitDecision, RateLimitRule, network_bucket, rate_limit_identity, shared_scope
from .stores import RedisStore, StoreUnavailable

_LIMIT_SCRIPT = """
local clock = redis.call('TIME')
local now = tonumber(clock[1]) * 1000 + math.floor(tonumber(clock[2]) / 1000)
local max_keys = tonumber(ARGV[1])
local member = ARGV[2]
local n = #KEYS / 10
-- For each rule, KEYS holds a registry, bucket, window, and quota key, the bucket of the client's network, or the same bucket
-- again if there is none, a start key, a key for what the network handed over, and the network's own registry, window, and quota
-- key. Each scope has its own registry and capacity.
local rules = {}
for i = 1, n do
    local registry, key, window, quota, network, start, handed = unpack(KEYS, 10*i-9, 10*i-3)
    rules[i] = {registry=registry, key=key, window=window, quota=quota, network=network, start=start, handed=handed}
end
local windows, keep
-- Returns how long to wait until there is room for all buckets, and which rules lack one.
local function check_room()
    local missing, seen = {}, {}
    windows, keep = {}, {}
    for i, rule in ipairs(rules) do
        local registry, key = rule.registry, rule.key
        -- ARGV holds a limit and window per rule, then the longest window and largest limit sharing the bucket's scope.
        windows[key] = math.max(windows[key] or 0, tonumber(redis.call('GET', rule.window)) or 0, tonumber(ARGV[4*i+1]))
        -- Other processes may know rules with larger quotas. Nothing may be dropped from a bucket that was also written by a
        -- version that does not store quotas. That version leaves the quota with another expiry than the window, or without one.
        local quota = tonumber(redis.call('GET', rule.quota))
        local current = quota and redis.call('PTTL', rule.quota) == redis.call('PTTL', rule.window)
        if current or redis.call('EXISTS', key) == 0 then
            keep[key] = math.max(keep[key] or 0, quota or 0, tonumber(ARGV[4*i+2]))
        end
        if not missing[registry] then
            redis.call('ZREMRANGEBYSCORE', registry, '-inf', now)
            missing[registry] = 0
        end
        if not seen[key] then
            seen[key] = true
            if not redis.call('ZSCORE', registry, key) then missing[registry] = missing[registry] + 1 end
        end
    end
    local wait, full, refused = 0, {}, {}
    for registry, count in pairs(missing) do
        if count > 0 and redis.call('ZCARD', registry) + count > max_keys then
            full[registry] = true
            -- Registry scores are bucket expiry times, so the lowest one is when capacity next frees up.
            local earliest = redis.call('ZRANGE', registry, 0, 0, 'WITHSCORES')
            wait = math.max(wait, 1, math.ceil(((tonumber(earliest[2]) or (now + 1000)) - now) / 1000))
        end
    end
    for i, rule in ipairs(rules) do
        if full[rule.registry] and not redis.call('ZSCORE', rule.registry, rule.key) then refused[#refused+1] = i end
    end
    return wait, refused
end
local wait, refused = check_room()
if wait > 0 then
    -- Count new clients by their wider network instead, so that one network cannot shut out all the others. This has to happen
    -- in the same script, or the client could get a bucket of its own in between, and a second quota with it.
    local by_network = false
    for _, i in ipairs(refused) do
        local rule = rules[i]
        if rule.network ~= rule.key then
            by_network = true
            rule.key = rule.network
            rule.registry, rule.window, rule.quota = unpack(KEYS, 10*i-2, 10*i)
        end
    end
    if by_network then wait = math.min(wait, (check_room())) end  -- Room in either scope is enough.
    if wait > 0 then return {{-1, wait}} end
end
local results, allowed, starts = {}, true, {}
for i, rule in ipairs(rules) do
    local key, network = rule.key, rule.network
    local limit = tonumber(ARGV[4*i-1])
    local window = tonumber(ARGV[4*i])
    redis.call('ZREMRANGEBYSCORE', key, '-inf', now - windows[key])
    local count = redis.call('ZCOUNT', key, '(' .. (now-window), '+inf')
    local first = redis.call('ZRANGEBYSCORE', key, '(' .. (now-window), '+inf', 'WITHSCORES', 'LIMIT', 0, 1)
    if network ~= key and not starts[key] then
        -- The last request of the client's network from before the bucket was created. Up to there they count for the client,
        -- or it would get a second quota as soon as there is room for its bucket. What its neighbours do later does not count.
        if redis.call('EXISTS', key) == 1 then
            starts[key] = redis.call('GET', rule.start)
        else
            starts[key] = redis.call('ZRANGE', network, -1, -1, 'WITHSCORES')[2]
        end
    end
    local inherited, before = 0, starts[key]
    if before and count < limit then
        inherited = redis.call('ZCOUNT', network, '(' .. (now-window), before)
        if inherited > 0 then
            first = redis.call('ZRANGEBYSCORE', network, '(' .. (now-window), before, 'WITHSCORES', 'LIMIT', 0, 1)
        end
    end
    local reset = math.max(1, math.ceil(((tonumber(first[2]) or now) + window - now) / 1000))
    if inherited > 0 and count + inherited >= limit then
        allowed = false
        local offset = count + inherited - limit
        local blocking = redis.call('ZRANGEBYSCORE', network, '(' .. (now-window), before, 'WITHSCORES', 'LIMIT', offset, 1)
        local retry = math.max(1, math.ceil(((tonumber(blocking[2]) or now) + window - now) / 1000))
        results[i] = {0, limit, 0, retry, retry}
    elseif count >= limit then
        allowed = false
        -- A shared scope can hold more entries than this rule's limit, so wait for the entry whose expiry
        -- brings the count back under the limit rather than the oldest one.
        local blocking = redis.call('ZRANGEBYSCORE', key, '(' .. (now-window), '+inf', 'WITHSCORES', 'LIMIT', count - limit, 1)
        local retry = math.max(1, math.ceil(((tonumber(blocking[2]) or now) + window - now) / 1000))
        results[i] = {0, limit, 0, retry, retry}
    else
        results[i] = {1, limit, math.max(0, limit-count-inherited-1), reset, 0}
    end
end
local seen = {}
for _, rule in ipairs(rules) do
    local registry, key = rule.registry, rule.key
    if not seen[key] then
        seen[key] = true
        if allowed then
            local handed = key == rule.network and redis.call('GET', rule.handed)
            -- After those handed over, even in the same millisecond, because it does not count for those clients.
            redis.call('ZADD', key, handed and math.max(now, tonumber(handed) + 1) or now, member)
            if keep[key] then
                -- Requests that a network handed over to a client stay until they expire, or the client would get them back.
                redis.call('ZREMRANGEBYRANK', key, handed and redis.call('ZCOUNT', key, '-inf', handed) or 0, -keep[key] - 1)
            end
        end
        local last = redis.call('ZREVRANGE', key, 0, 0, 'WITHSCORES')
        if last[2] then
            local expiry = tonumber(last[2]) + windows[key]
            redis.call('PEXPIREAT', key, expiry)
            redis.call('SET', rule.window, windows[key], 'PXAT', expiry)
            if keep[key] then redis.call('SET', rule.quota, keep[key], 'PXAT', expiry) end
            if starts[key] then
                redis.call('SET', rule.start, starts[key], 'PXAT', expiry)
                -- Other clients of the network may need this for longer, or up to a later request.
                local handed = math.max(tonumber(starts[key]), tonumber(redis.call('GET', rule.handed)) or 0)
                redis.call('SET', rule.handed, handed, 'PXAT', math.max(expiry, now + redis.call('PTTL', rule.handed)))
            end
            redis.call('ZADD', registry, expiry, key)
            local newest = redis.call('ZREVRANGE', registry, 0, 0, 'WITHSCORES')
            redis.call('PEXPIREAT', registry, tonumber(newest[2]))
        end
    end
end
return results
"""


class RedisRateLimiter:
    """Atomic shared sliding-window quotas for Redis and Valkey.

    All rules in one phase are evaluated together; a denial never consumes another
    passing quota. Capacity pressure counts new clients by their wider network, then rejects
    new keys, without evicting active ones.
    """

    def __init__(self, store: RedisStore, *, max_keys: int = 10_000) -> None:
        """Initialize a Redis-backed rate limiter with a positive active-key capacity limit.

        Parameters:
                store (RedisStore): Redis or Valkey backend used for rate-limit state.
                max_keys (int): Maximum number of active keys the limiter may track for each scope.

        Raises:
                ValueError: If `max_keys` is not a positive integer.
        """
        if isinstance(max_keys, bool) or not isinstance(max_keys, int) or max_keys <= 0:
            raise ValueError("max_keys must be a positive integer.")
        self.store = store
        self.max_keys = max_keys

    async def check(self, rule: RateLimitRule, req: Request, *, endpoint_id: str) -> RateLimitDecision:
        """Evaluate a rate limit rule for a request at the specified endpoint.

        Parameters:
            endpoint_id (str): Identifier of the endpoint associated with the rule.

        Returns:
            RateLimitDecision: The rate-limit decision for the request.
        """
        return (await self.check_batch([(rule, endpoint_id)], req))[0]

    async def check_batch(self, rules: list[tuple[RateLimitRule, str]], req: Request) -> list[RateLimitDecision]:
        """
        Evaluate multiple rate-limit rules for a request as one shared phase.

        Parameters:
                rules (list[tuple[RateLimitRule, str]]): Rate-limit rules paired with their endpoint identifiers.
                req (Request): Request whose identity is evaluated against the rules.

        Returns:
                list[RateLimitDecision]: Decisions for each rule, or an empty list when no rules are provided.

        Raises:
                ValueError: If more than 64 rules are provided.
                StoreUnavailable: If the shared limiter returns invalid accounting data.
        """
        if not rules:
            return []
        if len(rules) > 64:
            raise ValueError("Shared rate limiting supports at most 64 rules in one phase.")
        identities = [rate_limit_identity(rule, req) for rule, _ in rules]
        buckets = [(rule.scope or endpoint_id, identity) for (rule, endpoint_id), (identity, _) in zip(rules, identities, strict=True)]
        networks = [network_bucket(bucket) if by_address else bucket for bucket, (_, by_address) in zip(buckets, identities, strict=True)]
        rows = await self._evaluate(rules, buckets, networks, req)
        if isinstance(rows, list) and rows and isinstance(rows[0], list) and rows[0][:1] == [-1]:
            req.scope["flasgo.rate_limit_capacity"] = True
            wait = max(1, int(rows[0][1]))
            return [RateLimitDecision(False, rule.requests, 0, wait, wait) for rule, _ in rules]
        if not isinstance(rows, list) or len(rows) != len(rules):
            raise StoreUnavailable("Shared limiter returned invalid accounting data.")
        try:
            return [RateLimitDecision(bool(row[0]), *map(int, row[1:])) for row in rows]
        except (TypeError, ValueError, IndexError) as exc:
            raise StoreUnavailable("Shared limiter returned invalid accounting data.") from exc

    async def _evaluate(
        self, rules: list[tuple[RateLimitRule, str]], buckets: list[tuple[str, str]], networks: list[tuple[str, str]], req: Request
    ) -> Any:
        """Run the script for rules that count against the given buckets, each a scope and an identity.

        ``networks`` holds the bucket of each client's wider network, or its own bucket again if it has none.
        """
        keys: list[str] = []
        args: list[str | int] = [self.max_keys, uuid4().hex]
        for (rule, _endpoint_id), bucket, network in zip(rules, buckets, networks, strict=True):
            key = self._bucket_key(bucket)
            network_key = key if network == bucket else self._bucket_key(network)
            registry = self.store.key("ratelimit-registry:" + bucket[0])
            keys.extend((registry, key, key + ":window", key + ":quota", network_key, key + ":start", network_key + ":handed"))
            keys.extend((self.store.key("ratelimit-registry:" + network[0]), network_key + ":window", network_key + ":quota"))
            shared = shared_scope(rule, req)
            args.extend((rule.requests, math.ceil(rule.window_seconds * 1000), math.ceil(shared.window_seconds * 1000), shared.requests))
        return await self.store.evaluate(_LIMIT_SCRIPT, keys, args)

    def _bucket_key(self, bucket: tuple[str, str]) -> str:
        return self.store.key("ratelimit:" + json.dumps(bucket))
