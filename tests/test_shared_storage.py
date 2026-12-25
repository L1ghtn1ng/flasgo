import asyncio
import json
import os
import shutil
import subprocess
import time
from typing import Any
from uuid import uuid4

import pytest

from flasgo import (
    Flasgo,
    MemoryStore,
    RedisRateLimiter,
    RedisStore,
    ServerSideSessions,
    Session,
    StoreUnavailable,
    redis_ratelimit,
    session,
)
from flasgo.exceptions import HTTPException
from flasgo.ratelimit import SHARED_SCOPES_KEY, RateLimitRule, SharedScope, network_bucket
from flasgo.request import Request


@pytest.fixture(scope="module")
def redis_url(tmp_path_factory: pytest.TempPathFactory):
    """
    Provide a Redis connection URL for integration tests.

    Parameters:
        tmp_path_factory (pytest.TempPathFactory): Factory used to create isolated temporary Redis server storage.

    Yields:
        str: The configured Redis URL or a URL for a temporary Unix-socket Redis server.

    Raises:
        pytest.skip.Exception: If no Redis or Valkey server executable is available.
    """
    configured = os.environ.get("FLASGO_TEST_REDIS_URL")
    if configured:
        yield configured
        return
    executable = shutil.which("redis-server") or shutil.which("valkey-server")
    if executable is None:
        pytest.skip("Install redis-server/valkey-server or set FLASGO_TEST_REDIS_URL for integration tests.")
    directory = tmp_path_factory.mktemp("redis")
    socket = directory / "redis.sock"
    process = subprocess.Popen(
        [
            executable,
            "--port",
            "0",
            "--unixsocket",
            str(socket),
            "--unixsocketperm",
            "700",
            "--save",
            "",
            "--appendonly",
            "no",
            "--dir",
            str(directory),
        ],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    try:
        deadline = time.monotonic() + 5
        while not socket.exists():
            if process.poll() is not None or time.monotonic() > deadline:
                pytest.fail("Isolated Redis server failed to start; check local socket permissions.")
            time.sleep(0.01)
        yield "unix://" + str(socket)
    finally:
        process.terminate()
        process.wait(timeout=5)


def request_for(identity: str = "127.0.0.1") -> Request:
    """
    Create a minimal GET request for the specified client identity.

    Parameters:
        identity (str): Client address to associate with the request.

    Returns:
        Request: A GET request targeting the root path.
    """

    async def receive():
        return {"type": "http.request", "body": b"", "more_body": False}

    return Request({"type": "http", "path": "/", "method": "GET", "client": (identity, 80)}, receive)


def test_server_sessions_revoke_rotate_and_reject_stale_updates() -> None:
    async def run() -> None:
        backend = ServerSideSessions(MemoryStore())
        original = Session({"user": "alice"}, modified=True)
        first = await backend.save(original, max_age=60)
        assert first is not None
        assert "alice" not in first
        stale = await backend.load(first)
        original.regenerate()
        second = await backend.save(original, max_age=60)
        assert second
        assert second != first
        assert (await backend.load(first)).data == {}
        stale["user"] = "revived"
        with pytest.raises(HTTPException) as error:
            await backend.save(stale, max_age=60)
        assert error.value.status_code == 409
        await backend.revoke(second)
        assert (await backend.load(second)).data == {}

    asyncio.run(run())


def test_server_sessions_concurrent_updates_do_not_overwrite_or_resurrect() -> None:
    async def run() -> None:
        backend = ServerSideSessions(MemoryStore())
        token = await backend.save(Session({"user": "alice"}, modified=True), max_age=60)
        one, two = await asyncio.gather(backend.load(token), backend.load(token))
        one["value"] = 1
        two["value"] = 2
        await backend.save(one, max_age=60)
        with pytest.raises(HTTPException):
            await backend.save(two, max_age=60)
        assert (await backend.load(token)).data == {"user": "alice", "value": 1}

    asyncio.run(run())


def test_session_backend_integrates_cookies_csrf_and_logout() -> None:
    backend = ServerSideSessions(MemoryStore())
    app = Flasgo(session_backend=backend)

    @app.get("/login")
    def login() -> str:
        """
        Authenticate Alice by storing her identity in the session and regenerating the session identifier.

        Returns:
                str: The string "ok".
        """
        session["user"] = "alice"
        session.regenerate()
        return "ok"

    @app.post("/logout")
    def logout() -> str:
        """
        Clear the current session and confirm the logout operation.

        Returns:
                str: The confirmation string "ok".
        """
        session.clear()
        return "ok"

    client = app.test_client()
    login_response = client.get("/login")
    cookies = login_response.headers["set-cookie"]
    assert "alice" not in cookies
    assert "HttpOnly" in cookies
    assert "Secure" in cookies
    assert client.post("/logout").status_code == 403
    token = client.cookies["flasgo-csrf"]
    response = client.post("/logout", headers={"x-csrf-token": token, "origin": "http://localhost"})
    assert response.status_code == 200
    assert "Max-Age=0" in response.headers["set-cookie"]


def test_storage_outage_fails_closed_without_exposing_backend_details() -> None:
    class Unavailable(MemoryStore):
        async def get(self, key: str) -> bytes | None:
            """
            Retrieve the value associated with a key from storage.

            Returns:
                bytes | None: The stored value, or `None` when the key does not exist.

            Raises:
                StoreUnavailable: If the storage backend cannot be accessed.
            """
            raise StoreUnavailable("redis://password@private.example")

    app = Flasgo(session_backend=ServerSideSessions(Unavailable()))
    app.get("/")(lambda: "must not run")
    response = app.test_client().get("/", headers={"cookie": "flasgo-session=" + "a" * 43})
    assert response.status_code == 503
    assert "password" not in response.text
    assert "set-cookie" not in response.headers or "flasgo-session" not in response.headers["set-cookie"]


def test_redis_sessions_use_real_atomic_storage(redis_url: str) -> None:
    async def run() -> None:
        """Verify Redis session rotation, stale-update rejection, data preservation, expiration, and cleanup."""
        store = RedisStore.from_url(redis_url, namespace="test-" + uuid4().hex)
        backend = ServerSideSessions(store)
        try:
            session = Session({"user": "alice"}, modified=True)
            token = await backend.save(session, max_age=1)
            stale = await backend.load(token)
            session.regenerate()
            rotated = await backend.save(session, max_age=1)
            assert rotated
            assert rotated != token
            stale["value"] = 1
            with pytest.raises(HTTPException):
                await backend.save(stale, max_age=1)
            assert (await backend.load(rotated)).data == {"user": "alice"}
            await asyncio.sleep(1.05)
            assert (await backend.load(rotated)).data == {}
        finally:
            await store.aclose()

    asyncio.run(run())


def test_redis_quota_is_shared_across_app_instances_and_atomic(redis_url: str) -> None:
    """
    Verifies shared Redis rate-limit quotas and atomic enforcement across application instances.
    """

    async def run() -> None:
        namespace = "test-" + uuid4().hex
        first = RedisStore.from_url(redis_url, namespace=namespace)
        second = RedisStore.from_url(redis_url, namespace=namespace)
        try:
            apps = [Flasgo(rate_limiter=RedisRateLimiter(store)) for store in (first, second)]
            for app in apps:

                @app.get("/")
                @app.ratelimit(5, per=60)
                def endpoint() -> str:
                    return "ok"

            replies = await asyncio.gather(*(apps[index % 2].test_client().arequest("GET", "/") for index in range(20)))
            assert sum(reply.status_code == 200 for reply in replies) == 5
            assert sum(reply.status_code == 429 for reply in replies) == 15
            limiter = RedisRateLimiter(first)
            req = request_for("other")
            restrictive = RateLimitRule(1, 60, scope="restricted")
            generous = RateLimitRule(10, 60, scope="generous")
            assert (await limiter.check(restrictive, req, endpoint_id="r")).allowed
            result = await limiter.check_batch([(generous, "g"), (restrictive, "r")], req)
            assert not result[1].allowed
            assert (await limiter.check(generous, req, endpoint_id="g")).remaining == 9
        finally:
            await first.aclose()
            await second.aclose()

    asyncio.run(run())


def test_redis_capacity_pressure_preserves_active_quotas(redis_url: str) -> None:
    async def run() -> None:
        store = RedisStore.from_url(redis_url, namespace="test-" + uuid4().hex)
        limiter = RedisRateLimiter(store, max_keys=1)
        rule = RateLimitRule(1, 60)
        try:
            assert (await limiter.check(rule, request_for("one"), endpoint_id="route")).allowed
            capacity = await limiter.check(rule, request_for("two"), endpoint_id="route")
            assert not capacity.allowed
            # Retry-After tracks the earliest bucket expiry (about the 60 s window), not a fixed 1 second.
            assert 50 <= capacity.retry_after <= 60
            assert not (await limiter.check(rule, request_for("one"), endpoint_id="route")).allowed
        finally:
            await store.aclose()

    asyncio.run(run())


def test_redis_timeouts_are_bounded_and_fail_closed() -> None:
    class Client:
        async def evalsha(self, *args):
            """
            Wait indefinitely until the operation is cancelled.
            """
            await asyncio.Event().wait()

    async def run() -> None:
        store = RedisStore(Client(), timeout=0.01)
        with pytest.raises(StoreUnavailable):
            await store.get("test")

    asyncio.run(run())


def test_storage_write_failure_replaces_success_before_headers() -> None:
    class Unavailable(MemoryStore):
        async def create(self, key: str, value: bytes, ttl: int) -> bool:
            """Rejects attempts to create a stored value.

            Raises:
                StoreUnavailable: Always, with a message indicating unavailable credentials.
            """
            raise StoreUnavailable("private credentials")

    app = Flasgo(session_backend=ServerSideSessions(Unavailable()))

    @app.get("/")
    def endpoint() -> str:
        """
        Store the user identity in the session and report successful processing.

        Returns:
                str: The literal value `"success"`.
        """
        session["user"] = "alice"
        return "success"

    response = app.test_client().get("/")
    assert response.status_code == 503
    assert response.text == "Service Unavailable"
    assert "set-cookie" not in response.headers


def test_redis_separate_methods_have_separate_default_quotas(redis_url: str) -> None:
    async def run() -> None:
        store = RedisStore.from_url(redis_url, namespace="test-" + uuid4().hex)
        app = Flasgo(settings={"CSRF_ENABLED": False}, rate_limiter=RedisRateLimiter(store))
        try:

            @app.get("/")
            @app.ratelimit(1, per=60)
            def get() -> str:
                """
                Identify the HTTP method as GET.

                Returns:
                        str: The string "get".
                """
                return "get"

            @app.post("/")
            @app.ratelimit(1, per=60)
            def post() -> str:
                """Return the string identifying a POST request.

                Returns:
                        str: The string ``"post"``.
                """
                return "post"

            client = app.test_client()
            assert (await client.arequest("GET", "/")).status_code == 200
            assert (await client.arequest("HEAD", "/")).status_code == 429
            assert (await client.arequest("POST", "/")).status_code == 200
        finally:
            await store.aclose()

    asyncio.run(run())


def test_redis_concurrent_session_writes_and_revocation_are_atomic(redis_url: str) -> None:
    async def run() -> None:
        store = RedisStore.from_url(redis_url, namespace="test-" + uuid4().hex)
        backend = ServerSideSessions(store)
        try:
            token = await backend.save(Session({"value": 0}, modified=True), max_age=60)
            first, second = await asyncio.gather(backend.load(token), backend.load(token))
            first["value"] = 1
            second["value"] = 2
            results = await asyncio.gather(backend.save(first, max_age=60), backend.save(second, max_age=60), return_exceptions=True)
            assert sum(isinstance(result, HTTPException) for result in results) == 1
            loaded = await backend.load(token)
            assert loaded.session_id is not None
            await backend.revoke(loaded.session_id)
            loaded["value"] = 3
            with pytest.raises(HTTPException):
                await backend.save(loaded, max_age=60)
        finally:
            await store.aclose()

    asyncio.run(run())


def test_memory_store_capacity_recovers_when_the_earliest_entry_expires(monkeypatch: pytest.MonkeyPatch) -> None:
    import flasgo.stores as stores_module

    now = 0.0
    monkeypatch.setattr(stores_module.time, "monotonic", lambda: now)
    store = MemoryStore(max_keys=2)

    async def run() -> None:
        nonlocal now
        assert await store.create("long", b"1", ttl=100)
        assert await store.create("short", b"2", ttl=100)
        # Shortening an entry's lifetime must be tracked, or the full store would stay closed until t=100.
        assert await store.replace("short", b"2", b"3", ttl=5)
        with pytest.raises(StoreUnavailable):
            await store.create("new", b"4", ttl=100)
        now = 6.0
        assert await store.create("new", b"4", ttl=100)

    asyncio.run(run())


def test_redis_scopes_have_separate_capacity_and_count_ipv6_networks(redis_url: str) -> None:
    """One route's clients, or one IPv6 host, must not use up the keys of every other rate-limited route."""

    async def main() -> None:
        store = RedisStore.from_url(redis_url, namespace="capacity-" + uuid4().hex)
        limiter = RedisRateLimiter(store, max_keys=2)
        search, login = RateLimitRule(100, 3600, scope="search"), RateLimitRule(100, 60, scope="login")

        async def allowed(rule: RateLimitRule, client: str) -> bool:
            return (await limiter.check(rule, request_for(client), endpoint_id="unused")).allowed

        try:
            assert all([await allowed(search, f"2001:db8:0:1::{index:x}") for index in range(10)])
            assert await allowed(search, "198.51.100.1")
            assert not await allowed(search, "not-an-address")
            assert await allowed(login, "not-an-address")
            both = await limiter.check_batch([(search, "unused"), (login, "unused")], request_for("another-name"))
            assert [decision.allowed for decision in both] == [False, False]
        finally:
            await store.aclose()

    asyncio.run(main())


def test_redis_counts_new_clients_by_network_when_a_scope_is_full(redis_url: str) -> None:
    async def main() -> None:
        store = RedisStore.from_url(redis_url, namespace="networks-" + uuid4().hex)
        limiter = RedisRateLimiter(store, max_keys=3)
        rule = RateLimitRule(2, 60, scope="login")
        by_user = RateLimitRule(2, 60, scope="login", key_func=lambda request: "user")
        other = RateLimitRule(100, 60, scope="other")

        async def allowed(client: str, rule: RateLimitRule = rule) -> bool:
            return (await limiter.check(rule, request_for(client), endpoint_id="unused")).allowed

        try:
            assert [await allowed(f"2001:db8:0:{index:x}::1") for index in range(6)] == [True] * 5 + [False]
            assert await allowed("2001:db8:0:1::1")  # Has a bucket of its own.
            assert [await allowed("198.51.100.7") for _ in range(3)] == [True, True, False]
            assert not await allowed("198.51.100.7", by_user)  # Not counted by address.
            both = await limiter.check_batch([(other, "unused"), (rule, "unused")], request_for("203.0.113.1"))
            assert [(item.allowed, item.remaining) for item in both] == [(True, 99), (True, 1)]
            assert not await allowed("192.0.2.1")  # Three networks are tracked too.
        finally:
            await store.aclose()

    asyncio.run(main())


def test_redis_room_for_a_new_bucket_does_not_give_a_client_a_second_quota(redis_url: str) -> None:
    async def main() -> None:
        store = RedisStore.from_url(redis_url, namespace="second-quota-" + uuid4().hex)
        limiter = RedisRateLimiter(store, max_keys=1)
        short, login = RateLimitRule(5, 0.5, scope="login"), RateLimitRule(3, 60, scope="login")

        async def check(client: str, rule: RateLimitRule = login) -> tuple[bool, int]:
            decision = await limiter.check(rule, request_for(client), endpoint_id="unused")
            return decision.allowed, decision.remaining

        try:
            await check("192.0.2.1", short)  # Fills the scope for half a second.
            assert [await check("198.51.100.7") for _ in range(2)] == [(True, 2), (True, 1)]
            await asyncio.sleep(0.6)
            assert await check("198.51.100.7") == (True, 0)  # Has its own bucket now.
            denied = await limiter.check(login, request_for("198.51.100.7"), endpoint_id="unused")
            assert (denied.allowed, denied.remaining) == (False, 0)
            assert 50 <= denied.retry_after <= 60
        finally:
            await store.aclose()

    asyncio.run(main())


def test_redis_neighbours_cannot_use_up_the_quota_of_a_client_with_its_own_bucket(redis_url: str, monkeypatch: pytest.MonkeyPatch) -> None:
    script = redis_ratelimit._LIMIT_SCRIPT.replace("redis.call('TIME')", "{redis.call('GET', ARGV[#ARGV]), 0}")
    assert script != redis_ratelimit._LIMIT_SCRIPT

    async def main() -> None:
        store = RedisStore.from_url(redis_url, namespace="neighbours-" + uuid4().hex)
        limiter = RedisRateLimiter(store, max_keys=1)
        login = RateLimitRule(3, 60, scope="login")
        short, long = RateLimitRule(3, 10, scope="short"), RateLimitRule(3, 60, scope="short")
        api, search = RateLimitRule(3, 60, scope="api"), RateLimitRule(3, 5, scope="api")
        clock, start = store.key("clock"), int(time.time()) + 3600  # In the future, so that no key expires during the test.
        evaluate = store.evaluate

        async def evaluate_at_clock(_script: str, keys: list[str], args: list[Any]) -> Any:
            return await evaluate(script, keys, [*args, clock])

        monkeypatch.setattr(store, "evaluate", evaluate_at_clock)

        async def check(second: int, client: str, rule: RateLimitRule = login) -> tuple[bool, int]:
            await evaluate("return redis.call('SET', KEYS[1], ARGV[1], 'EX', 60)", [clock], [start + second])
            request = request_for(client)
            if rule in (api, search):
                request.scope[SHARED_SCOPES_KEY] = {"api": SharedScope(60, 3)}
            decision = await limiter.check(rule, request, endpoint_id="unused")
            return decision.allowed, decision.remaining

        try:
            assert await check(0, "198.51.100.1") == (True, 2)
            assert await check(0, "198.51.100.2") == (True, 2)  # In the same millisecond.
            assert await check(20, "198.51.100.1") == (True, 1)
            assert [await check(61, "198.51.100.3") for _ in range(3)] == [(True, 2), (True, 1), (True, 0)]
            assert await check(61, "198.51.100.1") == (True, 1)
            assert await check(81, "198.51.100.1") == (True, 1)
            # This client takes over what its network used before, but nothing from after that.
            await check(200, "192.0.2.1", short)
            assert await check(205, "203.0.113.1", long) == (True, 2)
            assert await check(211, "203.0.113.1", long) == (True, 1)
            assert [await check(211, "203.0.113.2", long) for _ in range(2)] == [(True, 1), (True, 0)]
            assert await check(211, "203.0.113.1", long) == (True, 0)
            assert await store.client.zcard(limiter._bucket_key(network_bucket(("short", "203.0.113.1")))) == 3
            # Not even one in the same millisecond as the last request that it took over.
            await check(270, "192.0.2.1", login)
            assert await check(272, "203.0.113.1") == (True, 2)
            await store.client.delete(store.key("ratelimit-registry:login"))  # There is room now.
            assert await check(272, "203.0.113.1") == (True, 1)
            assert [await check(272, "203.0.113.2") for _ in range(2)] == [(True, 1), (True, 0)]
            assert await check(272, "203.0.113.1") == (True, 0)
            assert await check(272, "203.0.113.1") == (False, 0)
            # Neighbours cannot push out requests that still count for this client either.
            await check(300, "192.0.2.1", api)  # Fills the scope for a minute.
            assert [await check(second, "198.51.100.1", api) for second in (355, 356)] == [(True, 2), (True, 1)]
            assert await check(361, "198.51.100.1", api) == (True, 0)  # Has its own bucket now.
            answers = [await check(362, "198.51.100.2", search) for _ in range(4)]
            assert answers == [(True, 2), (True, 1), (True, 0), (False, 0)]
            assert await check(363, "198.51.100.1", api) == (False, 0)
            # Besides those that it handed over, the network keeps no more than its quota.
            for second in range(368, 410, 6):
                assert [await check(second, "198.51.100.2", search) for _ in range(3)] == [(True, 2), (True, 1), (True, 0)]
            assert await store.client.zcard(limiter._bucket_key(network_bucket(("api", "198.51.100.2")))) == 5
            assert await check(415, "198.51.100.1", api) == (True, 0)
            # Once those have expired, it keeps no more than its quota.
            for second in range(420, 480, 6):
                assert [await check(second, "198.51.100.2", search) for _ in range(3)] == [(True, 2), (True, 1), (True, 0)]
            assert await store.client.zcard(limiter._bucket_key(network_bucket(("api", "198.51.100.2")))) in {0, 3}
            assert await store.client.zcard(limiter._bucket_key(("api", "198.51.100.2"))) in {0, 3}
        finally:
            await store.aclose()

    asyncio.run(main())


def test_redis_shared_scope_remembers_requests_for_its_longest_window(redis_url: str) -> None:
    """A short limit must not discard requests that a longer limit in the same scope still counts."""

    async def main() -> None:
        store = RedisStore.from_url(redis_url, namespace="windows-" + uuid4().hex)
        limiter = RedisRateLimiter(store)
        search, export = RateLimitRule(10, 0.05, scope="api"), RateLimitRule(3, 60, scope="api")
        request = request_for("198.51.100.1")
        request.scope[SHARED_SCOPES_KEY] = {"api": SharedScope(60, 10)}
        try:
            for _ in range(3):
                assert (await limiter.check(search, request, endpoint_id="unused")).allowed
                await asyncio.sleep(0.06)
            assert (await limiter.check(search, request, endpoint_id="unused")).remaining == 9
            assert not (await limiter.check(export, request, endpoint_id="unused")).allowed
            # Only as many requests are kept as the largest quota can count.
            for _ in range(2):
                for _ in range(9):
                    assert (await limiter.check(search, request, endpoint_id="unused")).allowed
                await asyncio.sleep(0.06)
            bucket = store.key("ratelimit:" + json.dumps(["api", "198.51.100.1"]))
            assert await store.client.zcard(bucket) == 10

            # Without an application the limiter does not know the other rules, so it must not discard anything.
            direct = request_for("198.51.100.2")
            for _ in range(2):
                assert (await limiter.check(export, direct, endpoint_id="unused")).allowed
            await asyncio.sleep(0.06)
            assert (await limiter.check(RateLimitRule(1, 0.05, scope="api"), direct, endpoint_id="unused")).allowed
            assert not (await limiter.check(export, direct, endpoint_id="unused")).allowed
        finally:
            await store.aclose()

    asyncio.run(main())


def test_redis_quota_holds_when_processes_know_different_limits(redis_url: str) -> None:
    """A process that knows only a small limit must not discard what a larger limit elsewhere still counts."""

    async def main() -> None:
        store = RedisStore.from_url(redis_url, namespace="mixed-" + uuid4().hex)
        limiter = RedisRateLimiter(store)
        small, large = RateLimitRule(2, 0.02, scope="api"), RateLimitRule(6, 60, scope="api")

        async def allowed(rule: RateLimitRule, client: str) -> bool:
            request = request_for(client)
            request.scope[SHARED_SCOPES_KEY] = {"api": SharedScope(rule.window_seconds, rule.requests)}
            return (await limiter.check(rule, request, endpoint_id="unused")).allowed

        try:
            results = []
            for _ in range(6):
                results.append(await allowed(large, "198.51.100.1"))
                await asyncio.sleep(0.03)
                assert await allowed(small, "198.51.100.1")
            assert results == [True] * 3 + [False] * 3

            # A bucket from a version that stored no quota: its entries may belong to any limit.
            assert [await allowed(large, "198.51.100.2") for _ in range(5)] == [True] * 5
            await store.client.delete(store.key("ratelimit:" + json.dumps(["api", "198.51.100.2"])) + ":quota")
            await asyncio.sleep(0.03)
            assert await allowed(small, "198.51.100.2")
            assert not await allowed(large, "198.51.100.2")

            # A bucket that such a version has written to since a quota was stored, which the old quota must not shorten.
            other = RateLimitRule(3, 5, scope="api")
            assert await allowed(other, "198.51.100.3")
            bucket = store.key("ratelimit:" + json.dumps(["api", "198.51.100.3"]))
            earlier = time.time() * 1000 - 10_000
            await store.client.zadd(bucket, {f"old-{index}": earlier + index for index in range(5)})
            await store.client.pexpire(bucket, 60_000)
            await store.client.set(bucket + ":window", 60_000, px=60_000)
            assert await allowed(other, "198.51.100.3")
            assert not await allowed(large, "198.51.100.3")
        finally:
            await store.aclose()

    asyncio.run(main())


def test_redis_client_cannot_get_a_second_quota_while_it_is_counted_by_network(redis_url: str, monkeypatch: pytest.MonkeyPatch) -> None:
    """Room for a client's own bucket may appear at any moment, also between two calls to Redis."""

    async def main() -> None:
        store = RedisStore.from_url(redis_url, namespace="race-" + uuid4().hex)
        limiter = RedisRateLimiter(store, max_keys=1)
        rule = RateLimitRule(1, 60, scope="login")
        evaluate = store.evaluate

        async def allowed(client: str) -> bool:
            return (await limiter.check(rule, request_for(client), endpoint_id="unused")).allowed

        try:
            assert await allowed("192.0.2.1")
            others: list[bool] = []

            async def evaluate_then_make_room(*args: Any) -> Any:
                answer = await evaluate(*args)
                monkeypatch.setattr(store, "evaluate", evaluate)
                await store.client.delete(store.key("ratelimit-registry:login"))
                others.append(await allowed("198.51.100.1"))
                return answer

            monkeypatch.setattr(store, "evaluate", evaluate_then_make_room)
            first = await allowed("198.51.100.1")
            assert [first, *others, await allowed("198.51.100.1")] == [True, False, False]
        finally:
            await store.aclose()

    asyncio.run(main())


@pytest.mark.parametrize("later", ["another client", "the same client", "an earlier client"])
def test_redis_network_remembers_what_it_handed_over_for_as_long_as_it_counts(redis_url: str, later: str) -> None:
    """Neither a process that only knows a short window nor another client may make a network forget it sooner."""

    async def main() -> None:
        store = RedisStore.from_url(redis_url, namespace="marker-" + uuid4().hex)
        limiter = RedisRateLimiter(store, max_keys=1)
        long, short = RateLimitRule(3, 60, scope="api"), RateLimitRule(3, 0.2, scope="api")
        one, two, three = "198.51.100.1", "198.51.100.2", "198.51.100.3"

        async def allowed(client: str, rule: RateLimitRule) -> bool:
            request = request_for(client)
            request.scope[SHARED_SCOPES_KEY] = {"api": SharedScope(rule.window_seconds, 3)}  # All that this process knows.
            return (await limiter.check(rule, request, endpoint_id="unused")).allowed

        async def allowed_with_room(client: str, rule: RateLimitRule) -> bool:
            await store.client.delete(store.key("ratelimit-registry:api"))
            return await allowed(client, rule)

        try:
            await allowed("192.0.2.1", long)
            assert await allowed(one, long)
            if later == "an earlier client":
                assert await allowed_with_room(one, long)
                assert await allowed(two, long)
                assert await allowed_with_room(two, long)
                assert await allowed_with_room(one, long)
            else:
                assert await allowed(one, long)
                assert await allowed_with_room(one, long if later == "another client" else short)
                assert await allowed_with_room(*((two, short) if later == "another client" else (one, long))) is (later == "another client")
            await asyncio.sleep(0.3)
            await allowed_with_room("192.0.2.1", long)
            for _ in range(3):
                assert [await allowed(three, short) for _ in range(3)] == [True] * 3
                await asyncio.sleep(0.25)
            assert not await allowed_with_room(two if later == "an earlier client" else one, long)
        finally:
            await store.aclose()

    asyncio.run(main())
