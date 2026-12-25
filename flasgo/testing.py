import asyncio
import contextvars
import json
import queue
import threading
from collections.abc import Coroutine, Mapping, Sequence
from concurrent.futures import Future
from contextlib import asynccontextmanager
from dataclasses import dataclass, field
from datetime import UTC, datetime
from email.utils import parsedate_to_datetime
from http.cookies import Morsel
from typing import Any, Self, cast
from urllib.parse import SplitResult, quote, unquote, urlencode, urljoin, urlsplit, urlunsplit
from uuid import uuid4

from ._headers import Headers
from .testing_stream import AsyncTestStream
from .types import ASGIApp, Message, Scope
from .websockets import WebSocketDisconnect

type FormValue = str | int | float | bool
type FileValue = tuple[str, str | bytes] | tuple[str, str | bytes, str]
type RequestData = Mapping[str, FormValue | Sequence[FormValue]] | Sequence[tuple[str, FormValue]]
type RequestHeaders = Mapping[str, str] | Sequence[tuple[str, str]]


def _flatten_data(data: RequestData) -> list[tuple[str, str]]:
    items = data.items() if isinstance(data, Mapping) else data
    pairs: list[tuple[str, str]] = []
    for key, value in items:
        if isinstance(value, Sequence) and not isinstance(value, (str, bytes, bytearray)):
            pairs.extend((str(key), str(item)) for item in value)
        else:
            pairs.append((str(key), str(value)))
    return pairs


_PATH_SAFE = "/%:@!$&'()*+,;=-._~"
_QUERY_SAFE = "=&%+:/?@!$'()*,;-._~"


def _target_scope(target: str) -> dict[str, Any]:
    """Build ASGI path fields the way a real server does.

    ``path`` is percent-decoded while ``raw_path`` and ``query_string`` stay encoded as ASCII, so non-ASCII
    text in a test URL is percent-encoded instead of failing a latin-1 encode.
    """
    if target.startswith("/"):
        # An origin-form target is a path, even one starting with "//": urlsplit would read "//host/p" as a netloc.
        path, _, query = target.partition("#")[0].partition("?")
    else:
        parsed = urlsplit(target)
        path, query = parsed.path, parsed.query
    raw_path = quote(path or "/", safe=_PATH_SAFE)
    return {
        "path": unquote(raw_path),
        "raw_path": raw_path.encode("ascii"),
        "query_string": quote(query, safe=_QUERY_SAFE).encode("ascii"),
    }


_DEFAULT_PORTS = {"http": 80, "https": 443, "ws": 80, "wss": 443}


def _same_authority(target: SplitResult, host: str) -> bool:
    """Compare a redirect target with the Host the client sent, treating default ports as implicit.

    ``http://localhost:80/next`` and ``https://localhost/next`` both stay on host ``localhost``.
    """
    default_port = _DEFAULT_PORTS.get(target.scheme)
    try:
        requested = urlsplit(f"//{host}")
        return target.hostname == requested.hostname and (target.port or default_port) == (requested.port or default_port)
    except ValueError:
        return False


def _header_value(headers: RequestHeaders | None, name: str) -> str | None:
    if headers is None:
        return None
    items = cast(Mapping[str, str], headers).items() if isinstance(headers, Mapping) else headers
    return next((value for key, value in items if key.lower() == name), None)


def _without_headers(headers: RequestHeaders | None, names: set[str]) -> list[tuple[str, str]] | None:
    if headers is None:
        return None
    items = cast(Mapping[str, str], headers).items() if isinstance(headers, Mapping) else headers
    return [(key, value) for key, value in items if key.lower() not in names]


def _cookie_expired(morsel: Morsel[str]) -> bool:
    """Treat ``Max-Age<=0`` or a past ``Expires`` as deletion, as browsers do (Secure is not enforced on localhost)."""
    max_age = morsel["max-age"]
    if max_age:
        try:
            return int(max_age) <= 0
        except ValueError:
            return False
    expires = morsel["expires"]
    if expires:
        try:
            return parsedate_to_datetime(expires) <= datetime.now(UTC)
        except TypeError, ValueError:
            return False
    return False


def _merge_cookie_headers(cookie_header: str | None, jar: dict[str, str]) -> str | None:
    supplied_names: set[str] = set()
    if cookie_header:
        for chunk in cookie_header.split(";"):
            name, separator, _ = chunk.strip().partition("=")
            if separator and name:
                supplied_names.add(name)
    chunks = [cookie_header] if cookie_header else []
    chunks.extend(f"{key}={value}" for key, value in jar.items() if key not in supplied_names)
    if not chunks:
        return None
    return "; ".join(chunks)


def _encode_multipart(
    data: RequestData | None,
    files: Mapping[str, FileValue],
) -> tuple[bytes, str]:
    boundary = f"flasgo-{uuid4().hex}"
    body = bytearray()

    for key, value in _flatten_data(data or []):
        body.extend(f"--{boundary}\r\n".encode("ascii"))
        body.extend(f'Content-Disposition: form-data; name="{key}"\r\n\r\n'.encode())
        body.extend(value.encode())
        body.extend(b"\r\n")

    for key, file_value in files.items():
        filename, payload, *rest = file_value
        content_type = rest[0] if rest else "application/octet-stream"
        body.extend(f"--{boundary}\r\n".encode("ascii"))
        body.extend(
            (f'Content-Disposition: form-data; name="{key}"; filename="{filename}"\r\nContent-Type: {content_type}\r\n\r\n').encode()
        )
        file_bytes = payload.encode() if isinstance(payload, str) else bytes(payload)
        body.extend(file_bytes)
        body.extend(b"\r\n")

    body.extend(f"--{boundary}--\r\n".encode("ascii"))
    return bytes(body), f"multipart/form-data; boundary={boundary}"


@dataclass(slots=True)
class TestResponse:
    status_code: int
    headers: dict[str, str]
    body: bytes
    history: list[TestResponse] = field(default_factory=list)

    @property
    def text(self) -> str:
        return self.body.decode("utf-8")

    @property
    def location(self) -> str | None:
        return self.headers.get("location")

    def json(self) -> Any:
        return json.loads(self.body)


class WebSocketHandshakeError(Exception):
    def __init__(self, status_code: int, body: bytes = b"", headers: dict[str, str] | None = None) -> None:
        self.status_code = status_code
        self.body = body
        self.headers = headers or {}
        super().__init__(f"WebSocket handshake denied with HTTP {status_code}.")


class TestClient:
    __test__ = False

    def __init__(self, app: ASGIApp) -> None:
        self.app = app
        self._cookies: dict[str, str] = {}
        self._mode: str | None = None
        self._loop: asyncio.AbstractEventLoop | None = None
        self._loop_thread: threading.Thread | None = None
        self._work_queue: queue.Queue[tuple[Coroutine[Any, Any, Any], contextvars.Context, Future[Any]] | None] | None = None
        self._lifespan_receive: asyncio.Queue[Message] | None = None
        self._lifespan_send: asyncio.Queue[Message] | None = None
        self._lifespan_task: asyncio.Task[None] | None = None

    def __enter__(self) -> Self:
        if self._mode is not None:
            raise RuntimeError("TestClient contexts may not be re-entered.")
        self._mode = "sync"
        self._work_queue = queue.Queue()
        self._loop_thread = threading.Thread(target=self._run_loop, daemon=True)
        self._loop_thread.start()
        try:
            self._submit(self._start_lifespan())
        except Exception:
            self._stop_sync_loop()
            raise
        return self

    def __exit__(self, exc_type: object, exc: object, traceback: object) -> None:
        try:
            self._submit(self._stop_lifespan())
        finally:
            self._stop_sync_loop()

    async def __aenter__(self) -> Self:
        if self._mode is not None:
            raise RuntimeError("TestClient contexts may not be re-entered.")
        self._mode = "async"
        self._loop = asyncio.get_running_loop()
        try:
            await self._start_lifespan()
        except Exception:
            self._loop = None
            self._mode = None
            raise
        return self

    async def __aexit__(self, exc_type: object, exc: object, traceback: object) -> None:
        try:
            await self._stop_lifespan()
        finally:
            self._loop = None
            self._mode = None

    def _run_loop(self) -> None:
        work_queue = self._work_queue
        if work_queue is None:
            return
        # Runner cancels leftover tasks and shuts down async generators and the default executor on exit.
        with asyncio.Runner() as runner:
            while (item := work_queue.get()) is not None:
                coro, context, future = item
                try:
                    # Each call runs in a copy of the submitter's context: overrides set around a request
                    # apply, and changes made by the request stay isolated as with run_until_complete().
                    future.set_result(runner.run(coro, context=context))
                except BaseException as exc:
                    future.set_exception(exc)

    def _stop_sync_loop(self) -> None:
        if self._work_queue is not None:
            self._work_queue.put(None)
        if self._loop_thread is not None:
            self._loop_thread.join(timeout=5)
        self._loop = None
        self._loop_thread = None
        self._work_queue = None
        self._mode = None

    def _submit[T](self, coro: Coroutine[Any, Any, T]) -> T:
        if self._work_queue is None:
            coro.close()
            raise RuntimeError("TestClient is not running.")
        future: Future[T] = Future()
        # Coroutine objects do not capture ContextVars, so take the caller's context here, not in the loop thread.
        self._work_queue.put((coro, contextvars.copy_context(), future))
        return future.result(timeout=10)

    async def _start_lifespan(self) -> None:
        self._lifespan_receive = asyncio.Queue()
        self._lifespan_send = asyncio.Queue()
        receive_queue = self._lifespan_receive
        send_queue = self._lifespan_send

        async def receive() -> Message:
            return await receive_queue.get()

        async def send(message: Message) -> None:
            await send_queue.put(message)

        scope: Scope = {
            "type": "lifespan",
            "asgi": {"version": "3.0", "spec_version": "2.0"},
            "state": {},
        }
        lifespan_task = asyncio.create_task(self.app(scope, receive, send))
        self._lifespan_task = lifespan_task
        await self._lifespan_receive.put({"type": "lifespan.startup"})
        reply = asyncio.ensure_future(send_queue.get())
        # Watch the app task too: if it raises instead of replying, surface that error rather than a timeout.
        done, _ = await asyncio.wait({reply, lifespan_task}, timeout=5, return_when=asyncio.FIRST_COMPLETED)
        if reply not in done:
            reply.cancel()
            if lifespan_task in done:
                await lifespan_task
                raise RuntimeError("Application lifespan exited without completing startup.")
            raise TimeoutError("Application lifespan startup did not complete within 5 seconds.")
        result = reply.result()
        if result.get("type") != "lifespan.startup.complete":
            if self._lifespan_task is not None:
                await self._lifespan_task
            raise RuntimeError(str(result.get("message", "Application lifespan startup failed.")))

    async def _stop_lifespan(self) -> None:
        if self._lifespan_task is None or self._lifespan_task.done():
            return
        receive_queue = self._lifespan_receive
        send_queue = self._lifespan_send
        if receive_queue is None or send_queue is None:
            raise RuntimeError("TestClient lifespan queues are unavailable.")
        await receive_queue.put({"type": "lifespan.shutdown"})
        result = await asyncio.wait_for(send_queue.get(), timeout=5)
        await asyncio.wait_for(self._lifespan_task, timeout=5)
        self._lifespan_task = None
        if result.get("type") != "lifespan.shutdown.complete":
            raise RuntimeError(str(result.get("message", "Application lifespan shutdown failed.")))

    @property
    def cookies(self) -> dict[str, str]:
        return dict(self._cookies)

    def clear_cookies(self) -> None:
        self._cookies.clear()

    def request(
        self,
        method: str,
        path: str,
        *,
        headers: RequestHeaders | None = None,
        body: bytes | None = None,
        json: object | None = None,
        data: RequestData | None = None,
        files: Mapping[str, FileValue] | None = None,
        scheme: str = "http",
        follow_redirects: bool = False,
    ) -> TestResponse:
        if self._mode == "async":
            raise RuntimeError("Use await client.arequest(...) inside an async TestClient context.")
        if self._mode == "sync":
            return self._submit(
                self._arequest_impl(
                    method,
                    path,
                    headers=headers,
                    body=body,
                    json=json,
                    data=data,
                    files=files,
                    scheme=scheme,
                    follow_redirects=follow_redirects,
                )
            )
        return asyncio.run(
            self._arequest_impl(
                method,
                path,
                headers=headers,
                body=body,
                json=json,
                data=data,
                files=files,
                scheme=scheme,
                follow_redirects=follow_redirects,
            )
        )

    def get(
        self,
        path: str,
        *,
        headers: RequestHeaders | None = None,
        scheme: str = "http",
        follow_redirects: bool = False,
    ) -> TestResponse:
        return self.request("GET", path, headers=headers, scheme=scheme, follow_redirects=follow_redirects)

    def head(
        self,
        path: str,
        *,
        headers: RequestHeaders | None = None,
        scheme: str = "http",
        follow_redirects: bool = False,
    ) -> TestResponse:
        return self.request("HEAD", path, headers=headers, scheme=scheme, follow_redirects=follow_redirects)

    def post(
        self,
        path: str,
        *,
        headers: RequestHeaders | None = None,
        body: bytes | None = None,
        json: object | None = None,
        data: RequestData | None = None,
        files: Mapping[str, FileValue] | None = None,
        scheme: str = "http",
        follow_redirects: bool = False,
    ) -> TestResponse:
        return self.request(
            "POST",
            path,
            headers=headers,
            body=body,
            json=json,
            data=data,
            files=files,
            scheme=scheme,
            follow_redirects=follow_redirects,
        )

    def put(
        self,
        path: str,
        *,
        headers: RequestHeaders | None = None,
        body: bytes | None = None,
        json: object | None = None,
        data: RequestData | None = None,
        files: Mapping[str, FileValue] | None = None,
        scheme: str = "http",
        follow_redirects: bool = False,
    ) -> TestResponse:
        return self.request(
            "PUT",
            path,
            headers=headers,
            body=body,
            json=json,
            data=data,
            files=files,
            scheme=scheme,
            follow_redirects=follow_redirects,
        )

    def patch(
        self,
        path: str,
        *,
        headers: RequestHeaders | None = None,
        body: bytes | None = None,
        json: object | None = None,
        data: RequestData | None = None,
        files: Mapping[str, FileValue] | None = None,
        scheme: str = "http",
        follow_redirects: bool = False,
    ) -> TestResponse:
        return self.request(
            "PATCH",
            path,
            headers=headers,
            body=body,
            json=json,
            data=data,
            files=files,
            scheme=scheme,
            follow_redirects=follow_redirects,
        )

    def delete(
        self,
        path: str,
        *,
        headers: RequestHeaders | None = None,
        body: bytes | None = None,
        json: object | None = None,
        data: RequestData | None = None,
        scheme: str = "http",
        follow_redirects: bool = False,
    ) -> TestResponse:
        return self.request(
            "DELETE",
            path,
            headers=headers,
            body=body,
            json=json,
            data=data,
            scheme=scheme,
            follow_redirects=follow_redirects,
        )

    async def arequest(
        self,
        method: str,
        path: str,
        *,
        headers: RequestHeaders | None = None,
        body: bytes | None = None,
        json: object | None = None,
        data: RequestData | None = None,
        files: Mapping[str, FileValue] | None = None,
        scheme: str = "http",
        follow_redirects: bool = False,
    ) -> TestResponse:
        if self._mode == "sync":
            result = await asyncio.to_thread(
                self._submit,
                self._arequest_impl(
                    method,
                    path,
                    headers=headers,
                    body=body,
                    json=json,
                    data=data,
                    files=files,
                    scheme=scheme,
                    follow_redirects=follow_redirects,
                ),
            )
            return cast(TestResponse, result)
        return await self._arequest_impl(
            method,
            path,
            headers=headers,
            body=body,
            json=json,
            data=data,
            files=files,
            scheme=scheme,
            follow_redirects=follow_redirects,
        )

    async def _arequest_impl(
        self,
        method: str,
        path: str,
        *,
        headers: RequestHeaders | None,
        body: bytes | None,
        json: object | None,
        data: RequestData | None,
        files: Mapping[str, FileValue] | None,
        scheme: str,
        follow_redirects: bool,
    ) -> TestResponse:
        """
        Send an asynchronous request and optionally follow redirects.

        Parameters:
            follow_redirects (bool): Whether to follow up to ten redirects.

        Returns:
            TestResponse: The final response, including redirect history when redirects are followed.

        Raises:
            RuntimeError: If more than ten redirects are encountered.
        """
        response = await self._send(
            method,
            path,
            headers=headers,
            body=body,
            json=json,
            data=data,
            files=files,
            scheme=scheme,
        )
        if not follow_redirects:
            return response

        history: list[TestResponse] = []
        current_response = response
        current_method = method.upper()
        current_body = body
        current_json = json
        current_data = data
        current_files = files
        current_headers = headers
        host = (_header_value(headers, "host") or "localhost").lower()
        current_url = f"{scheme}://{host}{path}"

        for _ in range(10):
            location = current_response.location
            if current_response.status_code not in {301, 302, 303, 307, 308} or location is None:
                current_response.history = history
                return current_response
            current_url = urljoin(current_url, location)
            target = urlsplit(current_url)
            if not _same_authority(target, host):
                # A redirect to another origin leaves the application under test; do not replay it locally.
                current_response.history = history
                return current_response

            history.append(current_response)
            scheme = target.scheme or scheme
            if current_response.status_code in {301, 302, 303} and current_method not in {"GET", "HEAD"}:
                current_method = "GET"
                current_body = None
                current_json = None
                current_data = None
                current_files = None
                current_headers = _without_headers(current_headers, {"content-type", "content-length"})

            current_response = await self._send(
                current_method,
                urlunsplit(("", "", target.path or "/", target.query, "")),
                headers=current_headers,
                body=current_body,
                json=current_json,
                data=current_data,
                files=current_files,
                scheme=scheme,
            )

        raise RuntimeError("Too many redirects")

    @asynccontextmanager
    async def astream(
        self,
        method: str,
        path: str,
        *,
        headers: RequestHeaders | None = None,
        body: bytes | None = None,
        json: object | None = None,
        scheme: str = "http",
    ):
        """
        Stream an ASGI response incrementally within an asynchronous test context.

        Parameters:
            json (object | None): JSON data to encode as the request body. Cannot be combined with ``body``.
            scheme (str): URL scheme used to construct the request scope.

        Yields:
            AsyncTestStream: The response stream, which is closed when the context exits.

        Raises:
            RuntimeError: If used with a synchronous lifespan context.
        """
        if self._mode == "sync":
            raise RuntimeError("astream requires an async test client, not a synchronous lifespan context.")
        stream = AsyncTestStream()
        stream.task = asyncio.create_task(
            self._send(
                method,
                path,
                headers=headers,
                body=body,
                json=json,
                data=None,
                files=None,
                scheme=scheme,
                stream=stream,
            )
        )
        try:
            await stream.wait_started()
            self._update_cookies(stream.headers.get("set-cookie"))
            yield stream
        finally:
            await stream.aclose()

    async def _send(
        self,
        method: str,
        path: str,
        *,
        headers: RequestHeaders | None,
        body: bytes | None,
        json: object | None,
        data: RequestData | None,
        files: Mapping[str, FileValue] | None,
        scheme: str,
        stream: AsyncTestStream | None = None,
    ) -> TestResponse:
        """
        Send an HTTP request through the ASGI application and collect its response.

        Parameters:
            method (str): HTTP method to use.
            path (str): Request path and optional query string.
            headers (RequestHeaders | None): Additional request headers.
            body (bytes | None): Raw request body.
            json (object | None): JSON value to encode as the request body.
            data (RequestData | None): Form fields to encode as the request body.
            files (Mapping[str, FileValue] | None): Files to include in multipart form data.
            scheme (str): Request URL scheme.
            stream (AsyncTestStream | None): Stream that receives response messages as they are sent.

        Returns:
            TestResponse: The application's response.

        Raises:
            RuntimeError: If the application does not send a complete HTTP response, for example because a stream failed.
        """
        payload, content_type = _encode_request_body(body=body, json=json, data=data, files=files)

        if headers is None:
            header_items: list[tuple[str, str]] = []
        elif isinstance(headers, Mapping):
            header_items = list(cast(Mapping[str, str], headers).items())
        else:
            header_items = list(headers)
        normalized_names = [key.lower() for key, _ in header_items]
        if "host" not in normalized_names:
            header_items.insert(0, ("host", "localhost"))
            normalized_names.insert(0, "host")
        if content_type and "content-type" not in normalized_names:
            header_items.append(("content-type", content_type))
            normalized_names.append("content-type")
        if payload and "content-length" not in normalized_names:
            header_items.append(("content-length", str(len(payload))))

        supplied_cookies = [value for (key, value) in header_items if key.lower() == "cookie"]
        header_items = [(key, value) for (key, value) in header_items if key.lower() != "cookie"]
        cookie_header = _merge_cookie_headers("; ".join(supplied_cookies) or None, self._cookies)
        if cookie_header:
            header_items.append(("cookie", cookie_header))

        raw_headers = [(key.lower().encode("latin-1"), value.encode("latin-1")) for key, value in header_items]
        scope: Scope = {
            "type": "http",
            "asgi": {"version": "3.0", "spec_version": "2.3"},
            "http_version": "1.1",
            "method": method.upper(),
            "scheme": scheme.lower(),
            **_target_scope(path),
            "headers": raw_headers,
            "client": ("127.0.0.1", 50000),
            "server": ("localhost", 80),
        }

        queue: list[Message] = [{"type": "http.request", "body": payload, "more_body": False}]
        start_message: Message | None = None
        body_chunks: list[bytes] = []
        complete = False

        async def receive() -> Message:
            """
            Provide the next queued message, or an HTTP disconnect message when the stream disconnects.

            Returns:
                Message: The next queued message or an HTTP disconnect message.
            """
            if queue:
                return queue.pop(0)
            if stream is None:
                await asyncio.Event().wait()
            else:
                await stream.disconnected.wait()
            return {"type": "http.disconnect"}

        async def send(message: Message) -> None:
            """
            Process an ASGI response message and forward or collect it for the response.

            Parameters:
                message (Message): ASGI response message to process.
            """
            nonlocal start_message, complete
            if stream is not None:
                await stream.send(message)
            if message["type"] == "http.response.start":
                start_message = message
            elif message["type"] == "http.response.body":
                complete = not message.get("more_body", False)
                if stream is None:
                    body_chunks.append(bytes(message.get("body", b"")))

        await self.app(scope, receive, send)

        if start_message is None:
            raise RuntimeError("No response start message from application")
        if stream is None and not complete:  # An AsyncTestStream reports this itself, unless the test left early.
            # A real server closes the connection here, so the client would see an error rather than a short response.
            raise RuntimeError("Application ended an incomplete response.")

        decoded_headers = _decode_raw_headers(start_message.get("headers", []))

        self._update_cookies(decoded_headers.get("set-cookie"))
        return TestResponse(
            status_code=int(start_message["status"]),
            headers=Headers(decoded_headers),
            body=b"".join(body_chunks),
        )

    def websocket_connect(
        self,
        path: str,
        *,
        headers: RequestHeaders | None = None,
        origin: str | None = "http://localhost",
        subprotocols: Sequence[str] = (),
        scheme: str = "ws",
    ) -> SyncWebSocketSession:
        if self._mode != "sync":
            raise RuntimeError("websocket_connect() requires `with app.test_client()`.")
        transport = _WebSocketTransport(
            self,
            path,
            headers=headers,
            origin=origin,
            subprotocols=subprotocols,
            scheme=scheme,
        )
        return SyncWebSocketSession(self, transport)

    def awebsocket_connect(
        self,
        path: str,
        *,
        headers: RequestHeaders | None = None,
        origin: str | None = "http://localhost",
        subprotocols: Sequence[str] = (),
        scheme: str = "ws",
    ) -> AsyncWebSocketSession:
        if self._mode != "async":
            raise RuntimeError("awebsocket_connect() requires `async with app.test_client()`.")
        transport = _WebSocketTransport(
            self,
            path,
            headers=headers,
            origin=origin,
            subprotocols=subprotocols,
            scheme=scheme,
        )
        return AsyncWebSocketSession(transport)

    def _update_cookies(self, set_cookie_header: str | None) -> None:
        if not set_cookie_header:
            return
        for raw_cookie in set_cookie_header.split("\n"):
            # Not SimpleCookie.load(), which skips values that browsers accept, such as JSON.
            pair, *attributes = raw_cookie.split(";")
            key, _, value = (part.strip() for part in pair.partition("="))
            morsel: Morsel[str] = Morsel()
            for attribute in attributes:
                name, _, setting = (part.strip() for part in attribute.partition("="))
                if morsel.isReservedKey(name):
                    morsel[name] = setting
            if value and not _cookie_expired(morsel):
                self._cookies[key] = value
            else:
                self._cookies.pop(key, None)


class _WebSocketTransport:
    def __init__(
        self,
        client: TestClient,
        path: str,
        *,
        headers: RequestHeaders | None,
        origin: str | None,
        subprotocols: Sequence[str],
        scheme: str,
    ) -> None:
        self.client = client
        self.path = path
        self.headers = headers
        self.origin = origin
        self.subprotocols = tuple(subprotocols)
        self.scheme = scheme
        self._incoming: asyncio.Queue[Message] | None = None
        self._outgoing: asyncio.Queue[Message] | None = None
        self._task: asyncio.Task[None] | None = None
        self.accepted_subprotocol: str | None = None
        self.response_headers: dict[str, str] = {}
        self.closed = False
        self._gone = False

    async def start(self) -> None:
        normalized_headers = {"host": "localhost"}
        if self.headers:
            items = cast(Mapping[str, str], self.headers).items() if isinstance(self.headers, Mapping) else self.headers
            normalized_headers.update({key.lower(): value for key, value in items})
        if self.origin is not None:
            # An Origin passed in ``headers`` wins over the default, so cross-origin rejection can be tested that way.
            normalized_headers.setdefault("origin", self.origin)
        cookie_header = _merge_cookie_headers(normalized_headers.get("cookie"), self.client._cookies)
        if cookie_header:
            normalized_headers["cookie"] = cookie_header
        raw_headers = [(key.encode("latin-1"), value.encode("latin-1")) for key, value in normalized_headers.items()]
        self._incoming = asyncio.Queue()
        self._outgoing = asyncio.Queue()

        async def receive() -> Message:
            if self._incoming is None:
                raise RuntimeError("WebSocket test transport is not running.")
            return await self._incoming.get()

        async def send(message: Message) -> None:
            if self._outgoing is None:
                raise RuntimeError("WebSocket test transport is not running.")
            if self._gone:
                raise OSError("The client has disconnected.")
            await self._outgoing.put(message)

        scope: Scope = {
            "type": "websocket",
            "asgi": {"version": "3.0", "spec_version": "2.5"},
            "http_version": "1.1",
            "scheme": self.scheme,
            **_target_scope(self.path),
            "headers": raw_headers,
            "client": ("127.0.0.1", 50000),
            "server": ("localhost", 80),
            "subprotocols": list(self.subprotocols),
            "extensions": {"websocket.http.response": {}},
        }
        self._task = asyncio.create_task(self.client.app(scope, receive, send))
        await self._incoming.put({"type": "websocket.connect"})
        first = await self._next_output()
        if first.get("type") == "websocket.accept":
            self.accepted_subprotocol = first.get("subprotocol")
            self.response_headers = _decode_raw_headers(first.get("headers", []))
            return
        if first.get("type") == "websocket.close":
            await self._finish_task()
            raise WebSocketHandshakeError(403)
        if first.get("type") == "websocket.http.response.start":
            status = int(first.get("status", 403))
            headers = _decode_raw_headers(first.get("headers", []))
            body = bytearray()
            while True:
                message = await self._next_output()
                if message.get("type") != "websocket.http.response.body":
                    raise RuntimeError("Invalid WebSocket denial response.")
                body.extend(bytes(message.get("body", b"")))
                if not message.get("more_body", False):
                    break
            await self._finish_task()
            raise WebSocketHandshakeError(status, bytes(body), headers)
        raise RuntimeError(f"Unexpected WebSocket handshake message: {first.get('type')!r}")

    async def send_text(self, value: str) -> None:
        await self._put({"type": "websocket.receive", "text": value})

    async def send_bytes(self, value: bytes) -> None:
        await self._put({"type": "websocket.receive", "bytes": value})

    async def send_json(self, value: object) -> None:
        await self.send_text(_json_dumps(value))

    async def receive_text(self) -> str:
        message = await self._next_output()
        self._raise_if_closed(message)
        value = message.get("text")
        if not isinstance(value, str):
            raise RuntimeError("Expected a WebSocket text message from the application.")
        return value

    async def receive_bytes(self) -> bytes:
        message = await self._next_output()
        self._raise_if_closed(message)
        value = message.get("bytes")
        if not isinstance(value, bytes):
            raise RuntimeError("Expected a WebSocket binary message from the application.")
        return value

    async def receive_json(self) -> Any:
        return json.loads(await self.receive_text())

    async def close(self, code: int = 1000, reason: str = "") -> None:
        # Even after the server closed the socket the app task may still be running (or have failed), so always
        # deliver the disconnect and await it; otherwise its exceptions are lost and the task leaks.
        self.closed = True
        if self._task is not None and not self._task.done():
            await self._put({"type": "websocket.disconnect", "code": code, "reason": reason})
        await self._finish_task()

    async def _put(self, message: Message) -> None:
        if self._incoming is None:
            raise RuntimeError("WebSocket test transport is not connected.")
        await self._incoming.put(message)

    async def _next_output(self) -> Message:
        if self._outgoing is None:
            raise RuntimeError("WebSocket test transport is not connected.")
        return await asyncio.wait_for(self._outgoing.get(), timeout=5)

    def _raise_if_closed(self, message: Message) -> None:
        if message.get("type") == "websocket.close":
            self.closed = True
            raise WebSocketDisconnect(int(message.get("code", 1000)), str(message.get("reason", "")))
        if message.get("type") != "websocket.send":
            raise RuntimeError(f"Unexpected WebSocket output: {message.get('type')!r}")

    async def _finish_task(self) -> None:
        if self._task is not None:
            # A handler may still answer what the client sent before it left. One that only sends learns that the client
            # has left when a send fails, as on a real server.
            await asyncio.wait({self._task}, timeout=1)
            self._gone = self.closed
            await asyncio.wait_for(self._task, timeout=5)
            self._task = None


class SyncWebSocketSession:
    def __init__(self, client: TestClient, transport: _WebSocketTransport) -> None:
        self._client = client
        self._transport = transport

    @property
    def accepted_subprotocol(self) -> str | None:
        return self._transport.accepted_subprotocol

    @property
    def response_headers(self) -> dict[str, str]:
        return dict(self._transport.response_headers)

    def __enter__(self) -> Self:
        self._client._submit(self._transport.start())
        return self

    def __exit__(self, exc_type: object, exc: object, traceback: object) -> None:
        self._client._submit(self._transport.close())

    def send_text(self, value: str) -> None:
        self._client._submit(self._transport.send_text(value))

    def send_bytes(self, value: bytes) -> None:
        self._client._submit(self._transport.send_bytes(value))

    def send_json(self, value: object) -> None:
        self._client._submit(self._transport.send_json(value))

    def receive_text(self) -> str:
        return self._client._submit(self._transport.receive_text())

    def receive_bytes(self) -> bytes:
        return self._client._submit(self._transport.receive_bytes())

    def receive_json(self) -> Any:
        return self._client._submit(self._transport.receive_json())

    def close(self, code: int = 1000, reason: str = "") -> None:
        self._client._submit(self._transport.close(code, reason))


class AsyncWebSocketSession:
    def __init__(self, transport: _WebSocketTransport) -> None:
        self._transport = transport

    @property
    def accepted_subprotocol(self) -> str | None:
        return self._transport.accepted_subprotocol

    @property
    def response_headers(self) -> dict[str, str]:
        return dict(self._transport.response_headers)

    async def __aenter__(self) -> Self:
        await self._transport.start()
        return self

    async def __aexit__(self, exc_type: object, exc: object, traceback: object) -> None:
        await self._transport.close()

    async def send_text(self, value: str) -> None:
        await self._transport.send_text(value)

    async def send_bytes(self, value: bytes) -> None:
        await self._transport.send_bytes(value)

    async def send_json(self, value: object) -> None:
        await self._transport.send_json(value)

    async def receive_text(self) -> str:
        return await self._transport.receive_text()

    async def receive_bytes(self) -> bytes:
        return await self._transport.receive_bytes()

    async def receive_json(self) -> Any:
        return await self._transport.receive_json()

    async def close(self, code: int = 1000, reason: str = "") -> None:
        await self._transport.close(code, reason)


def _decode_raw_headers(raw_headers: Sequence[tuple[bytes, bytes]]) -> dict[str, str]:
    """Decode response headers with lowercase names, joining repeated values (such as Set-Cookie) with newlines."""
    decoded: dict[str, str] = {}
    for key_raw, value_raw in raw_headers:
        key = key_raw.decode("latin-1").lower()
        value = value_raw.decode("latin-1")
        decoded[key] = f"{decoded[key]}\n{value}" if key in decoded else value
    return decoded


def _encode_request_body(
    *,
    body: bytes | None,
    json: object | None,
    data: RequestData | None,
    files: Mapping[str, FileValue] | None,
) -> tuple[bytes, str | None]:
    provided = sum(value is not None for value in (body, json, data, files))
    if provided > 1 and not (data is not None and files is not None and body is None and json is None):
        raise ValueError("Use only one of body, json, or data/files per request.")

    if json is not None:
        return _json_dumps(json).encode("utf-8"), "application/json"
    if files is not None:
        return _encode_multipart(data, files)
    if data is not None:
        return urlencode(_flatten_data(data), doseq=True).encode("utf-8"), "application/x-www-form-urlencoded"
    if body is not None:
        return body, None
    return b"", None


def _json_dumps(value: object) -> str:
    return json.dumps(value, separators=(",", ":"), ensure_ascii=False)
