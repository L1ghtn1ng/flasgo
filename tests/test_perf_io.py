"""Behaviour that the static-file, SSE, and WebSocket JSON fast paths must keep."""

import asyncio
import threading
from collections.abc import AsyncIterator
from pathlib import Path
from typing import Any, BinaryIO

import pytest

from flasgo import Flasgo, NDJSONResponse, Request, Response, ServerSentEvent, WebSocket, WebSocketDisconnect
from flasgo import staticfiles as staticfiles_module
from flasgo.staticfiles import StaticFileResponse

_CHUNK = staticfiles_module._STREAM_CHUNK_SIZE


def _track_handles(monkeypatch: pytest.MonkeyPatch) -> tuple[list[BinaryIO], set[int]]:
    """Record every opened static handle and the threads that open or read one."""
    handles: list[BinaryIO] = []
    threads: set[int] = set()
    original_open, original_read = staticfiles_module._open_static_file, staticfiles_module._read_static_chunk

    def tracked_open(path: Path) -> BinaryIO:
        threads.add(threading.get_ident())
        handles.append(original_open(path))
        return handles[-1]

    def tracked_read(handle: BinaryIO, limit: int) -> bytes:
        threads.add(threading.get_ident())
        return original_read(handle, limit)

    monkeypatch.setattr(staticfiles_module, "_open_static_file", tracked_open)
    monkeypatch.setattr(staticfiles_module, "_read_static_chunk", tracked_read)
    return handles, threads


@pytest.mark.parametrize("size", [0, 1, _CHUNK - 1, _CHUNK, _CHUNK + 1, 2 * _CHUNK])
def test_static_file_messages_around_the_chunk_boundary(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, size: int) -> None:
    payload = bytes(index % 251 for index in range(size))
    path = tmp_path / "asset.bin"
    path.write_bytes(payload)
    handles, threads = _track_handles(monkeypatch)
    sent: list[dict[str, Any]] = []

    async def send(message: dict[str, Any]) -> None:
        sent.append(message)

    asyncio.run(StaticFileResponse(path, 0, headers={}, content_type="application/octet-stream").send(send))

    start, *chunks, final = sent
    assert dict(start["headers"])[b"content-length"] == str(size).encode()
    assert [chunk["body"] for chunk in chunks] == [payload[index : index + _CHUNK] for index in range(0, size, _CHUNK)]
    assert all(chunk["more_body"] for chunk in chunks)
    assert final == {"type": "http.response.body", "body": b"", "more_body": False}
    assert [handle.closed for handle in handles] == [True]
    assert threading.get_ident() not in threads


def test_static_handle_is_closed_when_reading_fails(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    path = tmp_path / "asset.bin"
    path.write_bytes(b"contents")
    handles, _ = _track_handles(monkeypatch)

    def failing_read(handle: BinaryIO, limit: int) -> bytes:
        raise OSError("disk failure")

    monkeypatch.setattr(staticfiles_module, "_read_static_chunk", failing_read)
    sent: list[dict[str, Any]] = []

    async def send(message: dict[str, Any]) -> None:
        sent.append(message)

    with pytest.raises(OSError, match="disk failure"):
        asyncio.run(StaticFileResponse(path, 8, headers={}, content_type="text/plain").send(send))
    assert sent == []
    assert [handle.closed for handle in handles] == [True]


@pytest.mark.parametrize("size", [8, 3 * _CHUNK])
@pytest.mark.parametrize("failing_message", [0, 1])
def test_static_handle_is_closed_when_the_client_leaves(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, size: int, failing_message: int
) -> None:
    path = tmp_path / "asset.bin"
    path.write_bytes(b"x" * size)
    handles, _ = _track_handles(monkeypatch)
    count = 0

    async def send(message: dict[str, Any]) -> None:
        nonlocal count
        count += 1
        if count > failing_message:
            raise ConnectionResetError

    with pytest.raises(ConnectionResetError):
        asyncio.run(StaticFileResponse(path, size, headers={}, content_type="text/plain").send(send))
    assert [handle.closed for handle in handles] == [True]


@pytest.mark.parametrize("size", [3, _CHUNK, _CHUNK + 1])
@pytest.mark.parametrize("change", [-2, 5])
def test_file_that_changes_before_the_first_read_keeps_the_announced_length(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, size: int, change: int
) -> None:
    path = tmp_path / "asset.bin"
    path.write_bytes(b"x" * size)
    original_fstat = staticfiles_module.os.fstat

    def fstat_then_change(descriptor: int) -> Any:
        stat = original_fstat(descriptor)
        path.write_bytes(b"x" * (size + change))
        return stat

    handles, _ = _track_handles(monkeypatch)
    monkeypatch.setattr(staticfiles_module.os, "fstat", fstat_then_change)
    sent: list[dict[str, Any]] = []

    async def send(message: dict[str, Any]) -> None:
        sent.append(message)

    response = StaticFileResponse(path, size, headers={}, content_type="text/plain")
    if change < 0:
        with pytest.raises(RuntimeError, match="became shorter"):
            asyncio.run(response.send(send))
        assert not any(message.get("more_body") is False for message in sent)
    else:
        asyncio.run(response.send(send))
        assert sum(len(message.get("body", b"")) for message in sent) == size
    assert [handle.closed for handle in handles] == [True]


def test_static_body_and_etag_come_from_one_file_when_it_is_replaced(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    asset = tmp_path / "asset.bin"
    asset.write_bytes(b"old")
    original_open = staticfiles_module._open_static_file

    def open_then_replace(path: Path) -> BinaryIO:
        handle = original_open(path)
        replacement = tmp_path / "next.bin"
        replacement.write_bytes(b"replacement")
        replacement.replace(asset)
        return handle

    client = Flasgo(static_folder=tmp_path).test_client()
    expected = client.head("/static/asset.bin").headers["etag"]
    monkeypatch.setattr(staticfiles_module, "_open_static_file", open_then_replace)
    response = client.get("/static/asset.bin")

    assert response.body == b"old"
    assert response.headers["etag"] == expected
    assert response.headers["content-length"] == "3"


def test_sse_metadata_rejects_exactly_the_ascii_control_characters() -> None:
    for codepoint in [*range(0x100), 0x2028, 0xFEFF, 0x1F600]:
        value = f"a{chr(codepoint)}b"
        if codepoint < 0x20 or codepoint == 0x7F:
            with pytest.raises(ValueError, match="without control characters"):
                ServerSentEvent(None, event=value)
            with pytest.raises(ValueError, match="without control characters"):
                ServerSentEvent(None, id=value)
        else:
            assert ServerSentEvent(None, event=value, id=value).id == value


async def _connected(texts: list[str], sent: list[dict[str, Any]]) -> WebSocket:
    queue: list[dict[str, Any]] = [{"type": "websocket.connect"}, *({"type": "websocket.receive", "text": text} for text in texts)]

    async def receive() -> dict[str, Any]:
        return queue.pop(0)

    async def send(message: dict[str, Any]) -> None:
        sent.append(message)

    websocket = WebSocket({"type": "websocket", "headers": []}, receive, send, max_message_bytes=1_000_000, max_messages_per_minute=60)
    await websocket.receive_connect()
    await websocket.accept()
    return websocket


@pytest.mark.parametrize("text", ["NaN", "[Infinity]", '{"a":-Infinity}', "\ufeff{}", "", "{} x", '"\n"', "[" * 200_000])
def test_websocket_json_rejects_invalid_documents(text: str) -> None:
    async def check() -> None:
        sent: list[dict[str, Any]] = []
        websocket = await _connected([text], sent)
        with pytest.raises(WebSocketDisconnect) as rejected:
            await websocket.receive_json()
        assert rejected.value.code == 1007
        assert sent[-1] == {"type": "websocket.close", "code": 1007, "reason": "Invalid JSON"}

    asyncio.run(check())


def test_websocket_json_encoding_is_compact_strict_and_reusable_after_errors() -> None:
    async def check() -> None:
        sent: list[dict[str, Any]] = []
        websocket = await _connected([' {"a": [1, "é"]} '], sent)
        circular: list[Any] = []
        circular.append(circular)
        for invalid, message in ((float("nan"), "Out of range"), (float("inf"), "Out of range"), (circular, "Circular reference")):
            with pytest.raises(ValueError, match=message):
                await websocket.send_json(invalid)
        with pytest.raises(TypeError):
            await websocket.send_json(object())
        value = await websocket.receive_json()
        await websocket.send_json(value)
        assert [message["type"] for message in sent] == ["websocket.accept", "websocket.send"]
        assert sent[-1]["text"] == '{"a":[1,"é"]}'

    asyncio.run(check())


def test_websocket_json_with_a_lone_surrogate_can_still_be_sent() -> None:
    async def check() -> None:
        sent: list[dict[str, Any]] = []
        websocket = await _connected([], sent)
        await websocket.send_json({"a": "\ud800"})
        assert sent[-1]["text"] == '{"a":"?"}'

    asyncio.run(check())


def test_stream_items_are_limited_by_the_settings_of_the_application() -> None:
    app = Flasgo(settings={"MAX_VALIDATION_WORK": 1})

    @app.get("/<int:size>")
    async def endpoint(size: int) -> NDJSONResponse:
        async def items() -> AsyncIterator[list[int]]:
            yield [1] * size

        return NDJSONResponse(items())

    client = app.test_client()
    assert client.get("/50").json() == [1] * 50
    with pytest.raises(RuntimeError):
        client.get("/500")


def test_stream_that_was_not_sent_waits_for_cleanup_capacity() -> None:
    """A hook that replaces a stream leaves it to the end of the request to close it."""
    waited: list[bool] = []

    class Stream(NDJSONResponse):
        async def aclose(self) -> None:
            waited.append(self._waits_for_cleanup)
            await super().aclose()

    app = Flasgo()

    @app.get("/")
    async def endpoint() -> Stream:
        async def items() -> AsyncIterator[int]:
            yield 1

        return Stream(items())

    @app.after_request
    async def replace(_request: Request, _response: Response) -> Response:
        return Response.text("replaced")

    assert app.test_client().get("/").text == "replaced"
    assert waited
    assert all(waited)
