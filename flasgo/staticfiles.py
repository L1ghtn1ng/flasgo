import asyncio
import mimetypes
import os
import re
from dataclasses import dataclass
from email.utils import formatdate
from functools import lru_cache
from pathlib import Path, PurePosixPath
from stat import S_ISREG
from typing import BinaryIO, cast, override

from ._paths import require_directory, safe_relative_path
from ._request import Request
from .exceptions import HTTPException
from .response import Response
from .types import Send

_STREAM_CHUNK_SIZE = 64 * 1024
_MAX_CHECKED_SIZE = 1024 * 1024
_UTF8 = "; charset=utf-8"
# Where HTML, CSS, and XML files name their encoding.
# A tag ends at the first ">" outside a quoted value, and only a quote right after "=" opens such a value.
_META_TAG = re.compile(rb"""<meta[\s/](?:[^>=]++|=\s*+(?:"[^"]*+"?|'[^']*+'?|[^\s>]*+))*+""", re.IGNORECASE)
_META_ENCODING = re.compile(rb"""charset\s*=\s*+["']?\s*+([^\s"'/<>;]+)""", re.IGNORECASE)
_FIRST_LINE_ENCODING = re.compile(rb"""@charset\s+"([^"]*)"|<\?xml\s[^<>]*?encoding\s*=\s*["']([^"']*)""", re.IGNORECASE)


def _open_static_file(path: Path) -> BinaryIO:
    return cast(BinaryIO, path.open("rb"))


def _read_static_chunk(handle: BinaryIO, limit: int) -> bytes:
    return handle.read(min(limit, _STREAM_CHUNK_SIZE))


def _open_and_read_first_chunk(path: Path, checked: os.stat_result | None) -> tuple[BinaryIO | None, os.stat_result, bytes, bool]:
    """Open a file, stat that handle, and read its first chunk. Blocking; run it in a worker thread.

    ``checked`` is the version of the file that was found to be UTF-8, if any. The last item tells whether this one is not.

    A file that fits in one chunk is closed here and returned without a handle. That spares small assets one
    worker-thread round trip each for reading and closing.
    """
    handle = _open_static_file(path)
    try:
        stat = os.fstat(handle.fileno())
        not_utf8 = False
        if checked is not None and _etag(checked) != _etag(stat):  # Replaced meanwhile.
            not_utf8 = not _content_is_utf8(handle, stat.st_size)
            handle.seek(0)
        chunk = _read_static_chunk(handle, stat.st_size)
    except BaseException:
        handle.close()
        raise
    if len(chunk) == stat.st_size:
        handle.close()
        return None, stat, chunk, not_utf8
    return handle, stat, chunk, not_utf8


class StaticFileResponse(Response):
    """Stream a contained static file without buffering it on the event loop."""

    __slots__ = ("_checked", "_path", "_size")

    def __init__(
        self,
        path: Path,
        size: int,
        *,
        headers: dict[str, str],
        content_type: str,
        checked: os.stat_result | None = None,
    ) -> None:
        self._checked = checked
        self._path = path
        self._size = size
        super().__init__(
            body=b"",
            headers=headers,
            content_type=content_type,
            allow_public_cache=True,
        )

    @override
    def prepare(self) -> None:
        super().prepare()
        if not self.body:
            self.headers["content-length"] = str(self._size)

    @override
    async def send(self, send: Send, *, head_only: bool = False) -> None:
        if self.body:
            await super().send(send, head_only=head_only)
            return

        handle: BinaryIO | None = None
        chunk = b""
        if not head_only:
            handle, stat, chunk, not_utf8 = await asyncio.to_thread(_open_and_read_first_chunk, self._path, self._checked)
        try:
            if not head_only:
                self._size = stat.st_size
                self.headers["etag"] = _etag(stat)
                self.headers["last-modified"] = _http_date(stat.st_mtime)
                if not_utf8:
                    self.headers["content-type"] = self.headers["content-type"].removesuffix(_UTF8)
            self.prepare()
            raw_headers = [(key.encode("latin-1"), value.encode("latin-1")) for key, value in self.headers.items()]
            raw_headers.extend((b"set-cookie", cookie.encode("latin-1")) for cookie in self.cookies)
            await send({"type": "http.response.start", "status": self.status_code, "headers": raw_headers})
            # The file can be overwritten in place meanwhile, but the client was told this length.
            remaining = 0 if head_only else self._size
            while remaining:
                if not chunk:
                    # Without a final message, the server closes the connection, so the client sees that data is missing.
                    raise RuntimeError(f"The static file {self._path.name!r} became shorter while it was sent.")
                remaining -= len(chunk)
                await send({"type": "http.response.body", "body": chunk, "more_body": True})
                chunk = await asyncio.to_thread(_read_static_chunk, handle, remaining) if remaining and handle is not None else b""
            await send({"type": "http.response.body", "body": b"", "more_body": False})
        finally:
            if handle is not None:
                await asyncio.to_thread(handle.close)


def _http_date(timestamp: float) -> str:
    return formatdate(timestamp, usegmt=True)


def _etag(stat: os.stat_result) -> str:
    return f'"{stat.st_mtime_ns:x}-{stat.st_size:x}"'


def _normalize_static_path(value: str) -> PurePosixPath:
    candidate = safe_relative_path(value, allow_dotfiles=False)
    if candidate is None:
        raise HTTPException(404, "Not Found")
    return candidate


@dataclass(slots=True, frozen=True)
class StaticDirectory:
    root: Path
    url_path: str
    cache_max_age: int


def resolve_static_directory(directory: str | Path, *, url_path: str, cache_max_age: int) -> StaticDirectory:
    root = require_directory(directory, "Static")
    if not url_path.startswith("/"):
        raise ValueError("Static url_path must start with '/'.")
    if url_path.endswith("/") and url_path != "/":
        raise ValueError("Static url_path must not end with '/'.")
    if cache_max_age < 0:
        raise ValueError("Static cache_max_age must be greater than or equal to 0.")
    return StaticDirectory(root=root, url_path=url_path, cache_max_age=cache_max_age)


# Encodings browsers transparently decode; anything else is an archive the user downloads as-is.
_TRANSPARENT_ENCODINGS = frozenset({"gzip", "br"})
_ARCHIVE_CONTENT_TYPES = {
    "gzip": "application/gzip",
    "bzip2": "application/x-bzip2",
    "xz": "application/x-xz",
    "compress": "application/x-compress",
}


async def build_static_response(
    directory: StaticDirectory,
    filename: str,
    *,
    request: Request,
) -> Response:
    """Serve one file from ``directory``, resolving and stat-ing it off the event loop."""
    relative = _normalize_static_path(filename)
    # Guess from the requested name: a symlink target such as ``app.js.3f2a`` has no useful suffix.
    content_type, encoding = mimetypes.guess_file_type(relative.name)
    is_text = content_type is not None and content_type.startswith("text/") and encoding is None
    resolved, stat, is_utf8 = await asyncio.to_thread(_locate_static_file, directory, relative, is_text)
    etag = _etag(stat)
    last_modified = _http_date(stat.st_mtime)
    cache_control = f"public, max-age={directory.cache_max_age}"
    if _etag_matches(request.headers.get("if-none-match"), etag):
        return Response(
            body=b"",
            status_code=304,
            headers={"etag": etag, "last-modified": last_modified, "cache-control": cache_control},
            allow_public_cache=True,
        )

    if encoding is not None and (encoding not in _TRANSPARENT_ENCODINGS or content_type in {None, "application/x-tar"}):
        # e.g. ``.tar.gz`` or ``.xz``: sending Content-Encoding would make browsers decode (or fail to decode) the
        # download, so serve the archive itself.
        content_type, encoding = _ARCHIVE_CONTENT_TYPES.get(encoding, "application/octet-stream"), None
    if is_utf8:
        content_type = f"{content_type}{_UTF8}"  # Without it, browsers fall back to an older encoding.
    headers = {"cache-control": cache_control, "etag": etag, "last-modified": last_modified}
    if encoding:
        headers["content-encoding"] = encoding
    return StaticFileResponse(
        resolved,
        stat.st_size,
        headers=headers,
        content_type=content_type or "application/octet-stream",
        checked=stat if is_utf8 else None,
    )


def _locate_static_file(directory: StaticDirectory, relative: PurePosixPath, is_text: bool) -> tuple[Path, os.stat_result, bool]:
    """Resolve a contained regular file, and tell whether it is UTF-8 text. Blocking; run it in a worker thread."""
    try:
        resolved = directory.root.joinpath(*relative.parts).resolve(strict=True)
        resolved.relative_to(directory.root)
        stat = resolved.stat()
    except OSError, ValueError:
        raise HTTPException(404, "Not Found") from None
    if not S_ISREG(stat.st_mode):
        raise HTTPException(404, "Not Found")
    try:
        is_utf8 = is_text and _is_utf8(resolved, stat.st_mtime_ns, stat.st_size)
    except OSError:  # Sending it will fail as well, and report why.
        is_utf8 = False
    return resolved, stat, is_utf8


@lru_cache(maxsize=4096)
def _is_utf8(path: Path, modified: int, size: int) -> bool:
    """Return whether a text file is certainly UTF-8. ``modified`` and ``size`` identify its version in the cache."""
    if size > _MAX_CHECKED_SIZE:
        return False  # Without opening it.
    with path.open("rb") as file:
        return _content_is_utf8(file, size)


def _content_is_utf8(file: BinaryIO, size: int) -> bool:
    """Return whether an open text file is certainly UTF-8.

    When in doubt it is not, because the header has priority over what the file declares and what the browser detects.
    """
    if size > _MAX_CHECKED_SIZE:
        return False
    content = file.read(_MAX_CHECKED_SIZE)
    if b"\x1b" in content or b"\0" in content:
        return False  # Bytes of ISO-2022-JP or UTF-16, which are valid UTF-8 too.
    # All of them, because the first may be in a comment.
    declared = [name for tag in _META_TAG.findall(content) for name in _META_ENCODING.findall(tag)]
    if (first_line := _FIRST_LINE_ENCODING.match(content)) is not None:
        declared.append(first_line[1] or first_line[2] or b"")
    if any(name.lower() not in {b"utf-8", b"utf8"} for name in declared):
        return False
    try:
        content.decode("utf-8")
    except UnicodeDecodeError:
        return False
    return True


def _etag_matches(if_none_match: str | None, etag: str) -> bool:
    """Apply RFC 9110 weak comparison to an ``If-None-Match`` list, including ``*``."""
    if if_none_match is None:
        return False
    if if_none_match.strip() == "*":
        return True
    target = etag.removeprefix("W/")
    return any(candidate.strip().removeprefix("W/") == target for candidate in if_none_match.split(","))
