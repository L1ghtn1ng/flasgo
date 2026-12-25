import json
import logging
import re
from datetime import UTC, datetime
from itertools import chain
from typing import Any, TextIO, override

from ._otel import current_trace_ids

_FIELD_RE = re.compile(r"[^a-zA-Z0-9_.:/@+\\-]")
_OWNED_HANDLER = "_flasgo_owned_handler"
_CONTROL_CHARACTER_RE = re.compile(r"[\x00-\x08\x0b-\x1f\x7f-\x9f]")
_ROUTE_PARAMETER_RE = re.compile(r"(<[A-Za-z0-9_:]{1,100}>)")
_STANDARD_RECORD_FIELDS = frozenset(logging.makeLogRecord({}).__dict__)


def sanitize_log_value(value: object, *, limit: int = 256) -> str:
    raw = "" if value is None else str(value)
    escaped = raw.replace("\r", r"\r").replace("\n", r"\n").replace("\x00", r"\0")
    normalized = _FIELD_RE.sub("?", escaped)
    return normalized[:limit]


class FlasgoJSONFormatter(logging.Formatter):
    """Format bounded Flasgo event fields as one JSON object."""

    @override
    def format(self, record: logging.LogRecord) -> str:
        payload: dict[str, Any] = {
            "timestamp": datetime.fromtimestamp(record.created, UTC).isoformat(),
            "level": record.levelname,
            "logger": record.name,
            "message": record.getMessage(),
        }
        for key, value in record.__dict__.items():
            if key in _STANDARD_RECORD_FIELDS or key.startswith("_"):
                continue
            payload[key] = value
        if record.exc_info:
            payload["exception"] = self.formatException(record.exc_info)
        if record.stack_info:
            payload["stack"] = self.formatStack(record.stack_info)
        return json.dumps(payload, separators=(",", ":"), ensure_ascii=False, default=str, allow_nan=False)


def _indent_continuation(text: str) -> str:
    """Make sure that text inside an exception message cannot look like another log record.

    Every line but the first is indented, and control characters are escaped, since a terminal would let them move the
    cursor or erase lines.
    """
    return "\n  ".join(_CONTROL_CHARACTER_RE.sub(lambda match: f"\\x{ord(match[0]):02x}", line) for line in text.splitlines())


class _FlasgoTextFormatter(logging.Formatter):
    @override
    def format(self, record: logging.LogRecord) -> str:
        pieces = [record.getMessage()]
        for key in (
            "event",
            "request_id",
            "trace_id",
            "span_id",
            "method",
            "route",
            "status",
            "client",
            "duration_ms",
            "outcome",
            "close_code",
        ):
            value = getattr(record, key, None)
            if value is not None:
                pieces.append(f"{key}={value}")
        line = f"{record.levelname.lower()} {' '.join(pieces)}"
        if record.exc_info and not record.exc_text:
            record.exc_text = self.formatException(record.exc_info)
        if record.exc_text:
            line = f"{line}\n{_indent_continuation(record.exc_text)}"
        if record.stack_info:
            line = f"{line}\n{_indent_continuation(self.formatStack(record.stack_info))}"
        return line


def configure_logging(
    *,
    format: str = "text",
    level: str | int = "INFO",
    stream: TextIO | None = None,
) -> logging.Logger:
    """Configure only the ``flasgo`` logger hierarchy."""

    normalized = format.strip().lower()
    if normalized not in {"text", "json"}:
        raise ValueError("LOG_FORMAT must be 'text' or 'json'.")
    if isinstance(level, str):
        # logging.setLevel only accepts upper-case names, while LOG_LEVEL validation is case-insensitive.
        level = level.strip().upper()
    logger = logging.getLogger("flasgo")
    logger.setLevel(level)
    handler = next((item for item in logger.handlers if getattr(item, _OWNED_HANDLER, False)), None)
    if handler is None:
        handler = logging.StreamHandler(stream)
        setattr(handler, _OWNED_HANDLER, True)
        logger.addHandler(handler)
    elif stream is not None and isinstance(handler, logging.StreamHandler):
        handler.setStream(stream)
    handler.setLevel(level)
    handler.setFormatter(FlasgoJSONFormatter() if normalized == "json" else _FlasgoTextFormatter())
    logger.propagate = False
    return logger


_ANSWERED = "__flasgo_answered__"


def release_traceback(exc: BaseException, *, chain: bool = True) -> None:
    """Drop the frames that an exception keeps alive, once it has been logged or answered and nothing else needs them.

    An application may raise one object again and again. Python adds the frames of each time to it, so logging its traceback
    would take longer for every request. ``chain`` tells whether nothing else needs its causes either.
    """
    BaseException.with_traceback(exc, None)  # Assigning the attribute fails for a frozen dataclass.
    if chain:
        _release_reused_causes(exc)


def was_answered(exc: BaseException) -> bool:
    """Return whether an exception object was raised for an earlier request too, and hide the mark from the application."""
    return exc.__dict__.pop(_ANSWERED, None) is not None


def release_reused_traceback(exc: BaseException, *, reused: bool) -> None:
    """Do the same for an exception that the application may still use, but only if it is ``reused`` for each request."""
    if reused:
        release_traceback(exc)
    else:
        _release_reused_causes(exc)
    _mark_answered(exc)


def _mark_answered(exc: BaseException) -> None:
    """Remember how many frames an exception has. If there are more the next time, it was raised again."""
    exc.__dict__[_ANSWERED] = _frame_count(exc)


def _frame_count(exc: BaseException) -> int:
    count, current = 0, exc.__traceback__
    while current is not None:
        count, current = count + 1, current.tb_next
    return count


def _release_reused_causes(exc: BaseException) -> None:
    for item in _causes(exc):
        known = item.__dict__.get(_ANSWERED)
        # An application may also keep one exception and only name it as the cause of others. That adds no frames.
        if known is not None and _frame_count(item) > known:
            BaseException.with_traceback(item, None)
        _mark_answered(item)


def _causes(exc: BaseException) -> list[BaseException]:
    """Return the exceptions that a log entry about ``exc`` shows as well, up to a limit: a group can have any number."""
    found: dict[int, BaseException] = {}
    pending = [exc]
    while pending:
        current = pending.pop()
        members = current.exceptions if isinstance(current, BaseExceptionGroup) else ()
        for item in chain((current.__cause__, current.__context__), members):
            if item is None or item is exc or id(item) in found:
                continue
            found[id(item)] = item
            if len(found) == 64:
                return list(found.values())
            pending.append(item)
    return list(found.values())


def log_event(
    logger: logging.Logger,
    level: int,
    event: str,
    *,
    exc_info: BaseException | None = None,
    **fields: object,
) -> None:
    """Log a named event with bounded, sanitized fields, and the traceback of ``exc_info`` if given."""
    if not logger.isEnabledFor(level):
        # Skip sanitizing fields for records that would be discarded (for example before configure_logging).
        return
    safe_fields: dict[str, object] = {"event": sanitize_log_value(event, limit=64)}
    trace_ids = current_trace_ids()
    if trace_ids is not None:
        safe_fields["trace_id"], safe_fields["span_id"] = trace_ids
    for key, value in fields.items():
        if value is None:
            continue
        if isinstance(value, (int, float, bool)):
            safe_fields[key] = value
        else:
            # A route's own "<name>" parameters, as metrics label them. Paths of unknown routes come from the client.
            parts = _ROUTE_PARAMETER_RE.split(str(value)) if key == "route" else [value]
            safe_fields[key] = "".join(part if index % 2 else sanitize_log_value(part) for index, part in enumerate(parts))[:256]
    logger.log(level, safe_fields["event"], extra=safe_fields, exc_info=exc_info)
