"""Endpoints in a module with postponed annotations, where every annotation starts out as a string."""

from __future__ import annotations

import functools
import inspect
from dataclasses import dataclass
from typing import TYPE_CHECKING, Annotated, Any, NamedTuple

from flasgo import Depends, Request, WebSocket, abort

try:
    import attrs
except ImportError:
    attrs = None
try:
    from pydantic.dataclasses import dataclass as pydantic_dataclass
except ImportError:
    pydantic_dataclass = None

if TYPE_CHECKING:
    from postponed_endpoints import Missing as OnlyForTypeCheckers  # ty: ignore[import-not-found]


def require_admin(request: Request) -> None:
    if request.headers.get("x-role") != "admin":
        abort(403, "admins only")


type Guard = Annotated[None, Depends(require_admin)]


async def function(guard: Annotated[None, Depends(require_admin)] = None) -> str:
    return "secret"


class Handler:
    async def __call__(self, guard: Annotated[None, Depends(require_admin)] = None) -> str:
        return "secret"

    async def method(self, guard: Annotated[None, Depends(require_admin)] = None) -> str:
        return "secret"


class Guarded:
    def __init__(self, guard: Annotated[None, Depends(require_admin)] = None) -> None:
        self.value = "secret"


async def class_provider(value: Annotated[Guarded, Depends(Guarded)]) -> str:
    return value.value


async def alias(guard: Guard = None) -> str:
    return "secret"


async def with_name(name: str, guard: Annotated[None, Depends(require_admin)] = None) -> str:
    return "secret"


@dataclass
class GuardedPage:
    who: Annotated[str | None, Depends(require_admin)] = "nobody"


class GuardedTuple(NamedTuple):
    who: Annotated[str | None, Depends(require_admin)] = "nobody"
    limit: int = 1


if attrs is not None:

    @attrs.define
    class GuardedAttrs:
        who: Annotated[str | None, Depends(require_admin)] = "nobody"


def guarded(function: Any) -> Any:
    """Add a guard to a function through a parameter that the function itself does not have."""

    async def wrapper(*args: Any, who: Annotated[str | None, Depends(require_admin)] = "nobody", **kwargs: Any) -> object:
        return await function(*args, **kwargs)

    guard = inspect.signature(wrapper).parameters["who"]
    signature = inspect.signature(function)
    wrapper.__signature__ = signature.replace(parameters=[*signature.parameters.values(), guard])  # ty: ignore[missing-attribute]
    wrapper.__wrapped__ = function  # ty: ignore[missing-attribute]
    return wrapper


if pydantic_dataclass is not None:

    @pydantic_dataclass
    class GuardedPydantic:
        who: Annotated[str | None, Depends(require_admin)] = "nobody"


class Role:
    """A guard with an argument. Two instances with the same role do the same but are not equal."""

    def __init__(self, name: object) -> None:
        self.name = name

    def __call__(self, request: Request) -> None:
        if request.headers.get("x-role") != self.name:
            abort(403, "wrong role")


async def unknown_argument(who: Annotated[None, Depends(Role(OnlyForTypeCheckers.ADMIN))] = None) -> str:
    return "secret"


async def not_called(who: Annotated[str, Depends] = "nobody") -> str:
    return who


async def not_in_metadata(who: Depends(require_admin) = None) -> str:  # ty: ignore[invalid-type-form]
    return "secret"


async def keyword_arguments(**who: Annotated[str, Depends(require_admin)]) -> str:
    return "secret"


async def keyword_arguments_with_unknown_type(**who: Annotated[OnlyForTypeCheckers, Depends(require_admin)]) -> str:
    return "secret"


class Counted:
    created = 0

    def __init__(self) -> None:
        type(self).created += 1

    def __call__(self) -> int:
        return self.created


async def counted(count: Annotated[int, Depends(Counted())]) -> int:
    return count


def new_guard() -> Any:
    """Return another object each time, so that evaluating an annotation twice gives different results."""
    return functools.partial(require_admin)


async def fresh(who: Annotated[str | None, Depends(new_guard())] = "nobody", limit: int = 1) -> list[object]:
    return [who, limit]


Who = Annotated[str | None, Depends(require_admin)]


async def quoted(who: "Annotated[str | None, Depends(require_admin)]" = "nobody", limit: "int" = 1) -> list[object]:  # noqa: UP037
    return [who, limit]


async def named(who: Who = "nobody", limit: int = 1) -> list[object]:
    return [who, limit]


async def listing(who: Annotated[str | None, Depends(require_admin)] = "nobody", limit: int = 1) -> list[object]:
    return [who, limit]


ENDPOINTS = {
    "function": function,
    "callable": Handler(),
    "method": Handler().method,
    "partial": functools.partial(with_name, name="x"),
    "class": class_provider,
    "alias": alias,
}


async def guarded_websocket(ws: WebSocket, who: Annotated[None, Depends(require_admin)] = None) -> None:
    await ws.accept()


async def guarded_websocket_with_unknown_type(ws: WebSocket, who: Annotated[OnlyForTypeCheckers, Depends(require_admin)] = None) -> None:
    await ws.accept()


async def greet(ws: WebSocket, room: str = "lobby") -> None:
    await ws.accept()
    await ws.send_text(room)


class Greeter:
    async def __call__(self, ws: WebSocket) -> None:
        await ws.accept()
        await ws.send_text("callable")


WEBSOCKETS = {"function": greet, "partial": functools.partial(greet, room="partial"), "callable": Greeter()}
