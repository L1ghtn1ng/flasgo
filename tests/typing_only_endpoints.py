"""Endpoints with names that are imported for type checkers only, in a module without postponed annotations."""

import functools
from typing import TYPE_CHECKING, Annotated, Any

import postponed_endpoints
from flasgo import Depends

if TYPE_CHECKING:
    from flasgo import Request
    from postponed_endpoints import Who as AdminRequest


async def plain(request: Request) -> str:
    return request.path


async def optional(request: Request | None = None) -> str:
    return "" if request is None else request.path


async def described(request: Annotated[Request, "the current request"]) -> str:
    return request.path


async def guarded(request: Annotated[Request, Depends(postponed_endpoints.require_admin)]) -> str:
    return "secret"


async def alias(request: AdminRequest) -> str:
    return "secret"


async def keyword_arguments(**who: Annotated[Request, Depends(postponed_endpoints.require_admin)]) -> str:
    return "secret"


class RequireAdmin:
    """A class-based decorator with a guard of its own, whose type is unknown at runtime."""

    def __init__(self, function: Any) -> None:
        functools.update_wrapper(self, function)
        self.function = function

    async def __call__(
        self,
        *args: Any,
        admin: Annotated[Request | None, Depends(postponed_endpoints.require_admin)] = None,
        **kwargs: Any,
    ) -> object:
        return await self.function(*args, **kwargs)


ACCEPTED = {"plain": plain, "optional": optional, "described": described}
REJECTED = {"guarded": guarded, "alias": alias}
