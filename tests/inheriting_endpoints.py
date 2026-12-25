"""Dependencies that inherit guarded fields from a module whose names this one does not import."""

from __future__ import annotations

import functools
import inspect
from annotationlib import Format, ForwardRef
from dataclasses import dataclass
from typing import Annotated, Any, NewType

import postponed_endpoints
from flasgo import Depends, Query
from postponed_endpoints import new_guard  # noqa: F401 - named by an annotation that a test copies here


def require_admin() -> None:
    """Has the name of the real guard, which this module must not replace."""


class Who:
    """Has the name of an annotation in the other module."""


@dataclass
class Page(postponed_endpoints.GuardedPage):
    limit: int = 1


async def dataclass_endpoint(page: Annotated[Page, Depends(Page)]) -> list[object]:
    return [page.who, page.limit]


async def tuple_endpoint(page: Annotated[Any, Depends(postponed_endpoints.GuardedTuple)]) -> list[object]:
    return list(page)


class Decorated:
    """A class-based decorator that publishes the signature of the function it wraps."""

    def __init__(self, function: Any) -> None:
        functools.update_wrapper(self, function)
        self.__signature__ = inspect.signature(function)
        self.function = function

    async def __call__(self, **arguments: Any) -> object:
        return await self.function(**arguments)


def publishes_signature(function: Any) -> Any:
    """Copy annotations into this module, where ``require_admin`` is another function."""

    @functools.wraps(function)
    async def wrapper(*args: Any, **kwargs: Any) -> object:
        return await function(*args, **kwargs)

    wrapper.__signature__ = inspect.signature(function, annotation_format=Format.FORWARDREF)  # ty: ignore[missing-attribute]
    return wrapper


def unannotated(function: Any) -> Any:
    async def wrapper(*args: Any, **kwargs: Any) -> object:
        return await function(*args, **kwargs)

    wrapper.__wrapped__ = function  # ty: ignore[missing-attribute]
    wrapper.__signature__ = inspect.signature(function)  # ty: ignore[missing-attribute]
    return wrapper


@dataclass
class OwnConstructor:
    who: str | None
    limit: int

    def __init__(self, who: Annotated[str | None, Depends(postponed_endpoints.require_admin)] = "nobody", limit: int = 1) -> None:
        self.who = who
        self.limit = limit


async def own_constructor_endpoint(page: Annotated[OwnConstructor, Depends(OwnConstructor)]) -> list[object]:
    return [page.who, page.limit]


class NotAField(postponed_endpoints.GuardedPage):
    who: str | None


@dataclass
class BelowNotAField(NotAField):
    limit: int = 1


async def not_a_field_endpoint(page: Annotated[BelowNotAField, Depends(BelowNotAField)]) -> list[object]:
    return [page.who, page.limit]


@postponed_endpoints.guarded
async def decorated_endpoint(limit: int = 1) -> list[object]:
    return [None, limit]


def logged(cls: Any) -> Any:
    """A class decorator that wraps the constructor."""
    original = cls.__init__

    @functools.wraps(original)
    def constructor(self: Any, *args: Any, **kwargs: Any) -> None:
        original(self, *args, **kwargs)

    cls.__init__ = constructor
    return cls


@logged
@dataclass
class LoggedPage(postponed_endpoints.GuardedPage):
    limit: int = 1


async def logged_endpoint(page: Annotated[LoggedPage, Depends(LoggedPage)]) -> list[object]:
    return [page.who, page.limit]


def names_a_parameter(function: Any) -> Any:
    """Use one parameter of the wrapped function. ``Who`` is another type here."""

    @functools.wraps(function)
    async def wrapper(who: Who, limit: int = 1) -> object:
        return await function(who=who, limit=limit)

    wrapper.__signature__ = inspect.signature(function)  # ty: ignore[missing-attribute]
    return wrapper


def copies_annotations(function: Any) -> Any:
    """Copy annotations by hand and declare every parameter."""

    async def wrapper(who: Any, limit: int = 1) -> object:
        return await function(who=who, limit=limit)

    wrapper.__annotations__ = dict(function.__annotations__)
    wrapper.__signature__ = inspect.signature(function)  # ty: ignore[missing-attribute]
    wrapper.__wrapped__ = function  # ty: ignore[missing-attribute]
    return wrapper


@copies_annotations
async def fresh_guard_endpoint(who: Annotated[str | None, Depends(postponed_endpoints.new_guard())], limit: int = 1) -> list[object]:
    return [who, limit]


def publishes(annotation: Any, *, name: str = "who") -> Any:
    """Change the annotation of one parameter through the signature alone."""

    def decorate(function: Any) -> Any:
        @functools.wraps(function)
        async def wrapper(**kwargs: Any) -> object:
            return await function(**kwargs)

        signature = inspect.signature(function, annotation_format=Format.FORWARDREF)
        parameters = [item.replace(annotation=annotation) if item.name == name else item for item in signature.parameters.values()]
        wrapper.__signature__ = signature.replace(parameters=parameters)  # ty: ignore[missing-attribute]
        return wrapper

    return decorate


@publishes(Annotated[str | None, Depends(postponed_endpoints.require_admin)])
async def published_guard_endpoint(who: str = "nobody", limit: int = 1) -> list[object]:
    return [who, limit]


async def unguarded(who: str = "nobody", limit: int = 1) -> list[object]:
    return [who, limit]


type UnresolvedGuard = Annotated[str, Missing(print)]  # noqa: F821 # ty: ignore[unresolved-reference]

Admin = NewType("Admin", Annotated[str | None, Depends(postponed_endpoints.require_admin)])  # ty: ignore[invalid-newtype]


async def new_type_endpoint(who: Admin = "nobody", limit: int = 1) -> list[object]:  # ty: ignore[invalid-parameter-default]
    return [who, limit]


class Attribute:
    """Annotates a parameter on the class instead of in the constructor."""

    who: Annotated[str | None, Depends(postponed_endpoints.require_admin)]

    def __init__(self, who: Any = "nobody", limit: int = 1) -> None:
        self.who = who
        self.limit = limit


def provides(provider: Any) -> Any:
    async def endpoint(page: Annotated[Any, Depends(provider)]) -> list[object]:
        return [page.who, page.limit]

    endpoint.__annotations__["page"] = Annotated[Any, Depends(provider)]
    return endpoint


@functools.wraps(Attribute, updated=())
def make_attribute(*args: Any, **kwargs: Any) -> Attribute:
    return Attribute(*args, **kwargs)


def names_everything(function: Any) -> Any:
    """Annotate the parameters itself, but publish the signature of the wrapped function."""

    async def wrapper(who: str = "nobody", limit: int = 1) -> object:
        return await function(who=who, limit=limit)

    wrapper.__signature__ = inspect.signature(function)  # ty: ignore[missing-attribute]
    wrapper.__wrapped__ = function  # ty: ignore[missing-attribute]
    return wrapper


def publishes_text(function: Any) -> Any:
    @functools.wraps(function)
    async def wrapper(*args: Any, **kwargs: Any) -> object:
        return await function(*args, **kwargs)

    wrapper.__signature__ = inspect.signature(function, annotation_format=Format.STRING)  # ty: ignore[missing-attribute]
    return wrapper


@publishes_signature
async def equal_guards_endpoint(
    who: Annotated[str | None, Depends(postponed_endpoints.Role("admin"))] = "nobody", limit: int = 1
) -> list[object]:
    return [who, limit]


# Declarations and signatures that may hold a guard but cannot be read, or that disagree.
UNREADABLE: dict[str, Any] = {
    "other dependency": publishes(Annotated[str, Depends(require_admin)])(postponed_endpoints.listing),
    "unknown argument": postponed_endpoints.unknown_argument,
    "not called": postponed_endpoints.not_called,
    "not in metadata": postponed_endpoints.not_in_metadata,
    "keyword arguments": postponed_endpoints.keyword_arguments,
    "text": publishes("Annotated[str | None, Depends(require_admin)]")(unguarded),
    "nested": publishes(Annotated[str, Depends(require_admin)] | None)(unguarded),
    "alias": publishes(UnresolvedGuard)(unguarded),
    "metadata": publishes(Annotated[str, ForwardRef("Missing")])(unguarded),
}


class PartialConstructor:
    """Has a constructor that is a new function at every access."""

    def _create(
        self, limit: int = 1, *, who: Annotated[str | None, Depends(postponed_endpoints.require_admin)] = "nobody", mode: str
    ) -> None:
        self.who = who
        self.limit = limit

    __init__ = functools.partialmethod(_create, mode="a")


async def partial_constructor_endpoint(page: Annotated[PartialConstructor, Depends(PartialConstructor)]) -> list[object]:
    return [page.who, page.limit]


class HandWrapped(postponed_endpoints.GuardedPage):
    """Wraps the generated constructor of its base, whose fields still describe the parameters."""

    who: str | None

    @functools.wraps(postponed_endpoints.GuardedPage.__init__)
    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)


async def hand_wrapped_endpoint(page: Annotated[HandWrapped, Depends(HandWrapped)], limit: int = 1) -> list[object]:
    return [page.who, limit]


ENDPOINTS: dict[str, Any] = {
    "new type": new_type_endpoint,
    "class attribute": provides(Attribute),
    "class behind a cache": provides(functools.cache(Attribute)),
    "class behind a partial": provides(functools.partial(Attribute)),
    "class behind a factory": provides(make_attribute),
    "decorated instance": publishes_signature(Decorated(postponed_endpoints.listing)),
    "names everything": names_everything(functools.partial(postponed_endpoints.listing)),
    "published quoted text": publishes_text(postponed_endpoints.quoted),
    "published text": publishes_text(postponed_endpoints.listing),
    "equal guards": equal_guards_endpoint,
    "published guard": published_guard_endpoint,
    "published query": publishes(Annotated[str, Query()])(postponed_endpoints.listing),
    "published nested query": publishes(Annotated[str, Query()] | None)(postponed_endpoints.listing),
    "published type": publishes(str)(postponed_endpoints.listing),
    "partial constructor": partial_constructor_endpoint,
    "same meaning": copies_annotations(postponed_endpoints.fresh),
    "hand-wrapped constructor": hand_wrapped_endpoint,
    "stacked decorators": publishes_signature(publishes_signature(postponed_endpoints.listing)),
    "stacked mixed": publishes_signature(unannotated(postponed_endpoints.listing)),
    "wrapped constructor": logged_endpoint,
    "named parameter": names_a_parameter(postponed_endpoints.named),
    "fresh guard": fresh_guard_endpoint,
    "own constructor": own_constructor_endpoint,
    "not a field": not_a_field_endpoint,
    "guarding decorator": decorated_endpoint,
    "dataclass": dataclass_endpoint,
    "named tuple": tuple_endpoint,
    "decorated": unannotated(postponed_endpoints.listing),
    "copied annotations": publishes_signature(postponed_endpoints.listing),
    "instance": Decorated(postponed_endpoints.listing),
    "partial": functools.partial(Decorated(postponed_endpoints.listing)),
}

if postponed_endpoints.attrs is not None:

    @postponed_endpoints.attrs.define
    class AttrsPage(postponed_endpoints.GuardedAttrs):
        _limit: int = 1

    async def attrs_endpoint(page: Annotated[AttrsPage, Depends(AttrsPage)]) -> list[object]:
        return [page.who, page._limit]

    ENDPOINTS["attrs"] = attrs_endpoint


if postponed_endpoints.pydantic_dataclass is not None:

    @postponed_endpoints.pydantic_dataclass
    class PydanticPage(postponed_endpoints.GuardedPydantic):
        limit: int = 1

    class BelowPydantic(PydanticPage):
        who: str | None  # Not a field.

    ENDPOINTS["pydantic"] = provides(PydanticPage)
    ENDPOINTS["pydantic partial"] = provides(functools.partial(PydanticPage))
    ENDPOINTS["below pydantic"] = provides(BelowPydantic)
