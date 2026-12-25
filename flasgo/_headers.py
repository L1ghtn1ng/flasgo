"""The case-insensitive header mapping used by requests, responses, and WebSockets."""

from collections.abc import Iterable, Mapping
from typing import Any, Self, override


class Headers(dict[str, str]):
    """Header mapping that stores names lowercased and looks them up in any case.

    HTTP header names are case-insensitive, so ``headers["Content-Type"] = ...`` must replace the
    existing ``content-type`` entry rather than emit a second, conflicting header.
    """

    __slots__ = ()

    def __init__(self, data: Mapping[str, str] | Iterable[tuple[str, str]] = (), /) -> None:
        super().__init__()
        self.update(data)

    @override
    def __setitem__(self, key: str, value: str) -> None:
        super().__setitem__(key.lower(), value)

    @override
    def __getitem__(self, key: str) -> str:
        return super().__getitem__(key.lower())

    @override
    def __delitem__(self, key: str) -> None:
        super().__delitem__(key.lower())

    @override
    def __contains__(self, key: object) -> bool:
        return isinstance(key, str) and super().__contains__(key.lower())

    @override
    def __ior__(self, other: Any, /) -> Self:
        self.update(other)
        return self

    @override
    def __or__(self, other: Any, /) -> Headers:
        merged = Headers(self)
        merged.update(other)
        return merged

    @override
    def get(self, key: str, default: Any = None, /) -> Any:  # ty: ignore[incompatible-method-override]
        return super().get(key.lower(), default)

    @override
    def pop(self, key: str, /, *default: Any) -> Any:  # ty: ignore[incompatible-method-override]
        return super().pop(key.lower(), *default)

    @override
    def setdefault(self, key: str, default: str, /) -> str:
        return super().setdefault(key.lower(), default)

    @override
    def update(self, other: Any = (), /, **kwargs: str) -> None:
        items: Iterable[tuple[str, str]] = other.items() if isinstance(other, Mapping) else other
        for key, value in [*items, *kwargs.items()]:
            self[key] = value

    @override
    def copy(self) -> Headers:
        return Headers(self)
