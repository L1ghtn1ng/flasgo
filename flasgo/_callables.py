"""Find the functions a routed object runs, and record which ones an application or blueprint serves."""

import functools
import inspect
import weakref
from annotationlib import Format
from collections.abc import Callable, Iterator
from contextlib import suppress
from dataclasses import dataclass
from types import FunctionType, WrapperDescriptorType
from typing import Any

_POLICY_CLASSES = "__flasgo_policy_classes__"
_MAX_CALLABLES = 1000  # Python itself gives up on the signature of a function with about as many wrappers.


def underlying_callables(endpoint: object, *, owners: bool = True) -> Iterator[object]:
    """Yield ``endpoint``, then every callable it runs or wraps.

    Security decorators record their policy on the function they decorate, but the routed object may be a bound method,
    a ``functools.partial``, an instance whose class or ``__call__`` is decorated, or a ``functools.wraps`` wrapper around it.
    ``owners`` tells whether a policy on a class also counts for each of its methods.

    Raises:
        TypeError: If there are too many to look at, because a policy on one of the others would be ignored.
    """
    if type(endpoint) is FunctionType and "__wrapped__" not in endpoint.__dict__ and "__partialmethod__" not in endpoint.__dict__:
        yield endpoint  # The usual case, looked up several times per request.
        return
    found: dict[int, object] = {}  # Also keeps temporary objects alive, so their ids stay unique.
    pending = [endpoint]
    while pending:
        current = pending.pop()
        if id(current) in found:
            continue
        if len(found) >= _MAX_CALLABLES:
            raise _too_many(endpoint)
        found[id(current)] = current
        yield current
        pending.extend(reversed(_next_callables(current, owners)))


def _too_many(endpoint: object) -> TypeError:
    name = getattr(endpoint, "__qualname__", None)
    return TypeError(
        f"{name if isinstance(name, str) else type(endpoint).__qualname__!r} wraps more than {_MAX_CALLABLES} callables, so Flasgo cannot "
        "tell whether authorize() or Depends() applies to it. Use fewer decorators."
    )


def _next_callables(endpoint: object, owners: bool) -> list[object]:
    if inspect.ismethod(endpoint):
        decorator = _decorator_of(endpoint)
        following = [endpoint.__func__] if decorator is None else [endpoint.__func__, decorator]
        return [*following, *_class_of(endpoint.__self__).__mro__[:-1]] if owners else following
    following: list[object] = []
    if inspect.isclass(endpoint):
        following.extend(endpoint.__dict__.get(_POLICY_CLASSES, ()))
        following.extend(endpoint.__mro__[1:-1])  # As for its instances below.
    elif isinstance(endpoint, functools.partial):
        following.append(endpoint.func)
        if type(endpoint) is not functools.partial:  # The policy may be on a subclass or its ``__call__``.
            following.extend([type(endpoint).__call__, *type(endpoint).__mro__[:-1]])
        if (owner := _bound_class(endpoint)) is not None:
            if (decorator := _decorator_object(endpoint.func)) is not None:
                following.append(decorator)
            if owners:
                following.extend(owner.__mro__[:-1])
    elif not _is_function(endpoint):
        call = getattr(type(endpoint), "__call__", None)  # noqa: B004 - looks up the decorated method, not callability
        if call is not None:
            following.append(call)
        following.extend(type(endpoint).__mro__[:-1])  # The policy may be on the class itself.
    wrapped = getattr(endpoint, "__wrapped__", None)
    if wrapped is not None:
        following.append(wrapped)
    method = getattr(endpoint, "__partialmethod__", None)
    if isinstance(method, functools.partialmethod):
        following.append(method.func)
    return following


def _class_of(item: object) -> type:
    return item if inspect.isclass(item) else type(item)


def _decorator_object(method: object) -> object | None:
    """Return the object that a method belongs to, if that is a decorator that wraps a function."""
    if not inspect.ismethod(method) or inspect.isclass(owner := method.__self__):
        return None
    return owner if getattr(owner, "__wrapped__", None) is not None else None


def _decorator_of(method: Any) -> object | None:
    """Do the same, but only for ``__call__``. Others, such as ``job.status``, need not run the function."""
    return (
        _decorator_object(method)
        if getattr(type(method.__self__).__call__, "__func__", type(method.__self__).__call__) is method.__func__
        else None
    )


def _is_descriptor(item: object) -> bool:
    return hasattr(type(item), "__get__")


_bound_classes: weakref.WeakKeyDictionary[object, type | None] = weakref.WeakKeyDictionary()


def _bound_class(partial: functools.partial[Any]) -> type | None:
    """Return the class whose method ``partial`` is, if a decorator's ``__get__`` bound the instance with ``functools.partial``.

    This is looked up for each request and takes a while. It cannot change: the class had the method when it was bound.
    """
    key = table_key(partial)
    if key not in _bound_classes:
        found = _bound_object(partial)
        _bound_classes[key] = None if found is None else _class_of(found)
    return _bound_classes[key]


def _bound_object(partial: functools.partial[Any]) -> object | None:
    functions = [*underlying_callables(partial.func, owners=False), _decorator_object(partial.func)]
    for bound in (*partial.args[:1], *partial.keywords.values()):
        for base in _class_of(bound).__mro__[:-1]:
            for attribute in filter(_is_descriptor, base.__dict__.values()):
                if any(item is function for item in (attribute, *wrapped_functions(attribute)) for function in functions):
                    return bound
    return None


def method_function(endpoint: object) -> object | None:
    """Return the function of a method, whether Python or a decorator bound it to its instance."""
    if inspect.ismethod(endpoint):
        return endpoint.__func__
    if isinstance(endpoint, functools.partial) and _bound_class(endpoint) is not None:
        return endpoint.func
    return None


def bound_objects(endpoint: object) -> list[object]:
    """Return the objects or classes that ``endpoint`` is a method of, or the callable object that it is itself."""
    found: list[object] = []
    for item in signature_path(endpoint):
        if inspect.ismethod(item):
            found.append(item.__self__)
        elif isinstance(item, functools.partial):
            if (bound := _bound_object(item)) is not None:
                found.append(bound)
        elif not inspect.isclass(item) and not _is_function(item):
            found.append(item)
    return found


def _is_function(item: object) -> bool:
    """Return whether ``item`` is a function or method, rather than an object whose class defines ``__call__`` in Python.

    ``inspect.isroutine()`` alone also accepts instances of any class that defines ``__get__``, such as a decorator's.
    """
    return inspect.isroutine(item) and type(getattr(type(item), "__call__", None)) is WrapperDescriptorType  # noqa: B004 - inspects the method itself


def keep_partial(partial: functools.partial[Any]) -> None:
    """Let :func:`underlying_callables` find ``partial`` inside a later ``functools.partial`` around it.

    Python merges nested partials and drops the inner object, with any policy recorded for it, unless it has an attribute.
    """
    partial.__dict__["__flasgo_policy__"] = True


class _StandIn:
    """Represents an object that cannot be a key itself."""

    __slots__ = ("__weakref__", "item")

    def __init__(self, item: object | None) -> None:
        self.item = item


_stand_ins: dict[int, _StandIn] = {}


def table_key(item: object) -> object:
    """Return what identifies ``item`` in tables of policies: the object itself, or a stand-in if that is impossible.

    Callable objects may be unhashable, such as instances of a plain ``@dataclass``, or have ``__slots__`` and so no weak
    references. A policy that is not recorded for one of those would be lost without an error.
    """
    if type(item) is FunctionType:
        return item  # The usual case, looked up for each request.
    try:
        hash(weakref.ref(item))
    except TypeError:
        pass
    else:
        return item
    stand_in = _stand_ins.get(id(item))
    if stand_in is None:
        try:
            weakref.finalize(item, _stand_ins.pop, id(item), None).atexit = False
            stand_in = _StandIn(None)
        except TypeError:
            stand_in = _StandIn(item)  # Kept, so that no other object can get its id.
        _stand_ins[id(item)] = stand_in
    return stand_in


def mark_policy_class(cls: type) -> None:
    """Let :func:`underlying_callables` find ``cls`` from a copy that a class decorator makes of it.

    ``@dataclass(slots=True)`` and ``attrs.define`` replace a class with a new one that has the same attributes, so
    instances no longer lead to the class that a policy was recorded for. This attribute is copied along.
    """
    marks = cls.__dict__.get(_POLICY_CLASSES, ())
    if not any(cls is mark for mark in marks):
        with suppress(TypeError):  # A built-in class cannot be changed, and no decorator can replace it either.
            type.__setattr__(cls, _POLICY_CLASSES, (*marks, cls))


def signature_path(endpoint: object) -> list[object]:
    """Return what ``inspect.signature(endpoint)`` passes through, ending with the function or class that has the parameters.

    ``get_type_hints`` on a class returns the class's attributes, and on a callable object or ``functools.partial`` it
    returns nothing, which would silently drop markers such as ``Depends()``.
    """
    path: list[object] = []
    while not any(endpoint is item for item in path):
        if len(path) >= _MAX_CALLABLES:
            raise _too_many(path[0])
        path.append(endpoint)
        wrapped = getattr(endpoint, "__wrapped__", None)
        if inspect.ismethod(endpoint):
            endpoint = endpoint.__func__
        elif wrapped is not None and not hasattr(endpoint, "__signature__"):
            endpoint = wrapped
        elif isinstance(endpoint, functools.partial):
            endpoint = endpoint.func
        elif isinstance(method := getattr(endpoint, "__partialmethod__", None), functools.partialmethod):
            endpoint = method.func
        elif inspect.isclass(endpoint):
            endpoint = _constructor(endpoint)
        elif not _is_function(endpoint) and not hasattr(endpoint, "__signature__"):
            endpoint = getattr(type(endpoint), "__call__", None) or endpoint  # noqa: B004 - reads the method itself
    return path


def publishes_signature(endpoint: object) -> bool:
    """Return whether a decorator or class replaced the signature that Python would derive."""
    for item in signature_path(endpoint):
        constructors = (getattr(item, "__new__", None), getattr(item, "__init__", None)) if inspect.isclass(item) else ()
        if any(getattr(function, "__signature__", None) is not None for function in (item, *constructors)):
            return True
    return False


def _constructor(cls: type) -> object:
    if type(cls).__call__ is not type.__call__:
        return type(cls).__call__
    for base in cls.__mro__[:-1]:
        for name in ("__new__", "__init__"):
            if name in base.__dict__:
                return _generated_for(base, name) or getattr(cls, name)
    return cls


def _generated_for(cls: type, name: str) -> type | None:
    """Return the class whose fields a library wrote this constructor from, or ``None`` if a person wrote it.

    A generated constructor repeats the annotations of the fields, but not the module that each inherited one is from.
    ``@dataclass`` keeps a constructor that the class defines itself.
    """
    # The constructor may be wrapped, for example by a class decorator that logs calls, also in a subclass.
    constructor = _innermost(getattr(cls, name))
    code = getattr(constructor, "__code__", None)
    if code is None:
        return None
    owner = next((base for base in reversed(cls.__mro__) if name in base.__dict__ and _innermost(getattr(base, name)) is constructor), None)
    if name == "__new__":
        generated = code.co_name == "<lambda>" and issubclass(cls, tuple) and hasattr(cls, "_fields")
    else:
        generated = (
            code.co_qualname.startswith("__create_fn__.")
            or code.co_filename.startswith("<attrs generated")
            # pydantic's dataclasses all get a constructor that takes any arguments.
            or (owner is not None and "__is_pydantic_dataclass__" in owner.__dict__ and code.co_varnames[:1] == ("__dataclass_self__",))
        )
    return owner if generated else None


def _innermost(function: object) -> object:
    """Return the function behind wrappers and ``functools.partialmethod``."""
    for _ in range(_MAX_CALLABLES):
        wrapped = getattr(function, "__wrapped__", None) or getattr(getattr(function, "__partialmethod__", None), "func", None)
        if wrapped is None:
            break
        function = wrapped
    return function


@dataclass(frozen=True, slots=True)
class BoundArguments:
    """The keyword arguments that a ``functools.partial`` or ``partialmethod`` supplies to the function it wraps."""

    source: Any
    keywords: dict[str, Any]
    is_direct: bool  # Whether Python takes the signature of the whole callable from this one or what it runs.

    def supplies(self, parameter: inspect.Parameter) -> bool:
        """Return whether the application, not the caller, provides the value of ``parameter``."""
        if parameter.name not in self.keywords:
            return False
        if self.is_direct:
            return True
        # A wrapper around this one published a signature. The parameter may be a copy of this one's, or its own.
        with suppress(TypeError, ValueError):
            known = inspect.signature(self.source, annotation_format=Format.FORWARDREF).parameters.get(parameter.name)
            return known is not None and known.default is parameter.default and known.kind is parameter.kind
        return True


def bound_arguments(endpoint: object) -> list[BoundArguments]:
    """Return what every partial in and around ``endpoint`` supplies, outermost first."""
    found: list[BoundArguments] = []
    current: object | None = endpoint
    for depth in range(_MAX_CALLABLES):
        path = signature_path(current)
        for item in path:
            bound = getattr(item, "__partialmethod__", item)
            if isinstance(bound, functools.partial | functools.partialmethod):
                found.append(BoundArguments(item, bound.keywords, is_direct=depth == 0))
        current = _wrapped_by(path)
        if current is None:
            break
    return found


def annotated_declarations(endpoint: object) -> list[object]:
    """Return all functions and classes that may annotate the parameters of ``endpoint``, outermost first."""
    found: list[object] = []
    current: object | None = endpoint
    while current is not None and len(found) < _MAX_CALLABLES:
        path = signature_path(current)
        # The class of a constructor may annotate parameters that the constructor itself does not.
        for item in (path[-1], *path[:-1]):
            if (item is path[-1] or inspect.isclass(item)) and not any(item is other for other in found):
                found.append(item)
                found.extend(_other_constructors(item, path[-1]))
        current = _wrapped_by(path)
    return [item for item in found if _is_function(item) or inspect.isclass(item)]


def _wrapped_by(path: list[object]) -> object | None:
    """Return the function that the end of a :func:`signature_path` wraps, also if it is a method of a decorator object."""
    wrapped = getattr(path[-1], "__wrapped__", None)
    if wrapped is None and len(path) > 1 and inspect.ismethod(path[-2]):
        outside = path[-3] if len(path) > 2 else None
        is_bound = isinstance(outside, functools.partial) and _bound_class(outside) is not None
        wrapped = getattr(_decorator_object(path[-2]) if is_bound else _decorator_of(path[-2]), "__wrapped__", None)
    return wrapped


def writes_constructor(cls: type) -> bool:
    """Return whether a person wrote a constructor in the body of this class, rather than ``@dataclass`` or another library."""
    return any(name in cls.__dict__ and _generated_for(cls, name) is None for name in ("__new__", "__init__"))


def _other_constructors(cls: object, known: object) -> list[object]:
    """Return the constructors that run besides ``known``, from which Python takes the signature of the class."""
    if not inspect.isclass(cls):
        return []
    found: list[object] = []
    for name in ("__new__", "__init__"):
        base = next((item for item in cls.__mro__[:-1] if name in item.__dict__), None)
        function = getattr(cls, name)
        if base is not None and function is not known and inspect.isfunction(function) and _generated_for(base, name) is None:
            found.append(function)
    return found


def wrapped_function(function: object) -> Any:
    """Return the next function that ``function`` wraps, looking through callable objects, methods, and partials."""
    for _ in range(_MAX_CALLABLES):
        if isinstance(function, functools.partial):
            function = function.func
        elif inspect.ismethod(function):
            function = function.__func__
        else:
            function = getattr(function, "__wrapped__", None)
        if function is None or inspect.isfunction(function):
            return function
    return None


def provider_key(provider: object) -> object:
    """Identify a callable. Each access to a bound method creates a new object, so use what it is bound to."""
    if inspect.ismethod(provider):
        return id(provider.__self__), id(provider.__func__)
    return id(provider)


def wrapped_functions(endpoint: object) -> Iterator[object]:
    """Yield the functions that ``endpoint`` wraps through ``functools.wraps``, outermost first."""
    seen = [endpoint]
    inner = getattr(endpoint, "__wrapped__", None)
    while inner is not None and not any(inner is item for item in seen):
        if len(seen) >= _MAX_CALLABLES:
            raise _too_many(endpoint)
        yield inner
        seen.append(inner)
        inner = getattr(inner, "__wrapped__", None)


class ServedCallables:
    """What one application or blueprint serves, and the rate limits on wrappers around it.

    A decorator above the route decorator (``rate_limit / wrapper / route``) sees only the wrapper, so its rule has to
    reach the route on the function inside. If the wrapper has a route of its own, the rule belongs to that route. That
    route may be added at any time, so it is looked up for each request.
    """

    def __init__(self) -> None:
        self._served: set[object] = set()
        self._outer_rules: dict[object, list[tuple[object, object]]] = {}

    def add(self, endpoint: object, *, newest: bool = True) -> None:
        """Record that a route serves ``endpoint`` and everything it runs.

        ``newest`` tells whether this was the route decorator, which receives the rate limits stacked above it.
        """
        for candidate in map(table_key, underlying_callables(endpoint)):
            self._served.add(candidate)
            _served_anywhere.add(candidate)
            if newest:
                _newest[candidate] = weakref.ref(self)

    def __contains__(self, endpoint: object) -> bool:
        return table_key(endpoint) in self._served

    def outer_rules(self, endpoint: object) -> list[object]:
        """Return the rules on wrappers of ``endpoint`` that have no route anywhere."""
        return [rule for wrapper, rule in self._recorded_rules(endpoint) if not is_served(wrapper)]

    def copy_outer_rules(self, endpoint: object, *, source: ServedCallables, original: object) -> None:
        """Give ``endpoint`` the rules on wrappers of ``original`` that ``source`` has recorded so far."""
        if rules := source._recorded_rules(original):
            self._outer_rules[table_key(endpoint)] = list(rules)

    def _recorded_rules(self, endpoint: object) -> list[tuple[object, object]]:
        return self._outer_rules.get(table_key(endpoint), [])

    def snapshot(self) -> set[object]:
        return set(self._served)

    def restore(self, snapshot: set[object]) -> None:
        self._served = snapshot


_served_anywhere: weakref.WeakSet[object] = weakref.WeakSet()


def is_served(function: object) -> bool:
    """Return whether a route of any application or blueprint serves this function."""
    return table_key(function) in _served_anywhere


# The application or blueprint whose route decorator was applied to each function last. In a stack of decorators it is the
# one just below.
_newest: weakref.WeakKeyDictionary[object, weakref.ref[ServedCallables]] = weakref.WeakKeyDictionary()


def add_outer_rule(wrapper: object, rule: object) -> None:
    """Record a rate limit on ``wrapper`` for the routes already serving the functions it wraps."""
    # A bound method is a temporary object, so refer to its function instead.
    target = getattr(wrapper, "__func__", wrapper)
    for inner in map(table_key, wrapped_functions(wrapper)):
        reference = _newest.get(inner)
        served = reference() if reference is not None else None
        if served is not None:
            served._outer_rules.setdefault(inner, []).append((target, rule))


_UNAPPLIED_DECORATOR = "__flasgo_unapplied_decorator__"


def unapplied_decorator[T: Callable[..., Any]](decorator: T) -> T:
    """Mark a decorator, so that a route can tell it from the endpoint it was meant to decorate."""
    setattr(decorator, _UNAPPLIED_DECORATOR, True)
    return decorator


def reject_unapplied_decorator(endpoint: object) -> None:
    if getattr(endpoint, _UNAPPLIED_DECORATOR, None) is True:
        raise TypeError("This route would serve a decorator instead of a function. Write @app.authorize() with parentheses.")
