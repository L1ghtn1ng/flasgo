import json
import math
import re
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from functools import lru_cache
from itertools import pairwise
from typing import TYPE_CHECKING, Any
from urllib.parse import quote, urlencode

from .response import ResponseValue

if TYPE_CHECKING:
    from .cors import CORSConfig
    from .params import EndpointPlan

type Endpoint = Callable[..., ResponseValue | Awaitable[ResponseValue]]
type WebSocketEndpoint = Callable[..., Awaitable[None] | None]
type _GroupMatcher = Callable[[str], dict[str, str] | None]


def _finite_float(text: str) -> float:
    value = float(text)
    if math.isinf(value):  # Too many digits. JSON cannot represent it.
        raise ValueError("The number is out of range.")
    return value


_CONVERTERS: dict[str, tuple[str, Callable[[str], Any]]] = {
    "str": (r"[^/]+", str),
    "int": (r"[0-9]+", int),
    "float": (r"[0-9]+(?:\.[0-9]+)?", _finite_float),
    "path": (r".+", str),
}

_PARAM_PATTERN = re.compile(r"<(?:(?P<converter>[a-zA-Z_]\w*):)?(?P<name>[a-zA-Z_]\w*)>")
_CONVERTER_SPECIFICITY = {"path": 0, "str": 1, "float": 2, "int": 3}


@dataclass(slots=True, frozen=True)
class MatchResult:
    endpoint: Endpoint
    endpoint_plan: EndpointPlan
    params: dict[str, Any]
    route_path: str
    name: str | None
    cors: CORSConfig | None
    methods: frozenset[str]
    response_model: object = None
    route_id: str = ""
    public: bool = False


@dataclass(slots=True, frozen=True)
class WebSocketMatchResult:
    endpoint: WebSocketEndpoint
    params: dict[str, Any]
    route_path: str
    name: str | None
    websocket_parameter: str | None = None
    public: bool = False


class _PathPattern:
    """Path-shape helpers shared by HTTP and WebSocket routes (which provide ``raw_path``)."""

    __slots__ = ()
    raw_path: str

    @property
    def shape(self) -> str:
        """Return the route language without parameter names."""
        return _route_shape(self.raw_path)

    @property
    def contract_shape(self) -> str:
        """Return the OpenAPI route shape without converter or parameter names."""
        return _route_contract_shape(self.raw_path)

    @property
    def parameter_names(self) -> tuple[str, ...]:
        """Return path parameter names in declaration order."""
        return _route_parameter_names(self.raw_path)

    @property
    def specificity(self) -> tuple[int, int, int]:
        """Return a stable route precedence key, with literals and narrow converters first."""
        return _route_specificity(self.raw_path)


@dataclass(slots=True)
class Route(_PathPattern):
    raw_path: str
    methods: frozenset[str]
    endpoint: Endpoint
    endpoint_plan: EndpointPlan
    name: str | None = None
    cors: CORSConfig | None = None
    public: bool = False
    response_model: object = None
    route_id: str = field(init=False, repr=False)
    literal_prefix: str = field(init=False, repr=False)
    _matcher: _GroupMatcher = field(init=False, repr=False)
    _casts: dict[str, Callable[[str], Any]] = field(init=False, repr=False)

    def __post_init__(self) -> None:
        _validate_route(self.raw_path, self.name)
        self._matcher, self._casts = _compile_path(self.raw_path)
        # Literal text before the first parameter (the whole path when there is none). A path without it cannot match.
        self.literal_prefix = _PARAM_PATTERN.split(self.raw_path, maxsplit=1)[0]
        # Stable identity for shared rate-limit buckets, computed once rather than per request.
        self.route_id = json.dumps([self.raw_path, sorted(self.methods)])

    def match(self, path: str, method: str) -> MatchResult | None:
        """
        Match an HTTP request path and method to this route.

        Parameters:
            path (str): The request path to match.
            method (str): The HTTP method to match.

        Returns:
            MatchResult | None: Route metadata and converted path parameters when matched; `None` otherwise.
        """
        if method.upper() not in self.methods:
            return None
        params = _match_path(path, self._matcher, self._casts)
        if params is None:
            return None
        return MatchResult(
            endpoint=self.endpoint,
            endpoint_plan=self.endpoint_plan,
            params=params,
            route_path=self.raw_path,
            name=self.name,
            cors=self.cors,
            methods=self.methods,
            response_model=self.response_model,
            route_id=self.route_id,
            public=self.public,
        )

    def path_matches(self, path: str) -> bool:
        # Cast-aware: a value the converter cannot cast (for example an integer above
        # the interpreter digit limit) does not match the route at all.
        """Determine whether a path matches the route and its parameter converters.

        Parameters:
                path (str): The path to check.

        Returns:
                bool: `True` if the path matches and all parameters can be converted, `False` otherwise.
        """
        return _match_path(path, self._matcher, self._casts) is not None


@dataclass(slots=True)
class WebSocketRoute(_PathPattern):
    raw_path: str
    endpoint: WebSocketEndpoint
    name: str | None = None
    public: bool = False
    websocket_parameter: str | None = None
    _matcher: _GroupMatcher = field(init=False, repr=False)
    _casts: dict[str, Callable[[str], Any]] = field(init=False, repr=False)

    def __post_init__(self) -> None:
        _validate_route(self.raw_path, self.name)
        self._matcher, self._casts = _compile_path(self.raw_path)

    def match(self, path: str) -> WebSocketMatchResult | None:
        params = _match_path(path, self._matcher, self._casts)
        if params is None:
            return None
        return WebSocketMatchResult(
            endpoint=self.endpoint,
            params=params,
            route_path=self.raw_path,
            name=self.name,
            websocket_parameter=self.websocket_parameter,
            public=self.public,
        )


def _validate_route(path: str, name: str | None) -> None:
    """Reject malformed route metadata and multiple greedy path converters."""
    if not path.startswith("/"):
        raise ValueError("Route paths must start with '/'.")
    if any(ord(char) < 32 or ord(char) == 127 for char in path):
        raise ValueError("Route paths must not contain control characters.")
    if name is not None and any(ord(char) < 32 or ord(char) == 127 for char in name):
        raise ValueError("Route names must not contain control characters.")
    matches = list(_PARAM_PATTERN.finditer(path))
    if sum((match.group("converter") or "str") == "path" for match in matches) > 1:
        raise ValueError("A route may contain at most one path converter.")
    for match in matches:
        converter = match.group("converter")
        if converter is not None and converter not in _CONVERTERS:
            raise ValueError(f"Unknown route converter {converter!r} in {path!r}.")
    names = [match.group("name") for match in matches]
    if len(names) != len(set(names)):
        raise ValueError(f"Route {path!r} repeats a parameter name.")
    if any(char in _PARAM_PATTERN.sub("", path) for char in "<>"):
        # e.g. "<int: id>" would otherwise register silently as a literal path.
        raise ValueError(f"Route {path!r} has a malformed <converter:name> placeholder.")


def _route_shape(path: str) -> str:
    """Normalize parameter names while preserving each converter's route language."""
    return _PARAM_PATTERN.sub(lambda match: f"<{match.group('converter') or 'str'}>", path)


# Registering a route compares it with every existing one and re-sorts them all, so these pure functions of the declared
# path are cached. They only ever see paths from route registration, never a request path.
@lru_cache(maxsize=4096)
def _route_contract_shape(path: str) -> str:
    """Normalize all parameter declarations to one contract placeholder."""
    return _PARAM_PATTERN.sub("<>", path)


def _route_parameter_names(path: str) -> tuple[str, ...]:
    """Return parameter names in declaration order."""
    return tuple(match.group("name") for match in _PARAM_PATTERN.finditer(path))


@lru_cache(maxsize=4096)
def _route_specificity(path: str) -> tuple[int, int, int]:
    """Rank routes so literal and narrower converter matches take precedence."""
    matches = list(_PARAM_PATTERN.finditer(path))
    literal_characters = len(_PARAM_PATTERN.sub("", path))
    converter_score = sum(_CONVERTER_SPECIFICITY.get(match.group("converter") or "str", 0) for match in matches)
    return literal_characters, converter_score, -len(matches)


def routes_overlap(left: str, right: str) -> bool:
    """Check language intersection without executing potentially expensive route regexes.

    Literal characters, digits, slash, newline, and one other character form a
    complete alphabet for the built-in converters. Product-state traversal is
    bounded by the product of the two route automata sizes.
    """
    left_prefix, right_prefix = (_PARAM_PATTERN.split(path, maxsplit=1)[0] for path in (left, right))
    if not left_prefix.startswith(right_prefix) and not right_prefix.startswith(left_prefix):
        # A path in both languages would have to start with both literal prefixes.
        return False
    alphabet = frozenset(left + right + "0123456789/\n\x00")
    first = _route_automaton(left, alphabet)
    second = _route_automaton(right, alphabet)
    pending = [(0, 0)]
    visited = {(0, 0)}
    while pending:
        a, b = pending.pop()
        if a == len(first) - 1 and b == len(second) - 1:
            return True
        successors = [(target, b) for chars, target in first[a] if chars is None]
        successors.extend((a, target) for chars, target in second[b] if chars is None)
        successors.extend(
            (target_a, target_b)
            for chars_a, target_a in first[a]
            for chars_b, target_b in second[b]
            if chars_a is not None and chars_b is not None and chars_a & chars_b
        )
        for state in successors:
            if state not in visited:
                visited.add(state)
                pending.append(state)
    return False


def _route_automaton(path: str, alphabet: frozenset[str]) -> list[list[tuple[frozenset[str] | None, int]]]:
    """Compile literals and the four built-in converters into a small NFA."""
    edges: list[list[tuple[frozenset[str] | None, int]]] = [[]]

    def append(chars: frozenset[str], *, repeat: bool = False) -> None:
        """Append a character transition, optionally repeating at its destination state."""
        target = len(edges)
        edges[-1].append((chars, target))
        edges.append([(chars, target)] if repeat else [])

    def literal(value: str) -> None:
        """Append one exact transition for each literal character."""
        for char in value:
            append(frozenset(char))

    digits = frozenset("0123456789")
    cursor = 0
    for match in _PARAM_PATTERN.finditer(path):
        literal(path[cursor : match.start()])
        converter = match.group("converter") or "str"
        if converter in {"int", "float"}:
            append(digits, repeat=True)
            if converter == "float":
                integer_end = len(edges) - 1
                append(frozenset("."))
                append(digits, repeat=True)
                edges[integer_end].append((None, len(edges) - 1))
        else:
            append(alphabet - ({"/"} if converter == "str" else {"\n"}), repeat=True)
        cursor = match.end()
    literal(path[cursor:])
    return edges


_DIGITS = frozenset("0123456789")
# Character predicates mirroring each converter's regex class.
_CONVERTER_ADMITS: dict[str, Callable[[str], bool]] = {
    "str": "/".__ne__,
    "int": _DIGITS.__contains__,
    "float": (_DIGITS | {"."}).__contains__,
    "path": "\n".__ne__,
}

# Opcodes for the linear-time matcher used by routes whose converters can overlap.
_CHAR, _SPLIT, _SAVE, _MATCH = range(4)
type _Instruction = tuple[int, Any, Any]


def _compile_path(raw_path: str) -> tuple[_GroupMatcher, dict[str, Callable[[str], Any]]]:
    regex_chunks: list[str] = ["^"]
    casts: dict[str, Callable[[str], Any]] = {}
    cursor = 0

    for match in _PARAM_PATTERN.finditer(raw_path):
        regex_chunks.append(re.escape(raw_path[cursor : match.start()]))
        cursor = match.end()

        converter = match.group("converter") or "str"
        name = match.group("name")
        if converter not in _CONVERTERS:
            msg = f"Unknown converter '{converter}' in route: {raw_path}"
            raise ValueError(msg)
        pattern, caster = _CONVERTERS[converter]
        regex_chunks.append(f"(?P<{name}>{pattern})")
        casts[name] = caster

    regex_chunks.append(re.escape(raw_path[cursor:]))
    regex_chunks.append("$")
    if not _converters_can_overlap(raw_path):
        regex = re.compile("".join(regex_chunks))

        def match_regex(path: str) -> dict[str, str] | None:
            regex_match = regex.fullmatch(path)
            return None if regex_match is None else regex_match.groupdict()

        return match_regex, casts
    return _compile_program(raw_path), casts


def _converters_can_overlap(raw_path: str) -> bool:
    """Report whether adjacent converters can trade characters, making backtracking polynomial.

    A converter followed by a separator containing a character it rejects (``/`` after
    ``str``, ``-`` after ``int``) has only one viable end, so the regex stays linear.
    """
    matches = list(_PARAM_PATTERN.finditer(raw_path))
    for left, right in pairwise(matches):
        admits = _CONVERTER_ADMITS[left.group("converter") or "str"]
        if all(admits(char) for char in raw_path[left.end() : right.start()]):
            return True
    return False


def _compile_program(raw_path: str) -> _GroupMatcher:
    """Compile a route into a matcher with the regex's greedy captures and O(path x route) cost."""
    program: list[_Instruction] = []
    names: list[str] = []

    def char(predicate: Callable[[str], bool]) -> None:
        program.append((_CHAR, predicate, None))

    def repeat(predicate: Callable[[str], bool]) -> int:
        """Append ``predicate+`` (greedy) and return the index of its loop split."""
        start = len(program)
        char(predicate)
        program.append((_SPLIT, start, start + 2))
        return start + 1

    cursor = 0
    for match in _PARAM_PATTERN.finditer(raw_path):
        for literal_char in raw_path[cursor : match.start()]:
            char(literal_char.__eq__)
        cursor = match.end()
        converter = match.group("converter") or "str"
        program.append((_SAVE, 2 * len(names), None))
        names.append(match.group("name"))
        if converter == "float":
            # [0-9]+(?:\.[0-9]+)? -- prefer more digits, then the fraction, then stopping.
            repeat(_DIGITS.__contains__)
            fraction_split = len(program)
            program.append((_SPLIT, fraction_split + 1, None))
            char(".".__eq__)
            loop = repeat(_DIGITS.__contains__)
            end = len(program)
            program[fraction_split] = (_SPLIT, fraction_split + 1, end)
            program[loop] = (_SPLIT, loop - 1, end)
        else:
            repeat(_CONVERTER_ADMITS[converter])
        program.append((_SAVE, 2 * len(names) - 1, None))
    for literal_char in raw_path[cursor:]:
        char(literal_char.__eq__)
    program.append((_MATCH, None, None))
    instructions = tuple(program)
    slot_count = 2 * len(names)
    # Cheap necessary conditions reject most paths before the Python matcher runs: only a path
    # converter can contain "/", and every converter consumes at least one character.
    literals = _PARAM_PATTERN.sub("", raw_path)
    matches = list(_PARAM_PATTERN.finditer(raw_path))
    prefix = raw_path[: matches[0].start()]
    suffix = raw_path[matches[-1].end() :]
    slashes = literals.count("/")
    exact_slashes = all((match.group("converter") or "str") != "path" for match in matches)
    min_length = len(literals) + len(matches)

    # Dispatch, CORS, and telemetry may look up the same path several times per request.
    @lru_cache(maxsize=8)
    def match_program(path: str) -> dict[str, str] | None:
        if len(path) < min_length or not path.startswith(prefix) or not path.endswith(suffix):
            return None
        path_slashes = path.count("/")
        if path_slashes < slashes or (exact_slashes and path_slashes != slashes):
            return None
        slots = _run_program(instructions, slot_count, path)
        if slots is None:
            return None
        return {name: path[slots[2 * index] : slots[2 * index + 1]] for index, name in enumerate(names)}

    return match_program


def _run_program(program: tuple[_Instruction, ...], slot_count: int, text: str) -> tuple[int, ...] | None:
    """Backtrack in priority order, skipping (instruction, position) states already proven to fail.

    Every loop consumes a character, so a state seen again was fully explored by the
    LIFO stack and failed; each state therefore runs at most once.
    """
    end = len(text)
    width = end + 1
    visited = bytearray(len(program) * width)
    stack: list[tuple[int, int, tuple[int, ...]]] = [(0, 0, (-1,) * slot_count)]
    while stack:
        pc, pos, slots = stack.pop()
        while not visited[key := pc * width + pos]:
            visited[key] = 1
            kind, first, second = program[pc]
            if kind == _CHAR:
                if pos == end or not first(text[pos]):
                    break
                pc += 1
                pos += 1
            elif kind == _SPLIT:
                stack.append((second, pos, slots))
                pc = first
            elif kind == _SAVE:
                slots = (*slots[:first], pos, *slots[first + 1 :])
                pc += 1
            else:
                if pos == end:
                    return slots
                break
    return None


def _match_path(
    path: str,
    matcher: _GroupMatcher,
    casts: dict[str, Callable[[str], Any]],
) -> dict[str, Any] | None:
    groups = matcher(path)
    if groups is None:
        return None

    params: dict[str, Any] = {}
    for key, raw in groups.items():
        try:
            params[key] = casts[key](raw)
        except ValueError, TypeError:
            # A cast failure (for example an integer above the interpreter digit
            # limit) means the value is not a valid match, not a server error.
            return None
    return params


def build_url(path: str, values: dict[str, Any]) -> str:
    """
    Build a safe relative URL by substituting validated route parameters and encoding remaining values as query parameters.

    Literal path text is percent-encoded, and query values of ``None`` are omitted (as in Werkzeug).

    Parameters:
        path (str): Route path containing optional parameter placeholders.
        values (dict[str, Any]): Values for route parameters and query parameters.

    Returns:
        str: The resulting relative URL.

    Raises:
        ValueError: If a required parameter is missing, invalid, or unsafe, or if the resulting URL is not a safe relative URL.
    """
    if path.startswith("//") or any(char in _PARAM_PATTERN.sub("", path) for char in "\\?#"):
        raise ValueError("Route cannot be reversed to a safe relative URL.")
    values = dict(values)
    pieces: list[str] = []
    position = 0
    for match in _PARAM_PATTERN.finditer(path):
        pieces.append(quote(path[position : match.start()], safe=_URL_LITERAL_SAFE))
        pieces.append(_url_parameter(match, values))
        position = match.end()
    pieces.append(quote(path[position:], safe=_URL_LITERAL_SAFE))
    result = "".join(pieces)
    if result.startswith("//"):
        raise ValueError("Route cannot be reversed to a safe relative URL.")
    query = {key: value for key, value in values.items() if value is not None}
    return result + ("?" + urlencode(query, doseq=True) if query else "")


# Keep "%" so already-encoded literals (such as an ASGI root_path) are not double-encoded.
_URL_LITERAL_SAFE = "/%:@!$&'()*+,;=-._~"


def _url_parameter(match: re.Match[str], values: dict[str, Any]) -> str:
    name = match.group("name")
    if name not in values:
        raise ValueError(f"Missing URL parameter: {name}")
    value = values.pop(name)
    converter = match.group("converter") or "str"
    text = str(value)
    pattern, cast = _CONVERTERS[converter]
    if not re.fullmatch(pattern, text):
        raise ValueError(f"Invalid URL parameter: {name}")
    cast(text)
    if any(part in {".", ".."} for part in text.split("/")) or "\\" in text:
        raise ValueError(f"Unsafe URL parameter: {name}")
    return quote(text, safe="/" if converter == "path" else "")
