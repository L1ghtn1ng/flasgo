import asyncio
import ipaddress
import re
import socket
from dataclasses import dataclass, field
from functools import partial
from urllib.parse import SplitResult, quote, unquote_to_bytes, urlsplit, urlunsplit

from ._hostnames import idna_encode, is_too_long
from ._threads import WorkerThreads

type IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address
_PRIVATE_NETWORKS = (
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("fc00::/7"),
)
_MAX_CONCURRENT_LOOKUPS = 64
_MAX_ADDRESSES = 256
# Reachable only inside Azure, where it serves platform data, but not marked as special anywhere.
_AZURE_PLATFORM_ADDRESS = ipaddress.ip_address("168.63.129.16")
_DNS_LABEL = r"[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?"
_DNS_NAME_RE = re.compile(rf"(?=.{{1,253}}$){_DNS_LABEL}(?:\.{_DNS_LABEL})*")


class SSRFViolation(ValueError):
    """Raised when an outbound URL fails SSRF safety validation."""


@dataclass(slots=True)
class SSRFConfig:
    enabled: bool = True
    allowed_schemes: frozenset[str] = field(default_factory=lambda: frozenset({"http", "https"}))
    allowed_hosts: set[str] = field(default_factory=set)
    allow_private_networks: bool = False
    allow_userinfo: bool = False
    allow_unresolvable_hosts: bool = False
    resolution_timeout_seconds: float | None = 5.0


@dataclass(slots=True, frozen=True)
class SSRFResolvedURL:
    """Validated outbound URL details with a pinned address for safer clients.

    Connect to ``url`` (hostname replaced by the validated ``address``) and send
    ``host_header`` as the HTTP Host header. ``original_url`` is retained for logging
    only — fetching it re-resolves DNS and defeats the validation.
    """

    original_url: str
    url: str
    hostname: str
    port: int
    address: IPAddress | None
    host_header: str


class SSRFGuard:
    def __init__(self, config: SSRFConfig | None = None) -> None:
        self.config = config or SSRFConfig()
        # The system resolver cannot be cancelled, so a lookup that timed out keeps its thread until the resolver gives
        # up. Separate threads keep slow lookups from holding up static files and other work in the default executor.
        self._lookups = WorkerThreads(_MAX_CONCURRENT_LOOKUPS, thread_name="flasgo-dns")

    def resolve_url(self, url: str) -> SSRFResolvedURL:
        """Validate an outbound URL and return a pinned connection target.

        DNS resolution blocks the calling thread. Inside async handlers, use
        :meth:`aresolve_url` (or ``Flasgo.aresolve_outbound_url``) so resolution
        runs in a separate thread with a bounded timeout instead.
        """

        target = self._prepare(url)
        if target is None:
            return _disabled_result(url)
        parsed, host, port, explicit_port = target
        addresses = self._resolve_ips(host, port=port)
        return self._checked_result(url, parsed, host, port, explicit_port, addresses)

    async def aresolve_url(self, url: str) -> SSRFResolvedURL:
        """Async variant of :meth:`resolve_url` that never blocks the event loop.

        Resolution runs in dedicated threads and is bounded by
        ``SSRFConfig.resolution_timeout_seconds`` and fails closed on timeout,
        regardless of ``allow_unresolvable_hosts``.
        """

        target = self._prepare(url)
        if target is None:
            return _disabled_result(url)
        parsed, host, port, explicit_port = target
        addresses = await self._aresolve_ips(host, port=port)
        return self._checked_result(url, parsed, host, port, explicit_port, addresses)

    def _prepare(self, url: str) -> tuple[SplitResult, str, int, int | None] | None:
        if not self.config.enabled:
            return None

        try:
            url.encode("utf-8")  # Raises for an unpaired surrogate, which no client could send.
            parsed = urlsplit(url)
        except ValueError:
            # For example an unterminated IPv6 literal ("http://[::1"); callers only expect SSRFViolation.
            raise SSRFViolation("Outbound URL is malformed.") from None  # The cause may quote credentials from the URL.
        if "\\" in parsed.netloc or any(char.isspace() for char in parsed.netloc):
            # Some clients end the host at a backslash, so they would connect to a different host than the one checked.
            raise SSRFViolation("Outbound URL is malformed.")
        scheme = parsed.scheme.lower()
        if scheme not in self.config.allowed_schemes:
            msg = f"Blocked outbound URL scheme: {scheme!r}"
            raise SSRFViolation(msg)

        if (parsed.username or parsed.password) and not self.config.allow_userinfo:
            raise SSRFViolation("Blocked outbound URL with userinfo credentials.")

        hostname = parsed.hostname
        if not hostname:
            raise SSRFViolation("Outbound URL must include a hostname.")
        host = _ascii_host(hostname.lower())

        if self.config.allowed_hosts and not _host_allowed(host, self.config.allowed_hosts):
            raise SSRFViolation(f"Host {host!r} is not in SSRF allowlist.")

        explicit_port = _explicit_port(parsed)
        return parsed, host, _url_port(parsed, explicit_port), explicit_port

    def _checked_result(
        self,
        url: str,
        parsed: SplitResult,
        host: str,
        port: int,
        explicit_port: int | None,
        addresses: list[IPAddress],
    ) -> SSRFResolvedURL:
        for address in addresses:
            if _ip_is_disallowed(
                address,
                allow_private_networks=self.config.allow_private_networks,
            ):
                raise SSRFViolation(f"Blocked outbound URL resolved to restricted address: {address}")

        # The resolver lists the address this machine can reach best first (RFC 6724).
        pinned_address = addresses[0] if addresses else None
        return SSRFResolvedURL(
            original_url=url,
            url=_replace_hostname(parsed, pinned_address, port=port, explicit_port=explicit_port) if pinned_address is not None else url,
            hostname=host,
            port=port,
            address=pinned_address,
            host_header=_host_header(host, port=port, explicit_port=explicit_port),
        )

    def _resolve_ips(self, host: str, *, port: int | None) -> list[IPAddress]:
        literal = _parse_ip_literal(host)
        if literal is not None:
            return [literal]

        try:
            addresses = _lookup(host, port or 0)
        except (socket.gaierror, UnicodeError) as exc:
            # UnicodeError: the resolver's IDNA step rejects empty or over-long labels such as "a..b".
            return self._resolution_failed(host, exc)
        return self._require_addresses(addresses, host)

    async def _aresolve_ips(self, host: str, *, port: int | None) -> list[IPAddress]:
        literal = _parse_ip_literal(host)
        if literal is not None:
            return [literal]

        try:
            async with asyncio.timeout(self.config.resolution_timeout_seconds):
                addresses = await self._lookups.run_abandonable(partial(_lookup, host, port or 0))
        except TimeoutError as exc:
            raise SSRFViolation(f"Timed out resolving outbound host {host!r}.") from exc
        except (socket.gaierror, UnicodeError) as exc:
            return self._resolution_failed(host, exc)
        return self._require_addresses(addresses, host)

    def _resolution_failed(self, host: str, exc: Exception) -> list[IPAddress]:
        if self.config.allow_unresolvable_hosts:
            return []
        msg = f"Could not resolve outbound host {host!r}."
        raise SSRFViolation(msg) from exc

    def _require_addresses(self, addresses: list[IPAddress], host: str) -> list[IPAddress]:
        if not addresses and not self.config.allow_unresolvable_hosts:
            raise SSRFViolation(f"Could not resolve outbound host {host!r}.")
        return addresses


def _lookup(host: str, port: int) -> list[IPAddress]:
    """Return the addresses of a host in the resolver's order, without duplicates.

    Whoever controls the host's DNS chooses how many there are, and can choose addresses with equal hashes, which are slow to
    look up in a dictionary.
    """
    found = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    if len(found) > _MAX_ADDRESSES:
        raise SSRFViolation(f"Outbound host {host!r} has too many addresses.")
    return list(
        dict.fromkeys(
            ipaddress.ip_address(sockaddr[0]) for family, _, _, _, sockaddr in found if family in (socket.AF_INET, socket.AF_INET6)
        )
    )


def _disabled_result(url: str) -> SSRFResolvedURL:
    return SSRFResolvedURL(
        original_url=url,
        url=url,
        hostname="",
        port=0,
        address=None,
        host_header="",
    )


def _host_allowed(host: str, allowed_hosts: set[str]) -> bool:
    is_address = _parse_ip_literal(host) is not None
    for raw in allowed_hosts:
        pattern = raw.strip().lower()
        if pattern == "*":
            return True
        if pattern.startswith("."):
            if is_address:
                continue
            suffix = _ascii_pattern(pattern[1:])
            if suffix is not None and (host == suffix or host.endswith(f".{suffix}")):
                return True
            continue
        if host == _ascii_pattern(pattern):
            return True
    return False


def _ascii_pattern(pattern: str) -> str | None:
    """IDNA-encode an allowlist entry so it compares equal to the ASCII form request hosts are normalized to."""
    if pattern.isascii():
        return pattern
    try:
        return idna_encode(pattern)
    except UnicodeError:
        return None  # an entry that is not a valid hostname can never match


def _parse_ip_literal(host: str) -> IPAddress | None:
    try:
        return ipaddress.ip_address(host)
    except ValueError:
        return None


def _url_port(parsed: SplitResult, explicit_port: int | None) -> int:
    if explicit_port is not None:
        return explicit_port
    if parsed.scheme.lower() == "https":
        return 443
    if parsed.scheme.lower() == "http":
        return 80
    return 0


def _ascii_host(host: str) -> str:
    """Return the IDNA (punycode) form of a DNS name so allowlists, Host headers, and resolution all agree."""
    if is_too_long(host):
        raise SSRFViolation("Outbound URL has an invalid hostname.")
    literal = _parse_ip_literal(host)
    if literal is not None:
        if isinstance(literal, ipaddress.IPv6Address) and literal.scope_id is not None:
            # The zone can hold any text, such as a suffix that matches the allowlist.
            raise SSRFViolation("Outbound URL must not contain an IPv6 zone ID.")
        return host
    try:
        ascii_host = host if host.isascii() else idna_encode(host)
    except UnicodeError as exc:
        raise SSRFViolation("Outbound URL has an invalid internationalized hostname.") from exc
    if _DNS_NAME_RE.fullmatch(ascii_host.removesuffix(".")) is None:
        raise SSRFViolation("Outbound URL has an invalid hostname.")
    return ascii_host


def _host_header(hostname: str, *, port: int, explicit_port: int | None) -> str:
    if ":" in hostname and not hostname.startswith("["):
        hostname = f"[{hostname}]"
    if port == 0 or explicit_port is None:
        return hostname
    return f"{hostname}:{port}"


def _replace_hostname(
    parsed: SplitResult,
    address: IPAddress,
    *,
    port: int,
    explicit_port: int | None,
) -> str:
    host = str(address)
    if isinstance(address, ipaddress.IPv6Address):
        host = f"[{host}]"
    if parsed.username is not None:
        userinfo = _quote_userinfo(parsed.username)
        if parsed.password is not None:
            userinfo = f"{userinfo}:{_quote_userinfo(parsed.password)}"
        host = f"{userinfo}@{host}"
    if explicit_port is not None:
        host = f"{host}:{port}"
    return urlunsplit(parsed._replace(netloc=host))


def _quote_userinfo(value: str) -> str:
    """Percent-encode credentials so that no client can read a delimiter in them."""
    return quote(unquote_to_bytes(value), safe="")


def _explicit_port(parsed: SplitResult) -> int | None:
    try:
        return parsed.port
    except ValueError:  # Its text may contain credentials from the URL.
        raise SSRFViolation("Outbound URL includes an invalid port.") from None


def _ip_is_disallowed(address: IPAddress, *, allow_private_networks: bool) -> bool:
    inspected: IPAddress = address
    if isinstance(inspected, ipaddress.IPv6Address) and inspected.ipv4_mapped is not None:
        inspected = inspected.ipv4_mapped
    if inspected.is_loopback or inspected.is_link_local or inspected.is_multicast or inspected.is_reserved or inspected.is_unspecified:
        return True
    # Deprecated IPv6 site-local space (fec0::/10) is still routed privately but Python reports it as global.
    site_local = isinstance(inspected, ipaddress.IPv6Address) and inspected.is_site_local
    if site_local or any(inspected in network for network in _PRIVATE_NETWORKS if inspected.version == network.version):
        return not allow_private_networks
    return not inspected.is_global or inspected == _AZURE_PLATFORM_ADDRESS
