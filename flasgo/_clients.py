"""Turn client addresses into the identities that limits count against."""

import ipaddress

_NAT64 = ipaddress.ip_network("64:ff9b::/96")


def client_key(client: str) -> str:
    """Return the identity to count for a client address.

    One IPv6 host usually controls a whole /64 network, so counting single addresses would let it act as any number of
    clients. IPv4 addresses embedded in IPv6 are counted as IPv4.
    """
    if ":" not in client:
        return client
    try:
        address = ipaddress.ip_address(client)
    except ValueError:
        return client
    if not isinstance(address, ipaddress.IPv6Address):
        return client
    if address.ipv4_mapped is not None:
        return str(address.ipv4_mapped)
    if address in _NAT64:
        return str(ipaddress.IPv4Address(int(address) & 0xFFFFFFFF))
    if address.is_link_local or address.is_loopback:
        return client  # Unrelated machines on one link share this /64.
    return str(ipaddress.IPv6Network((int(address) >> 64 << 64, 64)))


def wider_client_key(key: str) -> str | None:
    """Return the /24 (IPv4) or /48 (IPv6) network around a :func:`client_key`, or ``None`` if it is not an address."""
    try:
        network = ipaddress.ip_network(key)
    except ValueError:
        return None
    return str(network.supernet(new_prefix=24 if network.version == 4 else 48))
