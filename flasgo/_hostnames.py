"""Convert internationalized hostnames to their ASCII form."""

import re

# Separators the IDNA codec accepts between labels.
_LABEL_SEPARATOR_RE = re.compile("[.\u3002\uff0e\uff61]")


def is_too_long(host: str) -> bool:
    """Return whether a hostname has more characters than DNS allows. A trailing dot is not counted against it."""
    return len(host) > 254 or any(len(label) > 63 for label in _LABEL_SEPARATOR_RE.split(host))


def idna_encode(host: str) -> str:
    """Return the ASCII form of a hostname, or raise ``UnicodeError`` if it has none.

    Use this instead of the codec: encoding takes time that grows with the square of the length, so a long hostname from
    a request would block the event loop for seconds.
    """
    if is_too_long(host):
        raise UnicodeError("Hostname is too long.")
    return host.encode("idna").decode("ascii")
