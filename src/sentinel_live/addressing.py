"""IP address helpers shared by collection, feature engineering and storage."""
from __future__ import annotations

import ipaddress
from typing import Any


def is_loopback_ip(value: Any) -> bool:
    """Return True for localhost/loopback addresses, including scoped and mapped IPv6.

    This intentionally does not exclude private LAN addresses (for example,
    192.168.x.x or 10.x.x.x); those are real network destinations, not localhost.
    """
    if value is None:
        return False
    text = str(value).strip()
    if text.lower().rstrip(".") == "localhost":
        return True
    try:
        address = ipaddress.ip_address(text.split("%", 1)[0])
    except ValueError:
        return False
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped is not None:
        address = address.ipv4_mapped
    return bool(address.is_loopback)


def is_loopback_row(row: dict[str, Any]) -> bool:
    """A socket row is local-only when either endpoint is loopback."""
    return is_loopback_ip(row.get("local_ip")) or is_loopback_ip(row.get("remote_ip"))
