"""utils/network.py – Helpers for addresses taken from logs."""

import ipaddress

IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address

# Not `is_private`: that also covers the documentation ranges used in the sample logs.
_INTERNAL_NETWORKS = [
    ipaddress.ip_network(n)
    for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8", "fc00::/7", "::1/128")
]


def parse_ip(text: str | None) -> IPAddress | None:
    """The address, or None if the text is not exactly one. Safe to insert into a command."""
    try:
        ip = ipaddress.ip_address(text or "")
    except ValueError:
        return None
    # A zone ID ("fe80::1%...") is free text.
    return None if getattr(ip, "scope_id", None) else ip


def is_internal(text: str | None) -> bool:
    ip = parse_ip(text)
    return ip is not None and any(ip in network for network in _INTERNAL_NETWORKS)
