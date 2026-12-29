"""IP guard — blocks private, loopback, metadata destinations.

Called after DNS resolution and before HTTP requests.
SSRF protection: blocks ranges that should never be touched.
"""
import ipaddress
import socket

# IPv4 ranges always blocked
BLOCKED_V4 = [
    ipaddress.ip_network("0.0.0.0/8"),         # "this" network
    ipaddress.ip_network("10.0.0.0/8"),        # RFC1918
    ipaddress.ip_network("100.64.0.0/10"),     # CGNAT
    ipaddress.ip_network("127.0.0.0/8"),       # loopback
    ipaddress.ip_network("169.254.0.0/16"),    # link-local + AWS metadata
    ipaddress.ip_network("172.16.0.0/12"),     # RFC1918
    ipaddress.ip_network("192.0.0.0/24"),      # IETF
    ipaddress.ip_network("192.0.2.0/24"),      # TEST-NET-1
    ipaddress.ip_network("192.168.0.0/16"),    # RFC1918
    ipaddress.ip_network("198.18.0.0/15"),     # benchmarking
    ipaddress.ip_network("198.51.100.0/24"),   # TEST-NET-2
    ipaddress.ip_network("203.0.113.0/24"),    # TEST-NET-3
    ipaddress.ip_network("224.0.0.0/4"),       # multicast
    ipaddress.ip_network("240.0.0.0/4"),       # reserved
]

BLOCKED_V6 = [
    ipaddress.ip_network("::1/128"),           # loopback
    ipaddress.ip_network("fc00::/7"),          # unique local
    ipaddress.ip_network("fe80::/10"),         # link-local
    ipaddress.ip_network("ff00::/8"),          # multicast
]


class BlockedIPError(Exception):
    """Raised when a resolved IP is in a blocked range."""

    def __init__(self, ip: str, reason: str):
        self.ip = ip
        self.reason = reason
        super().__init__(f"Blocked IP {ip}: {reason}")


def is_blocked_ip(ip: str) -> str | None:
    """Return blocked network string if IP is blocked, else None."""
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return "invalid IP"
    networks = BLOCKED_V6 if addr.version == 6 else BLOCKED_V4
    for net in networks:
        if addr in net:
            return str(net)
    return None


def resolve_and_validate(hostname: str) -> list[str]:
    """Resolve hostname → IPs. Raise BlockedIPError if any IP is blocked."""
    try:
        infos = socket.getaddrinfo(hostname, None)
    except socket.gaierror as e:
        raise BlockedIPError(hostname, f"DNS resolution failed: {e}")

    ips: list[str] = []
    for info in infos:
        try:
            ip = info[4][0].split("%", 1)[0]
        except (IndexError, ValueError):
            continue
        reason = is_blocked_ip(ip)
        if reason:
            raise BlockedIPError(ip, f"resolved from {hostname}, blocked by {reason}")
        ips.append(ip)

    if not ips:
        raise BlockedIPError(hostname, "no A/AAAA records")

    return sorted(set(ips))
