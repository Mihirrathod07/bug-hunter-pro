from urllib.parse import urlparse
import socket
import ipaddress
import re
from app.config import settings


class ScopeError(ValueError):
    pass


def normalize_url(url: str) -> str:
    url = (url or "").strip()
    if not url:
        raise ScopeError("Target URL is required")
    if "://" in url and not url.startswith(("http://", "https://")):
        raise ScopeError("Only http/https targets are supported")
    if not url.startswith(("http://", "https://")):
        # Local lab users often type "127.0.0.1:3000" or "localhost:8080".
        # Default those loopback hosts to http; all other hosts default to https.
        if re.match(r"^(?:localhost|127\.0\.0\.1|\[::1\])(?::\d+)?(?:/|$)", url, re.IGNORECASE):
            url = "http://" + url
        else:
            url = "https://" + url
    try:
        p = urlparse(url)
        p.port
    except ValueError as exc:
        raise ScopeError("Invalid target URL") from exc
    if not p.scheme or not p.netloc:
        raise ScopeError("Invalid target URL")
    if p.scheme not in ("http", "https"):
        raise ScopeError("Only http/https targets are supported")
    if p.username is not None or p.password is not None:
        raise ScopeError("Target URLs must not contain embedded credentials")
    normalized = p._replace(fragment="").geturl()
    return normalized


def _resolve_addresses(hostname: str, port: int | None, family: int = socket.AF_UNSPEC) -> list[str]:
    try:
        infos = socket.getaddrinfo(
            hostname,
            port,
            family=family,
            type=socket.SOCK_STREAM,
        )
    except OSError as exc:
        raise ScopeError(f"Target host '{hostname}' could not be resolved") from exc

    addresses = set()
    for info in infos:
        try:
            addresses.add(str(ipaddress.ip_address(info[4][0].split("%", 1)[0])))
        except (IndexError, ValueError):
            continue
    if not addresses:
        raise ScopeError(f"Target host '{hostname}' did not resolve to an IP address")
    return sorted(addresses)


def _address_is_allowed(address: str, allow_private: bool) -> bool:
    ip = ipaddress.ip_address(address)
    if ip.is_unspecified or ip.is_multicast or ip.is_reserved or ip.is_link_local:
        return False
    return ip.is_global or (allow_private and ip.is_private)


def resolve_target_ipv4(url: str, allow_private: bool = False) -> tuple[str, str]:
    normalized = normalize_url(url)
    parsed = urlparse(normalized)
    hostname = parsed.hostname or ""
    if not hostname:
        raise ScopeError("Target host missing")

    addresses = _resolve_addresses(hostname, parsed.port, family=socket.AF_INET)
    permit_private = allow_private or settings.allow_private_targets
    if not all(_address_is_allowed(address, permit_private) for address in addresses):
        raise ScopeError(
            f"Target '{hostname}' resolves to an address outside the permitted network scope"
        )
    return normalized, addresses[0]


def resolve_target_address(url: str, allow_private: bool = False) -> tuple[str, str]:
    normalized = normalize_url(url)
    parsed = urlparse(normalized)
    hostname = parsed.hostname or ""
    if not hostname:
        raise ScopeError("Target host missing")

    addresses = _resolve_addresses(hostname, parsed.port)
    permit_private = allow_private or settings.allow_private_targets
    if not all(_address_is_allowed(address, permit_private) for address in addresses):
        raise ScopeError(
            f"Target '{hostname}' resolves to an address outside the permitted network scope"
        )

    address = min(
        addresses,
        key=lambda value: (
            ipaddress.ip_address(value).version != 4,
            int(ipaddress.ip_address(value)),
        ),
    )
    return normalized, address


def resolve_allowed_addresses(url: str, allow_private: bool = False) -> list[str]:
    """Return all resolved addresses permitted for this target under current policy."""
    normalized = normalize_url(url)
    parsed = urlparse(normalized)
    hostname = parsed.hostname or ""
    if not hostname:
        raise ScopeError("Target host missing")
    addresses = _resolve_addresses(hostname, parsed.port)
    permit_private = allow_private or settings.allow_private_targets
    allowed = [address for address in addresses if _address_is_allowed(address, permit_private)]
    if not allowed:
        raise ScopeError(
            f"Target '{hostname}' resolves to a private/local address. "
            "For an authorized lab, enable 'Allow private/local targets' on the target "
            "(or set allow_private_targets=true) and retry."
        )
    return sorted(allowed)


def validate_target_url(url: str, allow_private: bool = False) -> str:
    url = normalize_url(url)
    resolve_allowed_addresses(url, allow_private=allow_private)
    return url


def same_origin(base_url: str, other_url: str) -> bool:
    try:
        a = urlparse(base_url)
        b = urlparse(other_url)
        ap = a.port or (443 if a.scheme == "https" else 80)
        bp = b.port or (443 if b.scheme == "https" else 80)
        return (a.scheme, (a.hostname or "").lower(), ap) == (b.scheme, (b.hostname or "").lower(), bp)
    except Exception:
        return False


def is_url_in_scope(url: str, base_url: str, scope: dict) -> bool:
    if not same_origin(base_url, url):
        return False
    try:
        parsed = urlparse(url)
    except ValueError:
        return False
    if parsed.username is not None or parsed.password is not None:
        return False

    path = parsed.path or "/"
    if not isinstance(scope, dict):
        return False
    includes = scope.get("include_paths") or []
    excludes = scope.get("exclude_paths") or []
    if not isinstance(includes, list) or not isinstance(excludes, list):
        return False
    if any(not isinstance(item, str) for item in includes) or any(
        not isinstance(item, str) for item in excludes
    ):
        return False

    def path_matches(prefix: str) -> bool:
        normalized = prefix.strip().rstrip("/") or "/"
        return path == normalized or path.startswith(normalized.rstrip("/") + "/")

    if includes and not any(path_matches(item) for item in includes if item.strip()):
        return False
    return not any(path_matches(item) for item in excludes if item.strip())
