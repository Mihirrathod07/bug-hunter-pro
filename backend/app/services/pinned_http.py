import ipaddress
from urllib.parse import urlparse

import httpcore
import httpx

from app.services.scope import ScopeError


def _normalize_hostname(hostname: str) -> str:
    try:
        return hostname.encode("idna").decode("ascii").rstrip(".").lower()
    except UnicodeError as exc:
        raise ScopeError("Target hostname is invalid") from exc


class PinnedSyncBackend(httpcore.SyncBackend):
    def __init__(self, hostname: str, pinned_ip: str, port: int):
        self._hostname = _normalize_hostname(hostname)
        self._port = port
        try:
            self._pinned_ip = str(ipaddress.ip_address(pinned_ip))
        except ValueError as exc:
            raise ScopeError("Pinned target address is invalid") from exc

    def connect_tcp(
        self,
        host: str,
        port: int,
        timeout: float | None = None,
        local_address: str | None = None,
        socket_options=None,
    ):
        if _normalize_hostname(host) != self._hostname or port != self._port:
            raise httpcore.ConnectError(
                f"Refusing connection outside the pinned target origin: {host}:{port}"
            )
        return super().connect_tcp(
            self._pinned_ip,
            port,
            timeout=timeout,
            local_address=local_address,
            socket_options=socket_options,
        )


class PinnedHTTPTransport(httpx.HTTPTransport):
    def __init__(self, base_url: str, pinned_ip: str):
        parsed = urlparse(base_url)
        hostname = parsed.hostname
        if not hostname:
            raise ScopeError("Target hostname is missing")
        if parsed.scheme not in {"http", "https"}:
            raise ScopeError("Pinned HTTP transport supports only http/https targets")
        port = parsed.port or (443 if parsed.scheme == "https" else 80)

        super().__init__(verify=True, trust_env=False)
        # Keep the original URL host for Host headers, TLS SNI, and certificate checks.
        self._pool._network_backend = PinnedSyncBackend(hostname, pinned_ip, port)
