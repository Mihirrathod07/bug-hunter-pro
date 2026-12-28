"""crt.sh adapter — Certificate Transparency via public API.

No binary required. HTTP GET against https://crt.sh/?q=%25.<domain>&output=json.
Parses certificates + extracts SANs.
"""
import time
from datetime import datetime
from typing import Any

from ..base import ToolAdapter, ToolResult


class CrtshAdapter(ToolAdapter):
    name = "crtsh"
    binary = None
    api_based = True

    ENDPOINT = "https://crt.sh/?q=%25.{domain}&output=json"
    DEFAULT_TIMEOUT = 60  # crt.sh can be slow

    def is_available(self) -> bool:
        try:
            import requests  # noqa: F401
            return True
        except ImportError:
            return False

    def version(self) -> str:
        return "api"

    def run(self, target: str, config: dict[str, Any], *,
            timeout_sec: int = DEFAULT_TIMEOUT) -> ToolResult:
        started = time.time()
        if not self.is_available():
            return ToolResult(
                tool=self.name, tool_version="api",
                success=False, error="requests library not installed",
            )

        import requests
        url = self.ENDPOINT.format(domain=target)
        try:
            r = requests.get(url, timeout=timeout_sec, headers={
                "User-Agent": "BugHunterPro/0.1 (recon)",
            })
            duration_ms = int((time.time() - started) * 1000)

            if r.status_code == 404:
                # crt.sh returns 404 when zero certs found — not an error
                return ToolResult(
                    tool=self.name, tool_version="api",
                    success=True, items=[], duration_ms=duration_ms,
                )
            if r.status_code != 200:
                return ToolResult(
                    tool=self.name, tool_version="api",
                    success=False, duration_ms=duration_ms,
                    error=f"HTTP {r.status_code}",
                )

            try:
                raw = r.json()
            except ValueError:
                return ToolResult(
                    tool=self.name, tool_version="api",
                    success=False, duration_ms=duration_ms,
                    error="invalid JSON response",
                )

            items = self._parse_response(raw)
            return ToolResult(
                tool=self.name, tool_version="api",
                success=True, items=items, duration_ms=duration_ms,
                raw_output=f"received {len(raw)} entries",
            )
        except requests.Timeout:
            return ToolResult(
                tool=self.name, tool_version="api",
                success=False,
                duration_ms=int((time.time() - started) * 1000),
                error=f"timeout after {timeout_sec}s",
            )
        except requests.RequestException as e:
            return ToolResult(
                tool=self.name, tool_version="api",
                success=False,
                duration_ms=int((time.time() - started) * 1000),
                error=f"{type(e).__name__}: {e}",
            )
        except Exception as e:
            return ToolResult(
                tool=self.name, tool_version="api",
                success=False,
                duration_ms=int((time.time() - started) * 1000),
                error=f"{type(e).__name__}: {e}",
            )

    @staticmethod
    def _parse_response(raw: list[dict]) -> list[dict]:
        """Parse crt.sh JSON array → normalized certificate items.

        Each item represents one unique hostname observed in a cert SAN.
        Also preserves cert-level metadata (issuer, valid dates, fingerprint).
        """
        items: list[dict] = []
        seen_pairs: set[tuple[str, str]] = set()  # (hostname, fingerprint)

        for entry in raw:
            if not isinstance(entry, dict):
                continue

            issuer = entry.get("issuer_name", "")
            common_name = entry.get("common_name", "")
            name_value = entry.get("name_value", "") or ""
            not_before = entry.get("not_before", "")
            not_after = entry.get("not_after", "")
            serial = entry.get("serial_number", "")
            fingerprint = entry.get("fingerprint_sha256") or serial or ""

            # name_value is newline-separated list of SANs
            hostnames = [h.strip().lower().rstrip(".")
                         for h in name_value.split("\n") if h.strip()]
            if not hostnames and common_name:
                hostnames = [common_name.strip().lower().rstrip(".")]

            for host in hostnames:
                if not host or "*" in host:
                    # skip wildcards — they don't identify a specific asset
                    continue
                key = (host, fingerprint)
                if key in seen_pairs:
                    continue
                seen_pairs.add(key)
                items.append({
                    "hostname": host,
                    "issuer": issuer,
                    "subject": common_name,
                    "not_before": _iso(not_before),
                    "not_after": _iso(not_after),
                    "fingerprint_sha256": fingerprint,
                    "source": "crtsh",
                })
        return items


def _iso(value: str) -> str | None:
    """Normalize crt.sh timestamp to ISO 8601."""
    if not value:
        return None
    try:
        # crt.sh format: "2024-01-01T00:00:00" or "2024-01-01 00:00:00"
        v = value.replace(" ", "T")
        # truncate to seconds
        return datetime.fromisoformat(v.split(".")[0]).isoformat()
    except Exception:
        return None