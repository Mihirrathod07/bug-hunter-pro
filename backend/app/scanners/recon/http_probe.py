"""HTTP/HTTPS Probing — Module 6.

Takes a list of candidate hostnames/URLs (from certificate, subdomain, etc.),
applies scope validation per-URL (via caller-supplied validator), runs httpx,
returns normalized service items.

Scope enforcement:
- URLs whose hostname is out-of-scope → skipped BEFORE httpx runs.
- URLs that fail URL parsing → skipped, logged in `errors`.
"""
from typing import Any, Callable

from app.integrations.httpx.adapter import HttpxAdapter
from app.integrations.base import ToolAdapter


def run_http_probe_module(
    urls: list[str],
    config: dict[str, Any] | None = None,
    *,
    adapter: ToolAdapter | None = None,
    scope_validator: Callable[[str], bool] | None = None,
    timeout_sec: int = 300,
    max_urls: int = 500,
) -> dict[str, Any]:
    """Probe a list of URLs with httpx.

    Args:
        urls: list of URLs or hostnames (scheme added if missing)
        config: httpx config (see HttpxAdapter.run docstring)
        adapter: optional pre-built adapter (for testing); default HttpxAdapter
        scope_validator: callable(host) -> bool; URL host validated BEFORE probing
        timeout_sec: adapter timeout

    Returns:
        dict with keys:
          total        — total URLs considered (input length)
          in_scope     — URLs that passed scope check → sent to httpx
          out_scope    — URLs rejected by scope (not probed)
          invalid      — URLs that failed parsing (not probed)
          items        — normalized HTTP service items from httpx
          errors       — list of error strings
          skipped      — list of {url, reason} for scope/parse skips
    """
    config = config or {}
    if adapter is None:
        adapter = HttpxAdapter()

    # normalize + filter
    candidates: list[str] = []
    skipped: list[dict[str, str]] = []
    invalid = 0
    out_scope = 0

    for raw in (urls or [])[:max(1, int(max_urls))]:
        if not raw or not isinstance(raw, str):
            invalid += 1
            skipped.append({"url": str(raw), "reason": "empty"})
            continue

        url = raw.strip()
        if not url:
            invalid += 1
            continue

        # add scheme if missing
        if "://" not in url:
            url = "https://" + url

        host = _extract_host(url)
        if not host:
            invalid += 1
            skipped.append({"url": url, "reason": "no host"})
            continue

        if scope_validator is not None and not scope_validator(host):
            out_scope += 1
            skipped.append({"url": url, "reason": "out_of_scope"})
            continue

        candidates.append(url)

    if not candidates:
        return {
            "total": len(urls),
            "in_scope": 0,
            "out_scope": out_scope,
            "invalid": invalid,
            "items": [],
            "errors": [],
            "skipped": skipped,
            "adapter_tool": adapter.name,
            "adapter_version": adapter.version(),
            "duration_ms": 0,
        }

    # httpx reads newline-separated URLs from stdin
    stdin_payload = "\n".join(candidates)
    result = adapter.run(stdin_payload, config, timeout_sec=timeout_sec)

    if not result.success:
        return {
            "total": len(urls),
            "in_scope": len(candidates),
            "out_scope": out_scope,
            "invalid": invalid,
            "items": [],
            "errors": [result.error or "adapter failed"],
            "skipped": skipped,
            "raw_output": result.raw_output,
            "stderr": result.stderr,
            "adapter_tool": result.tool,
            "adapter_version": result.tool_version,
            "duration_ms": result.duration_ms,
        }

    items = list(result.items)
    # mark scope on each item (they came from in-scope candidates)
    for it in items:
        it["scope_decision"] = "allowed"

    return {
        "total": len(urls),
        "in_scope": len(candidates),
        "out_scope": out_scope,
        "invalid": invalid,
        "items": items,
        "errors": [],
        "skipped": skipped,
        "adapter_tool": result.tool,
        "adapter_version": result.tool_version,
        "duration_ms": result.duration_ms,
    }


def _extract_host(url: str) -> str:
    """Extract lowercase hostname from a URL, or empty string."""
    from urllib.parse import urlparse
    try:
        p = urlparse(url)
        host = p.hostname or ""
        return host.lower().rstrip(".")
    except Exception:
        return ""