"""Certificate Intelligence — Module 5.

Collects TLS certificate metadata from CT logs (crtsh) or other sources.
Extracts SANs → normalizes hostnames → caller applies scope validation.

This module does NOT make requests to target assets. It only queries
third-party CT sources (crtsh, etc.). Scope validation applies to the
RESULTS (which hostnames are in-scope) — that's the service's job.
"""
from typing import Any, Callable

from app.integrations.crtsh.adapter import CrtshAdapter
from app.integrations.base import ToolAdapter


def run_certificate_module(
    target: str,
    config: dict[str, Any],
    *,
    adapter: ToolAdapter | None = None,
    scope_validator: Callable[[str], bool] | None = None,
    timeout_sec: int = 60,
) -> dict[str, Any]:
    """Run certificate intelligence against a domain.

    Args:
        target: domain to query (e.g. "example.com")
        config: module config — {"sources": ["crtsh"], "include_wildcards": false}
        adapter: optional pre-built adapter (for testing); default CrtshAdapter
        scope_validator: optional callable — receives hostname, returns bool
        timeout_sec: adapter timeout

    Returns:
        dict with keys:
          total      — total items returned by adapter
          in_scope   — items that passed scope_validator (or all if no validator)
          out_scope  — items that failed scope_validator
          items      — normalized list (each: hostname, issuer, not_before, not_after, ...)
          errors     — list of error strings (adapter failures)
    """
    config = config or {}
    sources = config.get("sources") or ["crtsh"]

    if adapter is None and "crtsh" in sources:
        adapter = CrtshAdapter()

    if adapter is None:
        return {
            "total": 0, "in_scope": 0, "out_scope": 0,
            "items": [], "errors": ["no adapter configured"],
        }

    result = adapter.run(target, config, timeout_sec=timeout_sec)

    if not result.success:
        return {
            "total": 0, "in_scope": 0, "out_scope": 0,
            "items": [], "errors": [result.error or "adapter failed"],
            "raw_output": result.raw_output,
            "stderr": result.stderr,
        }

    items = list(result.items)
    in_scope = 0
    out_scope = 0

    for item in items:
        host = item.get("hostname", "")
        if scope_validator is not None:
            allowed = scope_validator(host)
            item["scope_decision"] = "allowed" if allowed else "denied"
            if allowed:
                in_scope += 1
            else:
                out_scope += 1
        else:
            item["scope_decision"] = "unknown"
            in_scope += 1

    return {
        "total": len(items),
        "in_scope": in_scope,
        "out_scope": out_scope,
        "items": items,
        "errors": [],
        "adapter_tool": result.tool,
        "adapter_version": result.tool_version,
        "duration_ms": result.duration_ms,
    }