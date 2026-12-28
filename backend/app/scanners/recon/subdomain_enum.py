"""Subdomain Enumeration — Module 2.

Multi-source merge + garbage filter + cap.
Filters numeric-only permutations (0.example.com, 0.0.1.example.com).
"""
import logging
import random
import socket
import string
from typing import Any, Callable

from app.integrations.base import ToolAdapter
from app.integrations.subfinder.adapter import SubfinderAdapter
from app.integrations.amass.adapter import AmassAdapter
from app.integrations.crtsh.adapter import CrtshAdapter

log = logging.getLogger(__name__)

MAX_SUBDOMAINS = 5000  # safety cap — keep highest confidence


def _is_likely_garbage(hostname: str, domain: str) -> bool:
    """Filter numeric-only garbage permutations.

    Garbage patterns:
      - numeric-only first label (0.example.com, 00.example.com)
      - multi-level numeric (0.0.1.example.com)
      - non-domain-ending
    """
    if not hostname:
        return True
    hostname = hostname.strip().lower().rstrip(".")
    if hostname == domain:
        return False
    if not hostname.endswith("." + domain):
        return True

    prefix = hostname[:-len(domain) - 1]
    if not prefix:
        return False

    labels = prefix.split(".")
    first = labels[0]

    if first.isdigit():
        return True
    if len(labels) >= 2 and all(l.isdigit() for l in labels if l):
        return True
    return False


def run_subdomain_enum_module(
    domain: str,
    config: dict[str, Any] | None = None,
    *,
    adapters: list[ToolAdapter] | None = None,
    scope_validator: Callable[[str], bool] | None = None,
    detect_wildcard: bool = True,
    timeout_sec: int = 600,
) -> dict[str, Any]:
    domain = domain.strip().lower().rstrip(".")
    config = config or {}

    if adapters is None:
        adapters = [SubfinderAdapter(), AmassAdapter(), CrtshAdapter()]

    wildcard_detected = False
    if detect_wildcard:
        wildcard_detected = _detect_wildcard(domain)

    merged: dict[str, dict] = {}
    errors: list[str] = []
    sources_used: list[str] = []
    source_stats: dict[str, int] = {}

    for adapter in adapters:
        source_name = adapter.name
        adapter_cfg = config.get(source_name, {})
        if adapter_cfg.get("enabled") is False:
            log.info(f"{source_name}: disabled in config")
            continue
        if not adapter.is_available():
            errors.append(f"{source_name}: not available")
            continue
        try:
            result = adapter.run(domain, adapter_cfg, timeout_sec=timeout_sec)
        except Exception as e:
            errors.append(f"{source_name}: {type(e).__name__}: {e}")
            continue
        if not result.success and not result.items:
            errors.append(f"{source_name}: {result.error or 'failed'}")
            continue
        sources_used.append(source_name)
        source_stats[source_name] = len(result.items)
        for item in result.items:
            host = (item.get("hostname") or "").strip().lower().rstrip(".")
            if not host or "*" in host:
                continue
            if host in merged:
                if source_name not in merged[host]["sources"]:
                    merged[host]["sources"].append(source_name)
            else:
                merged[host] = {
                    "hostname": host, "domain": domain,
                    "sources": [source_name], "raw": item,
                }

    items: list[dict] = []
    in_scope = 0
    out_scope = 0
    wildcard_filtered = 0
    garbage_filtered = 0

    for host, entry in merged.items():
        if _is_likely_garbage(host, domain):
            garbage_filtered += 1
            continue

        is_wildcard = False
        if wildcard_detected and host.count(".") == 2:
            is_wildcard = True

        scope_ok = True
        if scope_validator is not None:
            scope_ok = scope_validator(host)
        if not scope_ok:
            out_scope += 1
            continue
        if is_wildcard and wildcard_detected:
            wildcard_filtered += 1

        source_count = len(entry["sources"])
        confidence = 0.95 if source_count >= 3 else (0.75 if source_count == 2 else 0.5)

        in_scope += 1
        items.append({
            "hostname": host, "domain": domain,
            "sources": sorted(entry["sources"]),
            "confidence": confidence,
            "in_scope": True,
            "is_wildcard": is_wildcard,
            "scope_decision": "allowed",
            "raw": entry.get("raw", {}),
        })

    items.sort(key=lambda x: (-x["confidence"], x["hostname"]))

    capped = 0
    if len(items) > MAX_SUBDOMAINS:
        capped = len(items) - MAX_SUBDOMAINS
        items = items[:MAX_SUBDOMAINS]

    return {
        "total": len(merged),
        "in_scope": len(items),
        "out_scope": out_scope,
        "garbage_filtered": garbage_filtered,
        "wildcard_filtered": wildcard_filtered,
        "wildcard_detected": wildcard_detected,
        "capped": capped,
        "items": items,
        "sources_used": sources_used,
        "source_stats": source_stats,
        "errors": errors,
    }


def _detect_wildcard(domain: str, samples: int = 5) -> bool:
    hits = 0
    prev_timeout = socket.getdefaulttimeout()
    socket.setdefaulttimeout(3)
    try:
        for _ in range(samples):
            rand = "".join(random.choices(string.ascii_lowercase + string.digits, k=12))
            test_host = f"{rand}.{domain}"
            try:
                infos = socket.getaddrinfo(test_host, None)
                if infos:
                    hits += 1
            except (socket.gaierror, socket.timeout, OSError):
                pass
    finally:
        socket.setdefaulttimeout(prev_timeout)
    return hits >= 3
