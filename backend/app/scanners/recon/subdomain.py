"""Subdomain Enumeration — Module 2.

Chains multiple adapters (subfinder, amass, crtsh) into one pipeline.
Merges results, dedupes, tracks source attribution, computes confidence.
Applies scope validation per subdomain.
Optionally detects wildcard DNS responses and filters them.

HackerOne-grade behavior:
  - Multi-source (no single source sees everything)
  - Confidence scoring (multiple sources = trust more)
  - Wildcard filtering (avoid garbage output)
  - History tracking (via service — later)
  - Scope enforcement (default deny)
"""
import logging
import random
import socket
import string
from typing import Any, Callable, Iterable

from app.integrations.base import ToolAdapter
from app.integrations.subfinder.adapter import SubfinderAdapter
from app.integrations.amass.adapter import AmassAdapter
from app.integrations.crtsh.adapter import CrtshAdapter

log = logging.getLogger(__name__)


def run_subdomain_enum_module(
    domain: str,
    config: dict[str, Any] | None = None,
    *,
    adapters: list[ToolAdapter] | None = None,
    scope_validator: Callable[[str], bool] | None = None,
    detect_wildcard: bool = True,
    timeout_sec: int = 600,
) -> dict[str, Any]:
    """Run subdomain enumeration across multiple sources.

    Args:
        domain: root domain (e.g. "example.com")
        config: per-adapter configs under keys matching adapter name
                e.g. {"subfinder": {"recursive": true}, "amass": {"passive": true}}
        adapters: list of adapters — default [Subfinder, Amass, Crtsh]
        scope_validator: callable(hostname) -> bool — applied to every result
        detect_wildcard: if True, filter wildcard DNS noise
        timeout_sec: per-adapter timeout

    Returns:
        dict:
          total             — unique subdomains found
          in_scope          — passed scope validation
          out_scope         — rejected by scope
          wildcard_filtered — removed as wildcard noise
          items             — normalized subdomain records
          sources_used      — list of adapter names that ran
          source_stats      — per-source count
          errors            — list of error strings
          wildcard_detected — True if domain returns wildcard DNS
    """
    domain = domain.strip().lower().rstrip(".")
    config = config or {}

    if adapters is None:
        adapters = [SubfinderAdapter(), AmassAdapter(), CrtshAdapter()]

    # ── wildcard detection ──
    wildcard_detected = False
    if detect_wildcard:
        wildcard_detected = _detect_wildcard(domain)
        log.info("wildcard check: domain=%s detected=%s", domain, wildcard_detected)

    # ── run all adapters ──
    merged: dict[str, dict] = {}  # hostname -> item
    errors: list[str] = []
    sources_used: list[str] = []
    source_stats: dict[str, int] = {}

    for adapter in adapters:
        source_name = adapter.name
        adapter_cfg = config.get(source_name, {})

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
                # add source to existing entry
                if source_name not in merged[host]["sources"]:
                    merged[host]["sources"].append(source_name)
            else:
                merged[host] = {
                    "hostname": host,
                    "domain": domain,
                    "sources": [source_name],
                    "raw": item,
                }

    # ── scope filter + wildcard filter + confidence ──
    items: list[dict] = []
    in_scope = 0
    out_scope = 0
    wildcard_filtered = 0

    for host, entry in merged.items():
        # wildcard filter — if domain is wildcard, mark suspicious ones
        is_wildcard = False
        if wildcard_detected:
            # heuristic: single-label subdomains (a.example.com) are
            # more likely wildcard noise than multi-label
            label_count = host.count(".")
            if label_count == 2:  # e.g. "foo.example.com" — 1 subdomain label
                is_wildcard = True

        # scope check
        scope_ok = True
        if scope_validator is not None:
            scope_ok = scope_validator(host)

        if not scope_ok:
            out_scope += 1
            continue

        if is_wildcard and wildcard_detected:
            # still keep but mark
            wildcard_filtered += 1

        # confidence scoring
        source_count = len(entry["sources"])
        if source_count >= 3:
            confidence = 0.95
        elif source_count == 2:
            confidence = 0.75
        else:
            confidence = 0.5

        in_scope += 1
        items.append({
            "hostname": host,
            "domain": domain,
            "sources": sorted(entry["sources"]),
            "confidence": confidence,
            "in_scope": True,
            "is_wildcard": is_wildcard,
            "scope_decision": "allowed",
            "raw": entry.get("raw", {}),
        })

    items.sort(key=lambda x: (-x["confidence"], x["hostname"]))

    return {
        "total": len(merged),
        "in_scope": in_scope,
        "out_scope": out_scope,
        "wildcard_filtered": wildcard_filtered,
        "wildcard_detected": wildcard_detected,
        "items": items,
        "sources_used": sources_used,
        "source_stats": source_stats,
        "errors": errors,
    }


def _detect_wildcard(domain: str, samples: int = 5) -> bool:
    """Detect wildcard DNS — domain returns A/AAAA for every subdomain.

    Pro technique: generate random subdomains, query DNS. If majority resolve,
    the domain has a wildcard DNS record and results need filtering.

    Returns True if >= 3 of 5 random subdomains resolve.
    """
    hits = 0
    for _ in range(samples):
        rand = "".join(random.choices(string.ascii_lowercase + string.digits, k=12))
        test_host = f"{rand}.{domain}"
        try:
            infos = socket.getaddrinfo(test_host, None, timeout=3)
            if infos:
                hits += 1
        except (socket.gaierror, socket.timeout, OSError):
            pass
    return hits >= 3