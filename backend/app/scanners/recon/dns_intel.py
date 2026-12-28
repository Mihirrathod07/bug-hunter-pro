"""DNS Intelligence — Module 3. Two-pass fast mode.

Pass 1: A + AAAA for ALL hostnames (IP resolution, 2 queries per host).
Pass 2: CNAME/MX/NS/TXT/SOA/CAA only for RESOLVED hosts (enrichment).

Reduces DNS query count by ~4x on large host lists.
"""
import logging
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Any, Callable

from app.integrations.base import ToolAdapter
from app.integrations.dnspython.adapter import DNSPythonAdapter

log = logging.getLogger(__name__)

FAST_TYPES = ["A", "AAAA"]
FULL_TYPES = ["A", "AAAA", "CNAME", "MX", "NS", "TXT", "SOA", "CAA"]


def run_dns_intel_module(
    hostnames: list[str],
    config: dict[str, Any] | None = None,
    *,
    adapter: ToolAdapter | None = None,
    scope_validator: Callable[[str], bool] | None = None,
    workers: int = 50,
    timeout_sec: int = 30,
) -> dict[str, Any]:
    """Bulk DNS resolution — two-pass fast mode.

    Config:
      fast_mode: bool (default True) — 2-pass optimization
      record_types: list[str] — override record types (forces full mode)
      query_timeout: int (default 3) — per-query timeout in seconds
    """
    config = config or {}
    if adapter is None:
        adapter = DNSPythonAdapter()

    MAX_DNS_HOSTS = 5000
    candidates: list[str] = []
    out_scope = 0
    for h in hostnames:
        if not h or not isinstance(h, str):
            continue
        host = h.strip().lower().rstrip(".")
        if not host:
            continue
        if scope_validator is not None and not scope_validator(host):
            out_scope += 1
            continue
        candidates.append(host)

    if len(candidates) > MAX_DNS_HOSTS:
        candidates = candidates[:MAX_DNS_HOSTS]
    if not candidates:
        return {
            "total": len(hostnames), "in_scope": 0, "out_scope": out_scope,
            "resolved": 0, "unresolved": 0, "items": [], "errors": [],
        }

    if not adapter.is_available():
        return {
            "total": len(hostnames), "in_scope": len(candidates),
            "out_scope": out_scope, "resolved": 0,
            "unresolved": len(candidates), "items": [],
            "errors": [f"{adapter.name}: not available"],
        }

    fast_mode = config.get("fast_mode", True)
    if config.get("record_types"):
        # explicit record_types -> full mode
        fast_mode = False
    per_query_timeout = config.get("query_timeout", 3)

    results_by_host: dict[str, dict] = {}
    errors: list[str] = []

    def resolve_one(host: str, cfg: dict) -> dict:
        result = adapter.run(host, cfg, timeout_sec=timeout_sec)
        if result.items:
            item = dict(result.items[0])
            item["scope_decision"] = "allowed"
            return item
        return {
            "hostname": host, "resolved": False, "ips": [],
            "records": {}, "is_nxdomain": False,
            "query_time_ms": result.duration_ms,
            "scope_decision": "allowed", "error": result.error,
        }

    # ── PASS 1: A + AAAA for all ──
    pass1_config = {**config, "record_types": FAST_TYPES,
                    "query_timeout": per_query_timeout}
    print(f"    [dns] pass 1: A+AAAA on {len(candidates)} hosts ({workers} workers)")

    with ThreadPoolExecutor(max_workers=workers) as ex:
        futs = {ex.submit(resolve_one, h, pass1_config): h for h in candidates}
        done = 0
        total = len(candidates)
        for fut in as_completed(futs):
            host = futs[fut]
            done += 1
            try:
                results_by_host[host] = fut.result()
            except Exception as e:
                errors.append(f"{host}: {type(e).__name__}: {e}")
                results_by_host[host] = {
                    "hostname": host, "resolved": False, "ips": [],
                    "records": {}, "is_nxdomain": False,
                    "scope_decision": "allowed", "error": str(e),
                }
            if done % 50 == 0 or done == total:
                print(f"    [dns] pass 1: {done}/{total}")

    resolved_hosts = [h for h, r in results_by_host.items() if r.get("resolved")]
    print(f"    [dns] pass 1 done: {len(resolved_hosts)}/{len(candidates)} resolved")

    # ── PASS 2: full records only for resolved ──
    if fast_mode:
        extra_types = [t for t in FULL_TYPES if t not in FAST_TYPES]
        if resolved_hosts and extra_types:
            pass2_config = {**config, "record_types": extra_types,
                            "query_timeout": per_query_timeout}
            print(f"    [dns] pass 2: enrich {len(resolved_hosts)} resolved hosts")
            with ThreadPoolExecutor(max_workers=workers) as ex:
                futs = {ex.submit(adapter.run, h, pass2_config,
                                  timeout_sec=timeout_sec): h for h in resolved_hosts}
                for fut in as_completed(futs):
                    host = futs[fut]
                    try:
                        r = fut.result()
                        if r.items and results_by_host.get(host):
                            existing = results_by_host[host].get("records", {})
                            existing.update(r.items[0].get("records", {}))
                            results_by_host[host]["records"] = existing
                    except Exception as e:
                        errors.append(f"{host}: {type(e).__name__}: {e}")
            print(f"    [dns] pass 2 done")
    else:
        # full mode — query all hosts with full record types
        pass2_config = {**config, "record_types": FULL_TYPES,
                        "query_timeout": per_query_timeout}
        print(f"    [dns] full mode: {len(candidates)} hosts")
        with ThreadPoolExecutor(max_workers=workers) as ex:
            futs = {ex.submit(resolve_one, h, pass2_config): h for h in candidates}
            for fut in as_completed(futs):
                host = futs[fut]
                try:
                    results_by_host[host] = fut.result()
                except Exception as e:
                    errors.append(f"{host}: {type(e).__name__}: {e}")

    items = list(results_by_host.values())
    items.sort(key=lambda x: x["hostname"])
    resolved_count = sum(1 for i in items if i.get("resolved"))
    unresolved_count = len(items) - resolved_count

    return {
        "total": len(hostnames),
        "in_scope": len(candidates),
        "out_scope": out_scope,
        "resolved": resolved_count,
        "unresolved": unresolved_count,
        "items": items,
        "errors": errors,
    }
