"""URL/Endpoint Discovery — Module 10.

Chains gau (historical URLs) + katana (crawled URLs).
Merges, dedupes by URL, extracts hostname/path/query params, source attribution.
Applies scope validation per URL hostname.
"""
import logging
from typing import Any, Callable
from urllib.parse import urlparse, parse_qs

from app.integrations.base import ToolAdapter
from app.integrations.gau.adapter import GauAdapter
from app.integrations.katana.adapter import KatanaAdapter

log = logging.getLogger(__name__)


def run_url_discovery_module(
    domain: str,
    hostnames: list[str],
    config: dict[str, Any] | None = None,
    *,
    adapters: dict[str, ToolAdapter] | None = None,
    scope_validator: Callable[[str], bool] | None = None,
    timeout_sec: int = 600,
    max_hosts: int = 200,
) -> dict[str, Any]:
    """Run URL discovery: gau + katana, merged.

    Args:
        domain: root domain (gau input)
        hostnames: resolved hostnames (katana seed URLs)
        config: {"gau": {...}, "katana": {...}}
        adapters: {"gau": adapter, "katana": adapter} — default fresh adapters
        scope_validator: callable(hostname) -> bool
        timeout_sec: per-adapter timeout

    Returns:
        dict: total, in_scope, out_scope, items, sources_used, source_stats, errors
    """
    domain = domain.strip().lower().rstrip(".")
    config = config or {}

    if adapters is None:
        adapters = {"gau": GauAdapter(), "katana": KatanaAdapter()}

    if scope_validator is None:
        scope_validator = lambda h: True

    merged: dict[str, dict] = {}  # url -> {url, sources, method}
    errors: list[str] = []
    sources_used: list[str] = []
    source_stats: dict[str, int] = {}
    out_scope = 0

    # ── gau: historical URLs ──
    gau = adapters.get("gau")
    if gau and gau.is_available():
        try:
            res = gau.run(domain, config.get("gau", {}), timeout_sec=timeout_sec)
            sources_used.append("gau")
            source_stats["gau"] = len(res.items)
            for it in res.items:
                url = (it.get("url") or "").strip()
                if not url:
                    continue
                host = _extract_host(url)
                if not host:
                    continue
                if not scope_validator(host):
                    out_scope += 1
                    continue
                if url in merged:
                    if "gau" not in merged[url]["sources"]:
                        merged[url]["sources"].append("gau")
                else:
                    merged[url] = {
                        "url": url,
                        "sources": ["gau"],
                        "method": it.get("method", "GET"),
                    }
            if res.error:
                errors.append(f"gau: {res.error}")
        except Exception as e:
            errors.append(f"gau: {type(e).__name__}: {e}")
    elif gau and not gau.is_available():
        errors.append("gau: not available")

    # ── katana: crawl ──
    katana = adapters.get("katana")
    if katana and katana.is_available():
        seeds = [f"https://{h}" for h in (hostnames or [])[:max(1, int(max_hosts))] if h and scope_validator(h)]
        if seeds:
            try:
                stdin_payload = "\n".join(seeds)
                res = katana.run(stdin_payload, config.get("katana", {}),
                                 timeout_sec=timeout_sec)
                sources_used.append("katana")
                source_stats["katana"] = len(res.items)
                for it in res.items:
                    url = (it.get("url") or "").strip()
                    if not url:
                        continue
                    host = _extract_host(url)
                    if not host:
                        continue
                    if not scope_validator(host):
                        out_scope += 1
                        continue
                    if url in merged:
                        if "katana" not in merged[url]["sources"]:
                            merged[url]["sources"].append("katana")
                        if it.get("method"):
                            merged[url]["method"] = it["method"]
                    else:
                        merged[url] = {
                            "url": url,
                            "sources": ["katana"],
                            "method": it.get("method", "GET"),
                        }
                if res.error:
                    errors.append(f"katana: {res.error}")
            except Exception as e:
                errors.append(f"katana: {type(e).__name__}: {e}")
    elif katana and not katana.is_available():
        errors.append("katana: not available")

    # ── build normalized items ──
    items: list[dict] = []
    for url, entry in merged.items():
        parsed = urlparse(url)
        items.append({
            "url": url,
            "hostname": (parsed.hostname or "").lower().rstrip("."),
            "path": parsed.path or "/",
            "method": entry.get("method", "GET"),
            "query_params": sorted(set(parse_qs(parsed.query).keys())),
            "sources": sorted(entry["sources"]),
            "source": ",".join(sorted(entry["sources"])),
            "scope_decision": "allowed",
            "in_scope": True,
        })

    items.sort(key=lambda x: x["url"])

    return {
        "total": len(items),
        "in_scope": len(items),
        "out_scope": out_scope,
        "items": items,
        "sources_used": sources_used,
        "source_stats": source_stats,
        "errors": errors,
    }


def _extract_host(url: str) -> str:
    try:
        p = urlparse(url)
        return (p.hostname or "").lower().rstrip(".")
    except Exception:
        return ""
