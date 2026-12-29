"""Recon Orchestrator — chains all recon modules.

Pipeline:
  Stage 1: subdomain_enum + certificate → merge discovered subdomains
  Stage 2: dns_intel → resolved hostnames
  Stage 3: http_probe → alive HTTP services
  Stage 4: url_discovery → gau + katana → URLs/endpoints
"""
from datetime import datetime
from typing import Any, Callable

from sqlalchemy.orm import Session

# Force all ORM models to register with Base.metadata.
# Without this, FK resolution fails when orchestrator runs standalone
# (e.g. from a script that doesn't import all_models).
import app.models.all_models  # noqa: F401

from app.scanners.recon.subdomain_enum import run_subdomain_enum_module
from app.scanners.recon.certificate import run_certificate_module
from app.scanners.recon.dns_intel import run_dns_intel_module
from app.scanners.recon.http_probe import run_http_probe_module
from app.scanners.recon.url_discovery import run_url_discovery_module

from app.services.recon_subdomain_service import ReconSubdomainService
from app.services.certificate_service import CertificateService
from app.services.recon_dns_service import ReconDnsService
from app.services.http_service_service import HttpServiceService
from app.services.recon_endpoint_service import ReconEndpointService
from app.services.recon_change_service import ReconChangeService


def make_scope_validator(domain: str) -> Callable[[str], bool]:
    """Simple scope validator — fallback when DB rules unavailable.

    Uses proper ScopeValidator (exact + wildcard rules) — same behavior
    as before, but through proper engine.
    """
    from app.policies.scope_validator import ScopeValidator
    validator = ScopeValidator.from_domain(domain)
    return validator.is_in_scope


def run_full_recon(
    project_id: str,
    domain: str,
    db: Session,
    *,
    scope_validator: Callable[[str], bool] | None = None,
    config: dict[str, Any] | None = None,
    adapters: dict[str, Any] | None = None,
) -> dict[str, Any]:
    started = datetime.utcnow()
    domain = domain.strip().lower().rstrip(".")
    config = config or {}
    adapters = adapters or {}

    if scope_validator is None:
        # Load rules from DB. If empty, fallback to domain + subdomains.
        try:
            from app.services.scope_engine import scope_check_function
            scope_validator = scope_check_function(
                project_id, db,
                default_domain=domain,
                check_ips=False,  # IP guard is separate concern
            )
        except Exception as e:
            # fallback to legacy validator on any error
            log.warning("scope DB load failed: %s — using fallback", e)
            scope_validator = make_scope_validator(domain)

    stages = config.get("stages", ["subdomain", "certificate", "dns", "http", "url"])
    timeout_sec = config.get("timeout_sec", 300)
    max_hosts = int(config.get("max_hosts", 200) or 200)

    result: dict[str, Any] = {
        "project_id": project_id,
        "domain": domain,
        "stages": {},
        "totals": {
            "subdomains_discovered": 0,
            "subdomains_persisted": 0,
            "certificates_persisted": 0,
            "dns_records_persisted": 0,
            "http_services_persisted": 0,
            "urls_persisted": 0,
            "changes_created": 0,
        },
        "errors": [],
        "started_at": started.isoformat(),
    }

    discovered: set[str] = set()

    # Seed the explicitly requested in-scope domain itself so dns/http/url can
    # operate on single-host targets even when subdomain/cert discovery is not
    # selected. This does NOT enumerate additional subdomains.
    root = (domain or "").strip().lower().rstrip('.')
    if root and (scope_validator is None or scope_validator(root)):
        discovered.add(root)

    # ── Stage 1a: subdomain enumeration ──
    print(f"\n[stage 1a] subdomain enumeration...")
    if "subdomain" in stages:
        cfg = config.get("subdomain", {})
        try:
            sub_res = run_subdomain_enum_module(
                domain=domain, config=cfg,
                adapters=adapters.get("subdomain"),
                scope_validator=scope_validator,
                timeout_sec=cfg.get("timeout_sec", timeout_sec),
            )
            svc = ReconSubdomainService(db)
            p_res = svc.persist_results(project_id, sub_res)
            svc.log_tool_execution(project_id, "subdomain_enum", sub_res, domain)

            result["stages"]["subdomain"] = {
                "total": sub_res["total"],
                "in_scope": sub_res["in_scope"],
                "out_scope": sub_res["out_scope"],
                "inserted": p_res["inserted"],
                "updated": p_res["updated"],
                "sources_used": sub_res["sources_used"],
                "source_stats": sub_res["source_stats"],
                "errors": sub_res["errors"],
            }
            result["totals"]["subdomains_discovered"] += sub_res["in_scope"]
            result["totals"]["subdomains_persisted"] += p_res["inserted"]

            for it in sub_res["items"]:
                discovered.add(it["hostname"])

            changes = []
            for ni in (p_res.get("new_items") or [])[:500]:
                changes.append({"entity_type":"subdomain","entity_key":ni.get("subdomain",""),"change_type":"new","title":f"New subdomain: {ni.get('subdomain','')}", "detail_json": ni})
            if changes:
                try:
                    ReconChangeService(db).record_changes(project_id, domain, changes)
                    result["totals"]["changes_created"] = result["totals"].get("changes_created", 0) + len(changes)
                except Exception:
                    pass
        except Exception as e:
            result["stages"]["subdomain"] = {"error": f"{type(e).__name__}: {e}"}
            result["errors"].append(f"subdomain: {type(e).__name__}: {e}")

    # ── Stage 1b: certificate ──
    print(f"[stage 1b] certificate intelligence...")
    if "certificate" in stages:
        cfg = config.get("certificate", {})
        try:
            cert_res = run_certificate_module(
                target=domain, config=cfg,
                adapter=adapters.get("certificate"),
                scope_validator=scope_validator,
                timeout_sec=cfg.get("timeout_sec", 60),
            )
            svc = CertificateService(db)
            p_res = svc.persist_results(project_id, cert_res)
            svc.log_tool_execution(project_id, "certificate", cert_res, domain)

            result["stages"]["certificate"] = {
                "total": cert_res["total"],
                "in_scope": cert_res["in_scope"],
                "out_scope": cert_res["out_scope"],
                "inserted": p_res["inserted"],
                "updated": p_res["updated"],
                "errors": cert_res["errors"],
            }
            result["totals"]["certificates_persisted"] += p_res["inserted"]

            for it in cert_res["items"]:
                host = (it.get("hostname") or "").strip().lower()
                if host and it.get("scope_decision") == "allowed":
                    discovered.add(host)
        except Exception as e:
            result["stages"]["certificate"] = {"error": f"{type(e).__name__}: {e}"}
            result["errors"].append(f"certificate: {type(e).__name__}: {e}")

    # ── Stage 2: DNS ──
    print(f"[stage 2] DNS resolution on {len(discovered)} hosts...")
    resolved_hosts: list[str] = []
    if "dns" in stages:
        if not discovered:
            result["stages"]["dns"] = {"skipped": "no subdomains to resolve"}
        else:
            cfg = config.get("dns", {})
            try:
                dns_res = run_dns_intel_module(
                    hostnames=sorted(discovered)[:max_hosts], config=cfg,
                    adapter=adapters.get("dns"),
                    scope_validator=scope_validator,
                    workers=cfg.get("workers", 50),
                    timeout_sec=cfg.get("timeout_sec", timeout_sec),
                )
                svc = ReconDnsService(db)
                p_res = svc.persist_results(project_id, dns_res)
                svc.log_tool_execution(project_id, "dns_intel", dns_res, domain)

                result["stages"]["dns"] = {
                    "total": dns_res["total"],
                    "in_scope": dns_res["in_scope"],
                    "resolved": dns_res["resolved"],
                    "unresolved": dns_res["unresolved"],
                    "records_inserted": p_res["inserted"],
                    "records_updated": p_res["updated"],
                    "subdomains_linked": p_res["subdomains_linked"],
                    "errors": dns_res["errors"],
                }
                result["totals"]["dns_records_persisted"] += p_res["inserted"]

                for it in dns_res["items"]:
                    if it.get("resolved"):
                        resolved_hosts.append(it["hostname"])
            except Exception as e:
                result["stages"]["dns"] = {"error": f"{type(e).__name__}: {e}"}
                result["errors"].append(f"dns: {type(e).__name__}: {e}")

    # ── Stage 3: HTTP probe ──
    print(f"[stage 3] HTTP probing on {len(resolved_hosts)} hosts...")
    if "http" in stages:
        probe_hosts = resolved_hosts or sorted(discovered)
        if not probe_hosts:
            result["stages"]["http"] = {"skipped": "no in-scope hosts to probe"}
        else:
            cfg = config.get("http", {})
            try:
                http_res = run_http_probe_module(
                    urls=probe_hosts[:max_hosts], config=cfg,
                    adapter=adapters.get("http"),
                    scope_validator=scope_validator,
                    timeout_sec=cfg.get("timeout_sec", timeout_sec),
                    max_urls=max_hosts,
                )
                svc = HttpServiceService(db)
                p_res = svc.persist_results(project_id, http_res)
                svc.log_tool_execution(project_id, "http_probe", http_res, domain)

                result["stages"]["http"] = {
                    "total": http_res["total"],
                    "in_scope": http_res["in_scope"],
                    "out_scope": http_res["out_scope"],
                    "alive": len(http_res["items"]),
                    "inserted": p_res["inserted"],
                    "updated": p_res["updated"],
                    "errors": http_res["errors"],
                }
                result["totals"]["http_services_persisted"] += p_res["inserted"]

                changes = []
                for ni in (p_res.get("new_items") or [])[:500]:
                    changes.append({"entity_type":"http_service","entity_key":ni.get("url",""),"change_type":"new","title":f"New HTTP service: {ni.get('url','')}", "detail_json": ni})
                for ci in (p_res.get("changed_items") or [])[:500]:
                    changes.append({"entity_type":"http_service","entity_key":ci.get("url",""),"change_type":"changed","title":f"HTTP service changed: {ci.get('url','')}", "detail_json": ci})
                if changes:
                    try:
                        ReconChangeService(db).record_changes(project_id, domain, changes)
                        result["totals"]["changes_created"] = result["totals"].get("changes_created", 0) + len(changes)
                    except Exception:
                        pass
            except Exception as e:
                result["stages"]["http"] = {"error": f"{type(e).__name__}: {e}"}
                result["errors"].append(f"http: {type(e).__name__}: {e}")

    # ── Stage 4: URL discovery ──
    print(f"[stage 4] URL discovery on {len(resolved_hosts)} hosts...")
    if "url" in stages:
        crawl_hosts = resolved_hosts or sorted(discovered)
        if not crawl_hosts:
            result["stages"]["url"] = {"skipped": "no in-scope hosts for URL discovery"}
        else:
            cfg = config.get("url", {})
            try:
                url_res = run_url_discovery_module(
                    domain=domain,
                    hostnames=crawl_hosts[:max_hosts],
                    config=cfg,
                    adapters=adapters.get("url"),
                    scope_validator=scope_validator,
                    timeout_sec=cfg.get("timeout_sec", timeout_sec),
                    max_hosts=max_hosts,
                )
                svc = ReconEndpointService(db)
                p_res = svc.persist_results(project_id, url_res)
                svc.log_tool_execution(project_id, "url_discovery", url_res, domain)

                result["stages"]["url"] = {
                    "total": url_res["total"],
                    "in_scope": url_res["in_scope"],
                    "out_scope": url_res["out_scope"],
                    "inserted": p_res["inserted"],
                    "updated": p_res["updated"],
                    "sources_used": url_res["sources_used"],
                    "source_stats": url_res["source_stats"],
                    "errors": url_res["errors"],
                }
                result["totals"]["urls_persisted"] += p_res["inserted"]

                changes = []
                for ni in (p_res.get("new_items") or [])[:500]:
                    changes.append({"entity_type":"endpoint","entity_key":ni.get("url",""),"change_type":"new","title":f"New endpoint: {ni.get('url','')}", "detail_json": ni})
                if changes:
                    try:
                        ReconChangeService(db).record_changes(project_id, domain, changes)
                        result["totals"]["changes_created"] = result["totals"].get("changes_created", 0) + len(changes)
                    except Exception:
                        pass
            except Exception as e:
                result["stages"]["url"] = {"error": f"{type(e).__name__}: {e}"}
                result["errors"].append(f"url: {type(e).__name__}: {e}")

    finished = datetime.utcnow()
    result["finished_at"] = finished.isoformat()
    result["duration_ms"] = int((finished - started).total_seconds() * 1000)
    return result
