from datetime import datetime
import hashlib
import json
import time
from sqlalchemy.orm import Session
from app.models.all_models import AuthProfile, Scan, Target, Finding, ScanLog, DiscoveredEndpoint
from app.services.auth_profiles import build_auth_context
from app.services.scope import ScopeError
from app.services.scan_policy import validate_scan_request
from app.services.bounty_ops import enforce_scan_policy
from app.services.scanner_web import run_web_scan
from app.services.scanner_api import run_api_scan
from app.services.scanner_network import run_network_scan


def log_event(db: Session, scan_id: int, message: str, level: str = "info"):
    db.add(ScanLog(scan_id=scan_id, level=level, message=message[:4000]))
    db.commit()


def _fingerprint(it: dict) -> str:
    base = "|".join([
        (it.get("title") or "").strip().lower(),
        (it.get("affected_url") or "").strip().lower(),
        (it.get("parameter") or "").strip().lower(),
        (it.get("method") or "GET").strip().upper(),
        (it.get("payload") or "").strip().lower(),
    ])
    return hashlib.sha256(base.encode("utf-8", errors="ignore")).hexdigest()[:40]


def _save_endpoints(db: Session, scan_id: int, endpoints: list[dict]):
    seen = set()
    for ep in endpoints or []:
        url = (ep.get("url") or "")[:1000]
        method = (ep.get("method") or "GET").upper()[:10]
        key = (method, url)
        if not url or key in seen:
            continue
        seen.add(key)
        db.add(DiscoveredEndpoint(
            scan_id=scan_id,
            url=url,
            method=method,
            source=(ep.get("source") or "crawl")[:100],
            has_params=bool(ep.get("has_params")),
            notes=(ep.get("notes") or "")[:1000],
        ))
    db.commit()


def _save_issues(db: Session, scan_id: int, issues: list[dict]):
    existing = {f.fingerprint for f in db.query(Finding).filter(Finding.scan_id == scan_id).all() if f.fingerprint}
    added = 0
    for it in issues:
        fp = _fingerprint(it)
        if fp in existing:
            continue
        existing.add(fp)
        db.add(Finding(
            scan_id=scan_id,
            title=(it.get("title") or "Issue")[:300],
            category=(it.get("category") or "")[:100],
            owasp_category=(it.get("owasp_category") or "")[:120],
            severity=(it.get("severity") or "info").lower(),
            cvss=float(it.get("cvss") or 0.0),
            status=(it.get("status") or "open").lower(),
            affected_url=(it.get("affected_url") or "")[:1000],
            method=(it.get("method") or "GET").upper()[:10],
            parameter=(it.get("parameter") or "")[:200],
            payload=it.get("payload") or "",
            evidence=it.get("evidence") or "",
            request_evidence=it.get("request_evidence") or "",
            response_evidence=it.get("response_evidence") or "",
            impact=it.get("impact") or "",
            remediation=it.get("remediation") or "",
            reproduction=it.get("reproduction") or "",
            confidence=(it.get("confidence") or "medium").lower(),
            fingerprint=fp,
        ))
        added += 1
    db.commit()
    return added


def execute_scan(db: Session, scan_id: int):
    scan = db.get(Scan, scan_id)
    if not scan:
        return
    target = db.get(Target, scan.target_id)
    if not target:
        scan.status = "failed"; scan.error = "Target not found"; scan.finished_at = datetime.utcnow(); db.commit(); return

    scan.status = "running"
    scan.started_at = datetime.utcnow()
    scan.error = ""
    scan.progress = 5
    db.commit()
    # Brief pacing so fast local scans visibly report incremental progress in the UI
    time.sleep(0.25)
    try:
        cfg = json.loads(scan.config_json or "{}")
    except Exception:
        cfg = {}
    log_event(db, scan.id, f"Scan started (type={scan.scan_type}, profile={scan.profile})")

    try:
        policy = enforce_scan_policy(db, target.base_url, cfg, project_id=scan.project_id)
        base_url = validate_scan_request(
            target,
            scan.scan_type,
            cfg,
            bool(cfg.get("authorization_confirmed")),
        )
        log_event(db, scan.id, f"Target validated: {base_url}")
        if policy:
            log_event(db, scan.id, f"Policy snapshot enforced: {policy.name} v{policy.version}")
        profile_ids = cfg.get("auth_profile_ids") or []
        if profile_ids and scan.scan_type in ("web", "api"):
            profiles = db.query(AuthProfile).filter(
                AuthProfile.project_id == scan.project_id,
                AuthProfile.id.in_(profile_ids),
            ).all()
            by_id = {p.id: p for p in profiles}
            missing = [pid for pid in profile_ids if pid not in by_id]
            if missing:
                raise ScopeError(f"Auth profile(s) not found in this project: {missing}")
            contexts = [
                build_auth_context(by_id[pid], base_url, cfg["pinned_ip"], cfg.get("scope") or {})
                for pid in profile_ids
            ]
            cfg["_auth_contexts"] = contexts
            roles = ", ".join(sorted({c["role"] for c in contexts}))
            log_event(db, scan.id, (
                f"Auth profiles loaded: {len(contexts)} (roles: {roles}); "
                "credentials kept in memory only and redacted from logs/reports"
            ))
            if scan.scan_type == "api":
                primary = max(contexts, key=lambda c: (0 if "admin" in c["role"] else 1, c["profile_id"]))
                cfg["auth"] = {
                    "headers": dict(primary["headers"]),
                    "cookies": dict(primary["cookies"]),
                }
        scan.progress = 10
        db.commit()

        def progress_cb(pct: int, msg: str = ""):
            s = db.get(Scan, scan_id)
            if not s:
                return
            progress = max(0, min(100, int(pct)))
            s.progress = progress
            db.commit()
            if msg:
                log_event(db, scan_id, msg)
            time.sleep(0.18)

        if scan.scan_type == "web":
            result = run_web_scan(base_url, config=cfg, progress_cb=progress_cb)
        elif scan.scan_type == "api":
            result = run_api_scan(base_url, config=cfg, progress_cb=progress_cb)
            api_stats = result.get("api_stats") or {}
            if api_stats:
                log_event(db, scan.id, (
                    f"API deep: requests={api_stats.get('requests', 0)} safe GET/OPTIONS probes over "
                    f"{api_stats.get('candidates', 0)} endpoint(s); BOLA={api_stats.get('bola_findings', 0)}, "
                    f"auth={api_stats.get('auth_findings', 0)}, CORS={api_stats.get('cors_findings', 0)}, "
                    f"limits={api_stats.get('limits_findings', 0)}, injection={api_stats.get('inj_findings', 0)}, "
                    f"SSRF={api_stats.get('ssrf_confirmed', 0)}"
                ))
            progress_cb(90, "API checks completed")
        elif scan.scan_type == "network":
            network = cfg["network"]
            log_event(
                db,
                scan.id,
                f"Network scan pinned to {network['pinned_ip']}; checking {len(network['ports'])} explicitly selected TCP port(s)",
            )
            result = run_network_scan(
                base_url,
                ports=network["ports"],
                pinned_ip=network["pinned_ip"],
            )
            net_stats = result.get("network_deep_stats") or {}
            if net_stats:
                log_event(db, scan.id, (
                    f"Network deep: probes={net_stats.get('probes', 0)} on "
                    f"{len(result.get('open_ports') or [])} open port(s), "
                    f"tls_checks={net_stats.get('tls_checks', 0)}, "
                    f"headers_checked={net_stats.get('headers_checked', 0)}"
                ))
            progress_cb(90, f"Network checks completed on {len(network['ports'])} selected port(s)")
        else:
            raise ValueError(f"Unsupported scan type: {scan.scan_type}")

        issues = result.get("issues", [])
        endpoints = result.get("endpoints") or []
        pages = result.get("pages") or []
        _save_endpoints(db, scan.id, [{"url": u, "method": "GET", "source": "crawl", "has_params": ("?" in u)} for u in pages] + endpoints)
        added = _save_issues(db, scan.id, issues)
        w3_stats = result.get("w3_stats") or {}
        if w3_stats:
            log_event(db, scan.id, (
                f"W3 auth/session/IDOR: {w3_stats.get('requests', 0)} safe probes, "
                f"{w3_stats.get('auth_bypass_candidates', 0)} authz candidate(s), "
                f"{w3_stats.get('access_idor_candidates', 0)} IDOR candidate(s), "
                f"{w3_stats.get('auth_suppressed', 0)} SPA/soft-404 suppressed"
            ))
        w4_stats = result.get("w4_stats") or {}
        if w4_stats:
            log_event(db, scan.id, (
                f"W4 SSRF/upload/traversal/CSRF/biz: {w4_stats.get('requests', 0)} safe probes, "
                f"ssrf={w4_stats.get('ssrf_confirmed', 0)}, traversal={w4_stats.get('traversal_hits', 0)}, "
                f"upload={w4_stats.get('upload_findings', 0)}, csrf={w4_stats.get('csrf_bypass', 0)}, "
                f"biz={w4_stats.get('biz_findings', 0)}"
            ))
        w6_stats = result.get("w6_stats") or {}
        if w6_stats:
            log_event(db, scan.id, (
                f"W6 advanced classes: requests={w6_stats.get('requests', 0)}, "
                f"host={w6_stats.get('host', 0)}, cache={w6_stats.get('cache', 0)}, "
                f"proto={w6_stats.get('proto', 0)}, csv={w6_stats.get('csv', 0)}, "
                f"ssi={w6_stats.get('ssi', 0)}, jsonp={w6_stats.get('jsonp', 0)}, "
                f"graphql={w6_stats.get('graphql', 0)}, oauth={w6_stats.get('oauth', 0)}, "
                f"blocked={w6_stats.get('blocked', 0)}"
            ))
        auth_stats = result.get("auth_phase_stats") or {}
        if auth_stats.get("enabled"):
            log_event(db, scan.id, (
                f"Auth phase (Phase 4): profiles={len(auth_stats.get('profiles') or [])}, "
                f"authenticated_pages={auth_stats.get('authenticated_pages', 0)}, "
                f"role_matrix_urls={auth_stats.get('role_matrix_evaluated', 0)}, "
                f"role_differences={auth_stats.get('role_differences', 0)}, "
                f"spa_suppressed={auth_stats.get('spa_suppressed', 0)}, "
                f"requests={auth_stats.get('requests', 0)}"
            ))
        scan.pages_scanned = len(pages)
        scan.endpoints_found = len(endpoints) + len(pages)
        scan.summary = result.get("summary", f"Found {len(issues)} issue(s).")
        scan.status = "completed"
        scan.progress = 100
        scan.finished_at = datetime.utcnow()
        db.commit()
        log_event(db, scan.id, f"Scan completed. Findings added: {added}. {scan.summary}")
    except ScopeError as e:
        scan.status = "failed"
        scan.error = f"Scope/target validation failed: {e}"
        scan.finished_at = datetime.utcnow()
        scan.progress = 100
        db.commit()
        log_event(db, scan.id, scan.error, level="error")
    except Exception as e:
        scan.status = "failed"
        scan.error = str(e)[:2000]
        scan.finished_at = datetime.utcnow()
        scan.progress = 100
        db.commit()
        log_event(db, scan.id, f"Scan failed: {scan.error}", level="error")
