"""Recon orchestrator API - VDP-safe trigger + results.

Prefix: /recon/v2.

Safety model (real VDP/program targets):
- project must exist
- explicit authorization confirmation required (self-declared; not legal proof)
- domain must be inside an attached policy snapshot scope OR the project's target scope
- unified scope_rules (DB rules deny-first/default-deny) AND project/policy anchor enforced
- optional policy snapshot is enforced (project-bound, host/path/rules)
- active HTTP probing/crawling is rate-capped and host-capped; optional X-BugBounty/custom header supported
"""
from __future__ import annotations

import re
import threading
from urllib.parse import urlparse

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy.orm import Session

from app.api.schemas.recon_schemas import (
    SubdomainOut, DnsRecordOut, HttpServiceOut, CertificateOut,
    EndpointOut, ToolExecutionOut, ReconRunRequest, ReconRunResponse,
)
from app.services.scanner_recon import run_full_recon
from app.services.scope_engine import build_unified_scope_validator, project_anchor_hosts
from app.services.recon_subdomain_service import ReconSubdomainService
from app.services.recon_dns_service import ReconDnsService
from app.services.http_service_service import HttpServiceService
from app.services.certificate_service import CertificateService
from app.services.recon_endpoint_service import ReconEndpointService
from app.services.bounty_ops import check_policy_for_url, enforce_scan_policy, _load_json_list
from app.services.scope import ScopeError, normalize_url, resolve_allowed_addresses
from app.core.database import get_db
from app.models.all_models import Project, PolicySnapshot
from app.services.recon_change_service import ReconChangeService

router = APIRouter(prefix="/recon/v2", tags=["recon-orchestrator"])

# In-memory run registry (single-process). Prevents accidental duplicate active runs.
_RUNS: dict[str, dict] = {}
_RUN_LOCK = threading.Lock()
_HOST_RE = re.compile(r"^(?:\*\.)?(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,63}$")
_ALLOWED_STAGES = {"subdomain", "certificate", "dns", "http", "url"}
_ACTIVE = {"queued", "running"}


def _normalize_domain(value: str) -> str:
    raw = (value or "").strip().lower().rstrip('.')
    if not raw:
        raise ScopeError("domain is required")
    if '://' in raw or '/' in raw or ' ' in raw or '@' in raw:
        raise ScopeError("domain must be a bare hostname (e.g. example.com), not a URL/path")
    if not _HOST_RE.match(raw):
        raise ScopeError("domain must be a valid hostname")
    return raw


def _host_in_scope(host: str, allowed_hosts: list[str]) -> bool:
    h = (host or '').lower().rstrip('.')
    for a in allowed_hosts:
        a = a.lower().rstrip('.').lstrip('*.')
        if not a:
            continue
        if h == a or h.endswith('.' + a):
            return True
    return False


def _project_allowed_hosts(project: Project, policy_snapshot_id: int | None, db: Session) -> tuple[list[str], object | None]:
    """Return the authoritative host anchor using the unified scope engine."""
    policy = None
    if policy_snapshot_id is not None:
        if policy_snapshot_id < 1:
            raise ScopeError("policy_snapshot_id must be a positive integer")
        policy = db.get(PolicySnapshot, policy_snapshot_id)
        if not policy:
            raise ScopeError(f"Policy snapshot #{policy_snapshot_id} was not found")
        if policy.project_id != project.id:
            raise ScopeError("Policy snapshot must belong to the selected project")
    return project_anchor_hosts(project, policy, db), policy


def _enforce_recon_request(db: Session, project_id: str, body: ReconRunRequest) -> dict:
    try:
        pid = int(str(project_id))
    except (TypeError, ValueError):
        raise HTTPException(400, "project_id must be a valid integer project id")
    project = db.get(Project, pid)
    if not project:
        raise HTTPException(404, "Project not found. Create/select a project before running recon.")

    if not body.authorization_confirmed:
        raise HTTPException(400, "Explicit authorization confirmation is required before recon. Confirm you own the target or have written permission and the scope/rate rules allow this testing.")

    try:
        domain = _normalize_domain(body.domain)
    except ScopeError as e:
        raise HTTPException(400, str(e)) from e

    stages = [s for s in (body.stages or []) if isinstance(s, str)]
    unknown = [s for s in stages if s not in _ALLOWED_STAGES]
    if unknown:
        raise HTTPException(400, f"Unknown recon stages: {', '.join(sorted(set(unknown)))}")
    if not stages:
        raise HTTPException(400, "At least one recon stage must be selected")

    try:
        allowed_hosts, policy = _project_allowed_hosts(project, body.policy_snapshot_id, db)
    except ScopeError as e:
        raise HTTPException(400, str(e)) from e

    if not allowed_hosts:
        raise HTTPException(400, "No in-scope hosts found. Add a target to the project or attach a policy snapshot with allowed_hosts before running recon.")

    if not _host_in_scope(domain, allowed_hosts):
        raise HTTPException(400, f"Domain '{domain}' is outside the project's/policy allowed scope. Allowed host(s): {', '.join(allowed_hosts[:10])}")

    # Enforce policy snapshot (including path/rate/automation rules) against the domain root URL.
    if policy is not None:
        try:
            decision = check_policy_for_url(policy, f"https://{domain}/")
            if not decision.get('allowed', False):
                raise ScopeError('; '.join(decision.get('violations') or ['Policy blocked this domain']))
            enforce_scan_policy(db, f"https://{domain}/", {"policy_snapshot_id": policy.id}, project_id=project.id)
        except ScopeError as e:
            raise HTTPException(400, str(e)) from e

    # Resolve/validate target addresses (SSRF/local-target safety) using existing scope rules.
    # This keeps recon consistent with scan safety. Authorized local labs require explicit opt-in.
    allow_private = any(
        bool(getattr(t, 'allow_out_of_scope', False))
        for t in list(getattr(project, 'targets', []) or [])
        if _host_in_scope((urlparse(normalize_url(t.base_url)).hostname or ''), [domain])
    )
    try:
        resolve_allowed_addresses(f"https://{domain}/", allow_private=allow_private)
    except ScopeError:
        # try http too for local/plain hosts
        try:
            resolve_allowed_addresses(f"http://{domain}/", allow_private=allow_private)
        except ScopeError as e:
            raise HTTPException(400, str(e)) from e

    # Unified scope decision: DB scope_rules (deny-first) AND project/policy anchor.
    # Prevents scope_rules from widening past target/policy scope, and honors deny rules.
    unified_check = build_unified_scope_validator(
        pid, db,
        default_domain=domain,
        allowed_hosts=allowed_hosts,
        check_ips=False,
    )
    if not unified_check(domain):
        raise HTTPException(
            400,
            f"Domain '{domain}' is blocked by this project's scope rules "
            "(explicit deny rule or outside the anchored target/policy scope). "
            "Review scope rules before running recon.",
        )

    # Header safety
    header_name = (body.custom_header_name or '').strip()
    header_value = (body.custom_header_value or '').strip()
    if header_name and not re.match(r'^[A-Za-z0-9_-]{1,64}$', header_name):
        raise HTTPException(400, "custom_header_name must be a simple header token (letters/numbers/_/-)")
    if header_value and len(header_value) > 200:
        raise HTTPException(400, "custom_header_value is too long")
    if header_value and not header_name:
        header_name = 'X-BugBounty'  # Shutterfly VDP requests this header

    return {
        'project': project,
        'project_id': project.id,
        'domain': domain,
        'stages': stages,
        'policy': policy,
        'allow_private': allow_private,
        'allowed_hosts': allowed_hosts,
        'header_name': header_name,
        'header_value': header_value,
    }


def _rate_limit_from_policy(policy) -> float | None:
    if not policy:
        return None
    rpm = int(getattr(policy, 'max_requests_per_minute', 0) or 0)
    if rpm > 0:
        # conservative: convert rpm to rps cap
        return max(0.1, min(30.0, rpm / 60.0))
    return None


@router.post("/projects/{project_id}/run", response_model=ReconRunResponse)
async def run_recon(
    project_id: str,
    body: ReconRunRequest,
    db: Session = Depends(get_db),
):
    """Trigger a VDP-safe recon run (bounded, rate-limited)."""
    ctx = _enforce_recon_request(db, project_id, body)

    key = f"{ctx['project_id']}::{ctx['domain']}"
    with _RUN_LOCK:
        cur = _RUNS.get(key)
        if cur and cur.get('status') in _ACTIVE:
            raise HTTPException(409, f"Recon is already {cur.get('status')} for {ctx['domain']} in this project. Wait for it to finish.")
        _RUNS[key] = {"status": "running", "domain": ctx['domain'], "project_id": ctx['project_id']}

    # Build safe config (do NOT trust raw body.config for limits/headers)
    max_rps = float(body.max_rps)
    pol_rps = _rate_limit_from_policy(ctx['policy'])
    if pol_rps is not None:
        max_rps = min(max_rps, pol_rps)
    max_rps = max(0.1, min(max_rps, 30.0))

    body_cfg = body.config if isinstance(body.config, dict) else {}
    safe_config = {
        "stages": ctx['stages'],
        "timeout_sec": 300,
        "max_hosts": int(body.max_hosts),
        "custom_header_name": ctx['header_name'],
        "custom_header_value": ctx['header_value'],
        "http": {"rate_limit": max(1, int(max_rps)), "threads": min(20, max(1, int(max_rps * 2))), "timeout_sec": 10, "tech_detect": True, "title": True, "status_codes": True, "follow_redirects": True},
        "url": {
            "gau": {"threads": 2, "provider_timeout": 10, "retries": 1},
            "katana": {"rate_limit": max(1, int(max_rps)), "concurrency": min(10, max(1, int(max_rps))), "depth": 2, "js_crawl": False, "timeout": 10},
        },
        "subdomain": (body_cfg.get('subdomain') if isinstance(body_cfg.get('subdomain'), dict) else {}),
        "dns": (body_cfg.get('dns') if isinstance(body_cfg.get('dns'), dict) else {}),
    }

    scope_validator = build_unified_scope_validator(
        ctx['project_id'], db,
        default_domain=ctx['domain'],
        allowed_hosts=ctx['allowed_hosts'],
        check_ips=False,
    )
    try:
        result = run_full_recon(
            project_id=str(ctx['project_id']),
            domain=ctx['domain'],
            db=db,
            scope_validator=scope_validator,
            config=safe_config,
        )
        # annotate safety metadata (non-breaking extra fields)
        result["safety"] = {
            "authorization_confirmed": True,
            "policy_snapshot_id": getattr(ctx['policy'], 'id', None),
            "max_rps": max_rps,
            "max_hosts": int(body.max_hosts),
            "custom_header": ctx['header_name'] or None,
            "mode": "passive+bounded-active (rate-limited probing/crawl). Not a guarantee of coverage.",
        }
        result["status"] = "completed"
        return result
    except ScopeError as e:
        raise HTTPException(400, str(e)) from e
    finally:
        with _RUN_LOCK:
            _RUNS[key] = {"status": "idle", "domain": ctx['domain'], "project_id": ctx['project_id']}


@router.get("/projects/{project_id}/status")
async def recon_status(project_id: str, domain: str = Query(...)):
    try:
        pid = int(str(project_id))
    except Exception:
        raise HTTPException(400, "project_id must be a valid integer project id")
    key = f"{pid}::{domain.strip().lower().rstrip('.')}"
    with _RUN_LOCK:
        return _RUNS.get(key) or {"status": "idle", "domain": domain, "project_id": pid}


@router.get("/projects/{project_id}/subdomains", response_model=list[SubdomainOut])
async def list_subdomains(
    project_id: str,
    in_scope_only: bool = Query(True),
    exclude_wildcards: bool = Query(True),
    min_confidence: float | None = Query(None, ge=0.0, le=1.0),
    limit: int = Query(500, ge=1, le=2000),
    db: Session = Depends(get_db),
):
    svc = ReconSubdomainService(db)
    return svc.list_by_project(
        project_id,
        in_scope_only=in_scope_only,
        exclude_wildcards=exclude_wildcards,
        min_confidence=min_confidence,
        limit=limit,
    )


@router.get("/projects/{project_id}/dns", response_model=list[DnsRecordOut])
async def list_dns(
    project_id: str,
    hostname: str | None = Query(None),
    record_type: str | None = Query(None),
    limit: int = Query(1000, ge=1, le=5000),
    db: Session = Depends(get_db),
):
    svc = ReconDnsService(db)
    return svc.list_records(
        project_id,
        hostname=hostname,
        record_type=record_type,
        limit=limit,
    )


@router.get("/projects/{project_id}/http", response_model=list[HttpServiceOut])
async def list_http(
    project_id: str,
    in_scope_only: bool = Query(True),
    status_min: int | None = Query(None, ge=100, le=599),
    status_max: int | None = Query(None, ge=100, le=599),
    limit: int = Query(500, ge=1, le=2000),
    db: Session = Depends(get_db),
):
    svc = HttpServiceService(db)
    return svc.list_by_project(
        project_id,
        in_scope_only=in_scope_only,
        status_min=status_min,
        status_max=status_max,
        limit=limit,
    )


@router.get("/projects/{project_id}/certificates", response_model=list[CertificateOut])
async def list_certificates(
    project_id: str,
    in_scope_only: bool = Query(True),
    limit: int = Query(500, ge=1, le=2000),
    db: Session = Depends(get_db),
):
    svc = CertificateService(db)
    return svc.list_by_project(
        project_id,
        in_scope_only=in_scope_only,
        limit=limit,
    )


@router.get("/projects/{project_id}/endpoints", response_model=list[EndpointOut])
async def list_endpoints(
    project_id: str,
    hostname: str | None = Query(None),
    in_scope_only: bool = Query(True),
    limit: int = Query(1000, ge=1, le=5000),
    db: Session = Depends(get_db),
):
    svc = ReconEndpointService(db)
    return svc.list_by_project(
        project_id,
        hostname=hostname,
        in_scope_only=in_scope_only,
        limit=limit,
    )


@router.get("/projects/{project_id}/executions", response_model=list[ToolExecutionOut])
async def list_executions(
    project_id: str,
    limit: int = Query(200, ge=1, le=1000),
    db: Session = Depends(get_db),
):
    from app.models.tool_execution import ReconToolExecution
    rows = (
        db.query(ReconToolExecution)
        .filter_by(project_id=project_id)
        .order_by(ReconToolExecution.started_at.desc())
        .limit(limit)
        .all()
    )
    return [
        {
            "id": r.id,
            "module": r.module,
            "tool_name": r.tool_name,
            "success": r.success,
            "result_count": r.result_count,
            "duration_ms": r.duration_ms,
            "error": r.error,
            "finished_at": r.finished_at.isoformat() if r.finished_at else None,
        }
        for r in rows
    ]


@router.get("/projects/{project_id}/changes")
async def list_recon_changes(
    project_id: str,
    unseen_only: bool = Query(False),
    limit: int = Query(200, ge=1, le=1000),
    db: Session = Depends(get_db),
):
    svc = ReconChangeService(db)
    return {"items": svc.list_changes(project_id, unseen_only=unseen_only, limit=limit), "summary": svc.summary(project_id)}


@router.get("/projects/{project_id}/changes/summary")
async def recon_changes_summary(project_id: str, db: Session = Depends(get_db)):
    return ReconChangeService(db).summary(project_id)


@router.post("/projects/{project_id}/changes/mark-seen")
async def mark_recon_changes_seen(
    project_id: str,
    body: dict,
    db: Session = Depends(get_db),
):
    ids = body.get("ids") if isinstance(body, dict) else None
    mark_all = bool(body.get("all")) if isinstance(body, dict) else False
    count = ReconChangeService(db).mark_seen(project_id, change_ids=ids if isinstance(ids, list) else None, mark_all=mark_all)
    return {"marked": count, "summary": ReconChangeService(db).summary(project_id)}
