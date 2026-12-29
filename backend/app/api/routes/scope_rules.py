"""Scope rules API — manage per-project scope rules with unified safety guards.

Endpoints under /recon/v2/projects/{project_id}/scope/:
  - POST   /rules           → add a rule
  - GET    /rules           → list rules
  - DELETE /rules/{rule_id} → delete rule
  - POST   /seed            → seed default rules (domain + subdomains)

Guards (unified with recon_orchestrator.py):
  - project must exist (404 otherwise)
  - optional policy_snapshot_id must belong to the project
  - mutating requests require explicit authorization_confirmed (self-declared)
  - allow rules cannot widen past the project's target/policy host anchor
  - deny rules are always accepted (they only narrow scope)
"""
from __future__ import annotations

import ipaddress
import re

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy.orm import Session

from app.api.schemas.scope_schemas import (
    ScopeRuleCreate, ScopeRuleOut, ScopeSeedRequest,
)
from app.core.database import get_db
from app.models.all_models import PolicySnapshot, Project
from app.models.scope_rule import ScopeRule as ScopeRuleORM
from app.services.scope_engine import (
    _candidate_project_ids,
    host_matches_anchor,
    normalize_scope_project_id,
    project_anchor_hosts,
    seed_default_rules,
)

router = APIRouter(prefix="/recon/v2", tags=["recon-scope"])


def _require_project(project_id: str, db: Session) -> Project:
    try:
        pid = int(str(project_id))
    except (TypeError, ValueError):
        raise HTTPException(400, "project_id must be a valid integer project id")
    project = db.get(Project, pid)
    if not project:
        raise HTTPException(404, "Project not found")
    return project


def _require_authorization(confirmed: bool) -> None:
    if not confirmed:
        raise HTTPException(
            400,
            "Explicit authorization_confirmed is required to change scope rules. "
            "Confirm you own the target or have written program/VDP permission.",
        )


def _anchor_for(project: Project, db: Session, policy_snapshot_id: int | None) -> list[str]:
    policy = None
    if policy_snapshot_id is not None:
        if policy_snapshot_id < 1:
            raise HTTPException(400, "policy_snapshot_id must be a positive integer")
        policy = db.get(PolicySnapshot, policy_snapshot_id)
        if not policy:
            raise HTTPException(404, "Policy snapshot not found")
        if policy.project_id != project.id:
            raise HTTPException(400, "Policy snapshot must belong to the selected project")
    return project_anchor_hosts(project, policy, db)


def _assert_allow_rule_within_anchor(
    rule_type: str,
    pattern: str,
    allowed_hosts: list[str],
) -> None:
    """Prevent an allow rule from widening scope beyond project/policy anchors."""
    if not allowed_hosts:
        raise HTTPException(
            400,
            "No anchored project targets or policy allowed_hosts found. "
            "Add a target or attach a policy snapshot before creating allow rules.",
        )

    p = (pattern or "").strip().lower().rstrip(".")
    if rule_type == "exact":
        if not host_matches_anchor(p, allowed_hosts):
            raise HTTPException(400, f"Allow rule '{p}' is outside the project's target/policy scope")
        return

    if rule_type == "wildcard":
        base = p[2:] if p.startswith("*.") else ""
        if not base or not host_matches_anchor(base, allowed_hosts):
            raise HTTPException(400, f"Allow rule '{p}' is outside the project's target/policy scope")
        return

    if rule_type == "cidr":
        try:
            net = ipaddress.ip_network(p, strict=False)
        except ValueError:
            raise HTTPException(400, f"Invalid CIDR: {p}")
        if not net.is_global:
            raise HTTPException(400, "CIDR allow rules must cover public/global IP ranges only")
        if not any(_ip_in_hosts(ip, allowed_hosts) for ip in net.hosts()):
            raise HTTPException(400, f"CIDR allow rule '{p}' does not overlap anchored project hosts")
        return

    if rule_type == "regex":
        if p in (".*", ".+", "^.*$", "^.+$"):
            raise HTTPException(400, "Overly broad regex allow rule is not permitted")
        try:
            compiled = re.compile(p)
        except re.error as exc:
            raise HTTPException(400, f"Invalid regex: {exc}")
        if not any(compiled.search(a) for a in allowed_hosts):
            raise HTTPException(400, f"Regex allow rule '{p}' does not match any anchored project host")
        return

    raise HTTPException(400, f"Unknown rule_type: {rule_type}")


def _ip_in_hosts(ip: ipaddress.IPv4Address | ipaddress.IPv6Address, allowed_hosts: list[str]) -> bool:
    for host in allowed_hosts:
        try:
            if ipaddress.ip_address(host) == ip:
                return True
        except ValueError:
            continue
    return False


def _rule_to_out(rule: ScopeRuleORM) -> dict:
    return {
        "id": rule.id,
        "project_id": rule.project_id,
        "rule_type": rule.rule_type,
        "pattern": rule.pattern,
        "action": rule.action,
        "priority": rule.priority,
        "notes": rule.notes or "",
        "created_at": rule.created_at.isoformat() if rule.created_at else None,
    }


@router.post("/projects/{project_id}/scope/rules",
             response_model=ScopeRuleOut)
async def add_scope_rule(
    project_id: str,
    body: ScopeRuleCreate,
    db: Session = Depends(get_db),
):
    """Add a scope rule to a project (guarded)."""
    project = _require_project(project_id, db)
    _require_authorization(body.authorization_confirmed)

    err = _validate_pattern(body.rule_type, body.pattern)
    if err:
        raise HTTPException(400, err)

    pattern = body.pattern.strip()
    allowed_hosts = _anchor_for(project, db, body.policy_snapshot_id)
    if body.action == "allow":
        _assert_allow_rule_within_anchor(body.rule_type, pattern, allowed_hosts)

    pid = normalize_scope_project_id(project.id)
    rule = ScopeRuleORM(
        project_id=pid,
        rule_type=body.rule_type,
        pattern=pattern,
        action=body.action,
        priority=body.priority,
        notes=body.notes or "",
    )
    db.add(rule)
    db.commit()
    db.refresh(rule)
    return _rule_to_out(rule)


@router.get("/projects/{project_id}/scope/rules",
            response_model=list[ScopeRuleOut])
async def list_scope_rules(
    project_id: str,
    action: str | None = Query(None, pattern="^(allow|deny)$"),
    rule_type: str | None = Query(None),
    db: Session = Depends(get_db),
):
    """List scope rules for a project (project must exist)."""
    project = _require_project(project_id, db)
    candidates = _candidate_project_ids(project.id)
    q = db.query(ScopeRuleORM).filter(ScopeRuleORM.project_id.in_(candidates))
    if action:
        q = q.filter(ScopeRuleORM.action == action)
    if rule_type:
        q = q.filter(ScopeRuleORM.rule_type == rule_type)
    rows = q.order_by(ScopeRuleORM.priority.asc(),
                      ScopeRuleORM.created_at.asc()).all()
    return [_rule_to_out(r) for r in rows]


@router.delete("/projects/{project_id}/scope/rules/{rule_id}")
async def delete_scope_rule(
    project_id: str,
    rule_id: str,
    authorization_confirmed: bool = Query(False),
    db: Session = Depends(get_db),
):
    """Delete a scope rule (guarded)."""
    project = _require_project(project_id, db)
    _require_authorization(authorization_confirmed)

    rule = (
        db.query(ScopeRuleORM)
        .filter(
            ScopeRuleORM.id == rule_id,
            ScopeRuleORM.project_id.in_(_candidate_project_ids(project.id)),
        )
        .first()
    )
    if not rule:
        raise HTTPException(404, "rule not found")

    db.delete(rule)
    db.commit()
    return {"deleted": True, "id": rule_id}


@router.post("/projects/{project_id}/scope/seed")
async def seed_scope_rules(
    project_id: str,
    body: ScopeSeedRequest,
    db: Session = Depends(get_db),
):
    """Seed default rules (domain + *.domain allow rules), guarded.

    No-op if project already has rules.
    """
    project = _require_project(project_id, db)
    _require_authorization(body.authorization_confirmed)

    err = _validate_pattern("exact", body.domain)
    if err:
        raise HTTPException(400, err)
    domain = body.domain.strip().lower().rstrip(".")
    allowed_hosts = _anchor_for(project, db, body.policy_snapshot_id)
    if not host_matches_anchor(domain, allowed_hosts):
        raise HTTPException(400, f"Seed domain '{domain}' is outside the project's target/policy scope")

    count = seed_default_rules(str(project.id), domain, db)
    return {
        "project_id": str(project.id),
        "domain": domain,
        "rules_added": count,
        "message": f"added {count} default rule(s)" if count > 0
                   else "rules already exist — no change",
    }


def _validate_pattern(rule_type: str, pattern: str) -> str | None:
    """Validate pattern based on rule_type. Return error string or None."""
    p = (pattern or "").strip()
    if not p:
        return "pattern is empty"

    if rule_type == "wildcard":
        if not p.startswith("*."):
            return "wildcard pattern must start with '*.'"
        if len(p) < 4:
            return "wildcard pattern too short"
        return None

    if rule_type == "cidr":
        try:
            ipaddress.ip_network(p, strict=False)
        except ValueError:
            return f"invalid CIDR: {p}"
        return None

    if rule_type == "regex":
        try:
            re.compile(p)
        except re.error as e:
            return f"invalid regex: {e}"
        return None

    if rule_type == "exact":
        if "://" in p or "/" in p:
            return "exact pattern must be a hostname (no scheme/path)"
        return None

    return f"unknown rule_type: {rule_type}"
