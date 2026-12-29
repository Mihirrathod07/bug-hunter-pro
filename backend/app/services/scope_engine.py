"""Scope engine — load DB rules → ScopeValidator callable.

Public API:
  load_scope_rules(project_id, db) → list[PolicyScopeRule]
  build_scope_validator(project_id, db, default_domain=None) → ScopeValidator
  scope_check_function(project_id, db, default_domain=None, check_ips=False)
      → callable(hostname) → bool

Fallback: if no rules in DB and default_domain given, use default
  rules = [exact(default_domain, allow), wildcard(*.default_domain, allow)]

H1-grade enforcement:
  - Explicit deny rules take priority
  - Default deny
  - Optional IP guard (blocks private/metadata)
"""
from typing import Any, Callable
from sqlalchemy.orm import Session

from app.models.scope_rule import ScopeRule as ScopeRuleORM
from app.policies.scope_validator import ScopeValidator, ScopeRule as PolicyScopeRule
from app.policies.target_resolver import resolve_and_validate, BlockedIPError


def normalize_scope_project_id(project_id: str | int) -> str:
    """Store/query scope rules by canonical project id string ("1", not "1.0")."""
    raw = str(project_id).strip()
    if raw == "":
        return ""
    try:
        return str(int(raw))
    except (TypeError, ValueError):
        return raw


def _candidate_project_ids(project_id: str | int) -> list[str]:
    pid = normalize_scope_project_id(project_id)
    raw = str(project_id).strip()
    out: list[str] = []
    for v in (pid, raw):
        if v and v not in out:
            out.append(v)
    return out


def load_scope_rules(project_id: str, db: Session) -> list[PolicyScopeRule]:
    """Load scope rules for a project from DB."""
    if not project_id:
        return []
    candidates = _candidate_project_ids(project_id)
    rows = (
        db.query(ScopeRuleORM)
        .filter(ScopeRuleORM.project_id.in_(candidates))
        .all()
    )
    return [
        PolicyScopeRule(
            rule_type=r.rule_type,
            pattern=r.pattern,
            action=r.action,
            priority=r.priority or 100,
            notes=r.notes or "",
        )
        for r in rows
    ]


def build_scope_validator(
    project_id: str,
    db: Session,
    *,
    default_domain: str | None = None,
) -> ScopeValidator:
    """Build ScopeValidator for a project.

    If no rules in DB and default_domain given → fallback rules
    (domain + subdomains, same as legacy behavior).
    """
    rules = load_scope_rules(project_id, db)

    if not rules and default_domain:
        d = (default_domain or "").strip().lower().rstrip(".")
        if d:
            rules = [
                PolicyScopeRule("exact", d, "allow"),
                PolicyScopeRule("wildcard", f"*.{d}", "allow"),
            ]

    return ScopeValidator(rules)


def host_matches_anchor(host: str, allowed_hosts: list[str] | tuple[str, ...]) -> bool:
    """Check a hostname against project/policy anchor hosts (exact or *.suffix)."""
    from app.policies.scope_validator import normalize_hostname

    h = normalize_hostname(host)
    if not h:
        return False
    for raw in allowed_hosts or []:
        a = normalize_hostname(str(raw))
        if a.startswith("*."):
            a = a[2:]
        if not a:
            continue
        if h == a or h.endswith("." + a):
            return True
    return False


def project_anchor_hosts(project: Any, policy: Any | None, db: Session) -> list[str]:
    """Return the authoritative host anchor for a project (+ optional policy).

    Policy snapshots narrow the anchor to their allowed_hosts. Without one,
    the project's targets define the anchor. Never returns local/private hosts
    as an anchor unless the target explicitly opted in via allow_out_of_scope.
    """
    from urllib.parse import urlparse
    from app.services.scope import normalize_url

    if policy is not None:
        from app.services.bounty_ops import _load_json_list
        hosts = _load_json_list(getattr(policy, "allowed_hosts_json", "[]"))
        return [str(h).lower().lstrip("*.").rstrip(".") for h in hosts if str(h).strip()]

    out: list[str] = []
    for t in list(getattr(project, "targets", []) or []):
        try:
            u = normalize_url(t.base_url)
        except Exception:
            continue
        host = (urlparse(u).hostname or "").lower().rstrip(".")
        if not host:
            continue
        if not bool(getattr(t, "allow_out_of_scope", False)):
            try:
                import ipaddress
                ip = ipaddress.ip_address(host)
                if not ip.is_global:
                    continue
            except ValueError:
                pass
        if host not in out:
            out.append(host)
    return out


def build_unified_scope_validator(
    project_id: str,
    db: Session,
    *,
    default_domain: str | None = None,
    allowed_hosts: list[str] | None = None,
    check_ips: bool = False,
) -> Callable[[str], bool]:
    """Single authoritative scope check for recon.

    Intersection (AND) of:
      1. Project DB scope_rules (deny-first, default-deny; fallback = domain + subdomains)
      2. Project/policy anchor hosts (targets or policy allowed_hosts)
      3. Optional DNS IP guard (public IP only)

    A deny rule in DB scope_rules always wins, even for the seed domain.
    Rules can never widen access beyond the project's target/policy anchor.
    """
    db_validator = build_scope_validator(project_id, db, default_domain=default_domain)

    def check(hostname: str) -> bool:
        h = normalize_hostname(hostname)
        if not h or not db_validator.is_in_scope(h):
            return False
        if allowed_hosts is not None and not host_matches_anchor(h, allowed_hosts):
            return False
        if check_ips:
            try:
                resolve_and_validate(h)
            except BlockedIPError:
                return False
        return True

    return check


def scope_check_function(
    project_id: str,
    db: Session,
    *,
    default_domain: str | None = None,
    check_ips: bool = False,
) -> Callable[[str], bool]:
    """Return scope_validator callable for recon modules.

    Args:
        project_id: project id (integer stored as string)
        db: SQLAlchemy session
        default_domain: fallback domain if no DB rules
        check_ips: if True, also verify hostname resolves to public IP

    Returns:
        callable(hostname) -> bool
    """
    return build_unified_scope_validator(
        project_id, db,
        default_domain=default_domain,
        allowed_hosts=None,
        check_ips=check_ips,
    )


def seed_default_rules(project_id: str, domain: str, db: Session) -> int:
    """Seed default allow rules for a project (domain + subdomains).

    Returns count of rules added.
    """
    d = (domain or "").strip().lower().rstrip(".")
    if not d:
        return 0
    pid = normalize_scope_project_id(project_id)
    candidates = _candidate_project_ids(project_id)
    existing = (
        db.query(ScopeRuleORM)
        .filter(ScopeRuleORM.project_id.in_(candidates))
        .count()
    )
    if existing > 0:
        return 0  # don't seed if rules exist

    db.add(ScopeRuleORM(
        project_id=pid,
        rule_type="exact",
        pattern=d,
        action="allow",
        priority=100,
        notes="auto-seeded default",
    ))
    db.add(ScopeRuleORM(
        project_id=pid,
        rule_type="wildcard",
        pattern=f"*.{d}",
        action="allow",
        priority=100,
        notes="auto-seeded default",
    ))
    db.commit()
    return 2
