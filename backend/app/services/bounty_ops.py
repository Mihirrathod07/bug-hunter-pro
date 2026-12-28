"""Phase 6: bounty-ops policy snapshots, report quality gate and secret redaction.

Policy snapshots are versioned, immutable records of a program's rules of engagement.
They are enforcement inputs (never legal authorization themselves) and are attached
explicitly to scans or report items. Raw credentials/tokens are redacted before any
bounty-ops text is displayed or exported.
"""
import json
import re
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import unquote, urlparse

from app.models.all_models import Finding, PolicySnapshot, ReportItem
from app.services.scope import ScopeError, normalize_url

CLASSIFICATIONS = {
    "candidate",
    "validated",
    "ready",
    "submitted",
    "accepted",
    "rejected",
    "duplicate",
    "informative",
    "not_applicable",
    "fixed",
}
REPORTABLE_CLASSIFICATIONS = {"ready", "submitted", "accepted"}
RETEST_STATUSES = {"not_retested", "retest_requested", "still_present", "mitigated", "inconclusive"}

_HOST_PATTERN = re.compile(r"^[a-zA-Z0-9*\-._:\[\]]{1,253}$")
_SECRET_PATTERNS = (
    (
        re.compile(r"(?i)(authorization\s*:\s*bearer\s+)[A-Za-z0-9._~+/=-]{8,}"),
        r"\1[REDACTED]",
        "Authorization Bearer token",
    ),
    (
        re.compile(r"(?i)\b(bearer\s+)[A-Za-z0-9._~+/=-]{12,}"),
        r"\1[REDACTED]",
        "Bearer token",
    ),
    (
        re.compile(r"(?i)\b(cookie|set-cookie)\s*[:=]\s*[^\r\n;]{6,}"),
        r"\1=[REDACTED]",
        "Cookie/Set-Cookie value",
    ),
    (
        re.compile(
            r"(?i)\b(authorization|x-api-key|api[_-]?key|access[_-]?token|refresh[_-]?token|"
            r"client[_-]?secret|password|passwd|secret)\s*[:=]\s*[\"']?[^\s\"';,&<>]{6,}"
        ),
        r"\1=[REDACTED]",
        "Credential/API key/password",
    ),
    (
        re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b"),
        "[REDACTED-JWT]",
        "JWT",
    ),
    (
        re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----"),
        "[REDACTED-PRIVATE-KEY]",
        "Private key block",
    ),
    (
        re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
        "[REDACTED-AWS-KEY]",
        "AWS access key",
    ),
)


def redact_secrets(text: Any) -> Tuple[str, List[str]]:
    """Redact raw secret material and report which secret types were seen."""
    if text is None:
        return "", []
    value = str(text)
    found: List[str] = []
    for pattern, replacement, label in _SECRET_PATTERNS:
        if pattern.search(value):
            if label not in found:
                found.append(label)
            value = pattern.sub(replacement, value)
    return value[:20000], found


def _load_json_list(raw: Any) -> List[str]:
    try:
        parsed = json.loads(raw or "[]")
    except (TypeError, ValueError):
        return []
    return [str(x) for x in parsed] if isinstance(parsed, list) else []


def _load_json_dict(raw: Any) -> Dict[str, Any]:
    try:
        parsed = json.loads(raw or "{}")
    except (TypeError, ValueError):
        return {}
    return parsed if isinstance(parsed, dict) else {}


def normalize_host_pattern(value: Any) -> str:
    if not isinstance(value, str):
        raise ScopeError("Policy allowed_hosts must contain host strings")
    raw = value.strip()
    if "://" in raw or "/" in raw or "@" in raw:
        raise ScopeError(
            f"Policy allowed_hosts entry '{raw[:80]}' must be a bare hostname "
            "(e.g. example.com or *.example.com), not a URL"
        )
    host = raw.lower().rstrip(".")
    if not host or not _HOST_PATTERN.match(host):
        raise ScopeError(f"Invalid policy hostname pattern: '{raw[:80]}'")
    if host.count("*") > 1 or ("*" in host and not host.startswith("*.")):
        raise ScopeError("Wildcard host patterns must look like *.example.com")
    if host.startswith("*.") and len(host) <= 3:
        raise ScopeError("Wildcard host patterns need a domain after '*.'")
    return host


def normalize_policy_paths(paths: Any, key: str) -> List[str]:
    if paths is None:
        return []
    if not isinstance(paths, list):
        raise ScopeError(f"Policy {key} must be a list of absolute paths")
    out: List[str] = []
    for value in paths:
        if not isinstance(value, str):
            raise ScopeError(f"Policy {key} must contain only path strings")
        path = value.strip()
        if path.endswith("/*"):
            path = path[:-2] or "/"
        decoded = unquote(path)
        if (
            not path.startswith("/")
            or path.startswith("//")
            or "\\" in decoded
            or "?" in decoded
            or "#" in decoded
            or any(segment in (".", "..") for segment in decoded.split("/"))
        ):
            raise ScopeError(
                f"Invalid policy path in {key}: '{path[:80]}'. "
                "Use absolute paths like /api or /api/* (no full URLs, '..', '?', or '#')."
            )
        normalized = path.rstrip("/") or "/"
        if normalized not in out:
            out.append(normalized)
    return out


def validate_policy_payload(payload: Dict[str, Any], partial: bool = False) -> Dict[str, Any]:
    if not isinstance(payload, dict):
        raise ScopeError("Policy snapshot payload must be an object")
    out: Dict[str, Any] = {}
    if not partial or "name" in payload:
        name = str(payload.get("name") or "").strip()
        if not 2 <= len(name) <= 120:
            raise ScopeError("Policy name must be 2-120 characters")
        out["name"] = name
    if not partial or "version" in payload:
        version = payload.get("version")
        if version is not None:
            if isinstance(version, bool) or not isinstance(version, int) or version < 1 or version > 10000:
                raise ScopeError("Policy version must be a positive integer")
            out["version"] = version
    if "program_url" in payload or not partial:
        url = str(payload.get("program_url") or "").strip()
        if url:
            try:
                parsed = urlparse(normalize_url(url))
            except ScopeError as exc:
                raise ScopeError(f"Invalid program_url: {exc}") from exc
            if parsed.scheme not in ("http", "https"):
                raise ScopeError("program_url must be http or https")
        out["program_url"] = url[:500]
    for key in ("allowed_hosts", "in_scope_paths", "out_of_scope_paths"):
        if key in payload or not partial:
            out[key] = payload.get(key, [])
    if "allowed_hosts" in out:
        hosts = [normalize_host_pattern(h) for h in (out["allowed_hosts"] or [])]
        if not hosts:
            raise ScopeError("Policy snapshot requires at least one allowed_hosts entry")
        out["allowed_hosts_json"] = json.dumps(sorted(set(hosts)))
    if "in_scope_paths" in out:
        out["in_scope_paths_json"] = json.dumps(normalize_policy_paths(out["in_scope_paths"], "in_scope_paths"))
    if "out_of_scope_paths" in out:
        out["out_of_scope_paths_json"] = json.dumps(normalize_policy_paths(out["out_of_scope_paths"], "out_of_scope_paths"))
    for key in ("allowed_hosts", "in_scope_paths", "out_of_scope_paths"):
        out.pop(key, None)
    if "automated_scanning_allowed" in payload or not partial:
        val = payload.get("automated_scanning_allowed", True)
        if not isinstance(val, bool):
            raise ScopeError("automated_scanning_allowed must be a boolean")
        out["automated_scanning_allowed"] = val
    if "max_requests_per_minute" in payload or not partial:
        rpm = payload.get("max_requests_per_minute", 0)
        if isinstance(rpm, bool) or not isinstance(rpm, int) or not 0 <= rpm <= 600:
            raise ScopeError("max_requests_per_minute must be an integer between 0 and 600")
        out["max_requests_per_minute"] = rpm
    for key in ("rules_of_engagement", "evidence_requirements", "notes"):
        if key in payload or not partial:
            out[key] = str(payload.get(key) or "")[:4000]
    return out


def policy_to_out(policy: PolicySnapshot) -> Dict[str, Any]:
    return {
        "id": policy.id,
        "project_id": policy.project_id,
        "name": policy.name,
        "version": policy.version,
        "program_url": policy.program_url,
        "allowed_hosts": _load_json_list(policy.allowed_hosts_json),
        "in_scope_paths": _load_json_list(policy.in_scope_paths_json),
        "out_of_scope_paths": _load_json_list(policy.out_of_scope_paths_json),
        "automated_scanning_allowed": bool(policy.automated_scanning_allowed),
        "max_requests_per_minute": policy.max_requests_per_minute,
        "rules_of_engagement": policy.rules_of_engagement,
        "evidence_requirements": policy.evidence_requirements,
        "notes": policy.notes,
        "created_at": policy.created_at,
    }


def host_matches_pattern(host: str, pattern: str) -> bool:
    host = (host or "").lower().rstrip(".")
    pattern = (pattern or "").lower().rstrip(".")
    if pattern.startswith("*."):
        suffix = pattern[1:]  # ".example.com"
        return host.endswith(suffix) and host != suffix[1:]
    return host == pattern


def check_policy_for_url(policy: PolicySnapshot, url: str) -> Dict[str, Any]:
    """Check a URL against an immutable policy snapshot without making network calls."""
    violations: List[str] = []
    warnings: List[str] = []
    try:
        parsed = urlparse(normalize_url(url))
    except ScopeError as exc:
        return {"allowed": False, "violations": [str(exc)], "warnings": []}
    host = (parsed.hostname or "").lower().rstrip(".")
    hosts = _load_json_list(policy.allowed_hosts_json)
    includes = _load_json_list(policy.in_scope_paths_json)
    excludes = _load_json_list(policy.out_of_scope_paths_json)
    path = parsed.path or "/"

    if not policy.automated_scanning_allowed:
        violations.append(
            f"Policy '{policy.name}' v{policy.version} disallows automated scanning; "
            "manual testing only under this snapshot"
        )
    if not any(host_matches_pattern(host, pattern) for pattern in hosts):
        violations.append(
            f"Host '{host}' is not in allowed_hosts of policy '{policy.name}' v{policy.version} "
            f"({', '.join(hosts)})"
        )

    def _matches(prefix: str) -> bool:
        norm = prefix.rstrip("/") or "/"
        return path == norm or path.startswith(norm.rstrip("/") + "/")

    if includes and not any(_matches(item) for item in includes):
        violations.append(f"Path '{path}' is outside policy in_scope_paths ({', '.join(includes)})")
    if excludes and any(_matches(item) for item in excludes):
        violations.append(f"Path '{path}' matches policy out_of_scope_paths ({', '.join(excludes)})")
    if policy.max_requests_per_minute and policy.max_requests_per_minute < 30:
        warnings.append(
            f"Policy rate limit is {policy.max_requests_per_minute} req/min; "
            "scan throttling is bounded but not a strict program rate-limit enforcer"
        )
    return {"allowed": not violations, "violations": violations, "warnings": warnings}


def enforce_scan_policy(db, base_url: str, config: dict, project_id: Optional[int] = None) -> Optional[PolicySnapshot]:
    """Enforce an explicitly attached policy snapshot at scan launch and execution."""
    pid = config.get("policy_snapshot_id")
    if pid is None:
        return None
    if isinstance(pid, bool) or not isinstance(pid, int) or pid < 1:
        raise ScopeError("policy_snapshot_id must be a positive integer")
    policy = db.get(PolicySnapshot, pid)
    if not policy:
        raise ScopeError(f"Policy snapshot #{pid} was not found")
    if project_id is not None and policy.project_id != project_id:
        raise ScopeError("Policy snapshot must belong to the same project as the scan target")
    result = check_policy_for_url(policy, base_url)
    if not result["allowed"]:
        raise ScopeError("; ".join(result["violations"]))
    config["policy_snapshot_label"] = f"{policy.name} v{policy.version}"
    return policy


def evaluate_quality_gate(
    finding: Finding,
    item: Optional[ReportItem],
    policy: Optional[PolicySnapshot] = None,
) -> Dict[str, Any]:
    """Evaluate reportability of a candidate finding; no gate can assert validity alone."""
    blocking: List[str] = []
    warnings: List[str] = []
    title = ((item.report_title if item and item.report_title else finding.title) or "").strip()
    summary = ((item.report_summary if item and item.report_summary else "") or "").strip()

    if finding.status != "confirmed":
        blocking.append(
            f"Manual validation status must be 'confirmed' (currently '{finding.status}'); "
            "confirm the finding before preparing a report"
        )
    if len(title) < 10:
        blocking.append("Report title must be at least 10 characters")
    if len(summary) < 40:
        blocking.append("Report summary must be at least 40 characters with impact and steps")
    if len((finding.impact or "").strip()) < 15:
        blocking.append("Finding impact needs a clear manual/business-impact description")
    if len((finding.remediation or "").strip()) < 15:
        blocking.append("Finding remediation needs actionable guidance")
    evidence_blob = "\n".join(
        str(x or "") for x in (
            finding.evidence,
            finding.request_evidence,
            finding.response_evidence,
            finding.reproduction,
        )
    )
    if not evidence_blob.strip():
        blocking.append("At least one evidence, request/response, or reproduction field is required")

    combined = "\n".join(
        str(x or "") for x in (
            title,
            summary,
            item.submission_notes if item else "",
            item.bounty_reference if item else "",
            evidence_blob,
        )
    )
    _, secret_types = redact_secrets(combined)
    if secret_types:
        blocking.append(
            "Raw secret material detected (" + ", ".join(secret_types) + "); "
            "redact tokens/cookies/credentials before submitting"
        )

    if policy is None:
        warnings.append("No policy snapshot linked; confirm program scope and rules manually before reporting")
    else:
        check = check_policy_for_url(policy, finding.affected_url or "")
        blocking.extend(check["violations"])
        warnings.extend(check["warnings"])
        req_text = (policy.evidence_requirements or "").strip()
        if req_text:
            warnings.append("Program evidence requirements: " + req_text[:300])

    if (finding.confidence or "").lower() == "low":
        warnings.append("Automated confidence is low; independently reproduce before submitting")
    return {"pass": not blocking, "blocking": blocking, "warnings": warnings}


def report_item_to_out(item: Optional[ReportItem], finding: Finding) -> Dict[str, Any]:
    gate = _load_json_dict(item.quality_gate_issues_json) if item else {}
    base = {
        "id": item.id if item else None,
        "finding_id": finding.id,
        "project_id": item.project_id if item else 0,
        "policy_snapshot_id": item.policy_snapshot_id if item else None,
        "classification": item.classification if item else "candidate",
        "report_title": item.report_title if item else "",
        "report_summary": item.report_summary if item else "",
        "bounty_reference": item.bounty_reference if item else "",
        "submission_notes": item.submission_notes if item else "",
        "quality_gate_pass": bool(item.quality_gate_pass) if item else False,
        "quality_gate_issues": gate.get("blocking", []),
        "quality_gate_warnings": gate.get("warnings", []),
        "retest_status": item.retest_status if item else "not_retested",
        "retest_note": item.retest_note if item else "",
        "created_at": item.created_at if item else None,
        "updated_at": item.updated_at if item else None,
    }
    return base
