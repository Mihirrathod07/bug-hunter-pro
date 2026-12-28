"""Phase 6: bounded, read-only GET retest of validated findings after fixes.

Safety invariants:
- One GET request only, no redirects, no auth credentials, no writes.
- Same-origin + configured scope + optional policy snapshot + pinned DNS transport.
- Response capped at 64 KB; all evidence redacted before storage/display/export.
- Conclusion is conservative: only explicit indicator disappearance is 'mitigated';
  everything else remains 'inconclusive' pending manual verification.
"""
import json
import re
from typing import Any, Dict, Optional

import httpx

from app.models.all_models import RetestRun
from app.services.bounty_ops import check_policy_for_url, redact_secrets
from app.services.pinned_http import PinnedHTTPTransport
from app.services.scope import (
    ScopeError,
    is_url_in_scope,
    normalize_url,
    resolve_target_ipv4,
    same_origin,
    validate_target_url,
)

MAX_RETESTS_PER_FINDING = 10
MAX_RESPONSE_BYTES = 65536
_HEADER_MISSING = re.compile(r"Response missing header:\s*([a-zA-Z0-9-]+)", re.IGNORECASE)
_SQL_SIGNATURE = re.compile(r"SQL/error signature '([^']{3,120})'", re.IGNORECASE)


def _scan_scope(finding) -> dict:
    scan = getattr(finding, "scan", None)
    raw = getattr(scan, "config_json", "{}") if scan else "{}"
    try:
        cfg = json.loads(raw or "{}")
    except (TypeError, ValueError):
        cfg = {}
    return cfg.get("scope", {}) if isinstance(cfg, dict) else {}


def run_safe_retest(db, finding, target, policy=None, note: str = "") -> Dict[str, Any]:
    count = db.query(RetestRun).filter(RetestRun.finding_id == finding.id).count()
    if count >= MAX_RETESTS_PER_FINDING:
        raise ScopeError(f"Finding #{finding.id} has reached the {MAX_RETESTS_PER_FINDING}-retest limit")

    url = normalize_url(finding.affected_url or target.base_url)
    _, pinned_ip = resolve_target_ipv4(target.base_url, allow_private=target.allow_out_of_scope)
    validate_target_url(url, allow_private=target.allow_out_of_scope)
    if not same_origin(target.base_url, url):
        raise ScopeError("Retest URL must be on the exact same origin as the target")
    if not is_url_in_scope(url, target.base_url, _scan_scope(finding)):
        raise ScopeError("Retest URL is outside the scan's configured include/exclude scope")
    if policy is not None:
        check = check_policy_for_url(policy, url)
        if not check["allowed"]:
            raise ScopeError("Retest blocked by policy snapshot: " + "; ".join(check["violations"]))

    transport = PinnedHTTPTransport(target.base_url, pinned_ip)
    current_evidence = ""
    status_code: Optional[int] = None
    headers: Dict[str, str] = {}
    conclusion = "inconclusive"
    try:
        with httpx.Client(transport=transport, follow_redirects=False, timeout=6.0, trust_env=False) as client:
            with client.stream("GET", url) as resp:
                status_code = resp.status_code
                headers = {k.lower(): v for k, v in resp.headers.items()}
                chunks = []
                total = 0
                for chunk in resp.iter_bytes():
                    remaining = MAX_RESPONSE_BYTES - total
                    if remaining <= 0:
                        break
                    chunks.append(chunk[:remaining])
                    total += len(chunk[:remaining])
                body = b"".join(chunks).decode("utf-8", errors="replace")
                content_type = resp.headers.get("content-type", "")
                current_evidence = (
                    f"HTTP {resp.status_code} | Content-Type: {content_type[:100]} | "
                    f"body[0:{len(body)}]: {body[:4000]}"
                )
    except (httpx.HTTPError, OSError) as exc:
        current_evidence = f"Retest GET failed safely: {type(exc).__name__}"
        result_note = "Could not complete bounded GET retest; manual verification required."
    else:
        indicator_matched = False
        conclusion = "inconclusive"
        result_note = "No deterministic indicator; manual verification required."

        missing_header = _HEADER_MISSING.search(finding.evidence or "")
        if missing_header:
            header_name = missing_header.group(1).lower()
            if header_name in headers:
                conclusion = "mitigated"
                result_note = f"Header '{header_name}' is now present in the response."
            else:
                conclusion = "still_present"
                result_note = f"Header '{header_name}' is still missing from the response."
            indicator_matched = True
        else:
            payload = (finding.payload or "").strip()
            sql_sig = _SQL_SIGNATURE.search(finding.evidence or "")
            marker = payload[:120] if len(payload) >= 4 else (sql_sig.group(1) if sql_sig else "")
            if marker and marker.lower() in body.lower():
                conclusion = "still_present"
                indicator_matched = True
                result_note = "Original marker/signature was still observed in the response body."
            elif status_code in (404, 410):
                conclusion = "mitigated"
                indicator_matched = True
                result_note = f"Endpoint now returns HTTP {status_code}; confirm with manual check."
            elif marker:
                conclusion = "mitigated"
                indicator_matched = True
                result_note = (
                    "Original marker/signature was not observed in this bounded GET response; "
                    "confirm mitigation manually for non-GET or context-dependent issues."
                )
        if status_code is not None and current_evidence:
            current_evidence = current_evidence[:6000]

    original_evidence, _ = redact_secrets(finding.evidence or "")
    current_evidence, _ = redact_secrets(current_evidence)
    result_note, _ = redact_secrets(result_note)
    if note:
        clean_note, _ = redact_secrets(note)
        result_note = (result_note + " | " + clean_note)[:2000]

    return {
        "status": conclusion,
        "http_status": status_code,
        "original_evidence": original_evidence[:4000],
        "current_evidence": current_evidence[:6000],
        "indicator_matched": indicator_matched,
        "note": result_note,
    }
