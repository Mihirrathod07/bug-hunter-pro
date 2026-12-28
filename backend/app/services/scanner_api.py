"""API VAPT entry point (Phase 2 deep engine)."""
from typing import Any, Dict, Optional

from app.services.api_deep import run_api_deep
from app.services.scope import ScopeError


def _issue(title, category, severity, cvss, affected_url="", parameter="", payload="", evidence="", impact="", remediation="", confidence="medium"):
    return {
        "title": title, "category": category, "severity": severity, "cvss": cvss,
        "affected_url": affected_url, "parameter": parameter, "payload": payload,
        "evidence": evidence, "impact": impact, "remediation": remediation, "confidence": confidence,
    }


def run_api_scan(base_url: str, config: Optional[dict] = None, progress_cb=None) -> Dict[str, Any]:
    config = config or {}
    if not config.get("pinned_ip"):
        raise ScopeError("Validated target IP pin is missing")
    try:
        return run_api_deep(base_url, config=config, progress_cb=progress_cb)
    except ValueError as e:
        raise ScopeError(str(e)) from e
