"""Coverage reporting for executed scan phases and remaining manual work.

Coverage is reported as executed capability, never as a security guarantee.
"""
import re
from typing import Any, Dict, List


CAPABILITY_MATRIX: List[Dict[str, str]] = [
    {"id": "W0", "area": "Scope, DNS pinning & crawl", "status": "implemented", "limitations": "Same-origin links/forms/inline JS; referenced script assets inventoried only"},
    {"id": "W1", "area": "Headers, cookies, CORS, exposed files", "status": "implemented", "limitations": "SPA/catch-all false-positive filter applied; no full TLS protocol/cipher audit"},
    {"id": "W2", "area": "Injection (XSS/SQLi/SSTI/CRLF/DOM)", "status": "implemented", "limitations": "Heuristic payloads/no browser JS execution; blind and second-order injection need manual testing"},
    {"id": "W3", "area": "Auth, session, JWT & access control", "status": "implemented", "limitations": "Passive review plus heuristic authz probes; browser-driven and multi-step flows still need manual confirmation"},
    {"id": "W4", "area": "SSRF, traversal, upload, CSRF, business logic", "status": "implemented", "limitations": "Safe same-origin indicators and benign POST probe only; no destructive exploitation"},
    {"id": "W5", "area": "Coverage matrix, validation & PDF evidence", "status": "implemented", "limitations": "Findings remain candidates until manually validated; bounded retest is provided by Phase 6"},
    {"id": "W6", "area": "Advanced bug classes (Host/cache, prototype pollution, CSV/SSI, JSONP/XSSI, GraphQL, OAuth)", "status": "implemented", "limitations": "Safe GET-only benign canaries and passive indicators; no gadgets, cache poisoning of real users, MFA/OAuth token flows, request smuggling, or browser JS execution"},
    {"id": "AUTH", "area": "Auth profiles, role matrix & authenticated crawl", "status": "implemented", "limitations": "Bounded same-origin GET crawl + role differential with manual/form login; no MFA/OAuth flows, browser JS execution, or write-method exploitation"},
    {"id": "API", "area": "API deep testing (OWASP API Top 10)", "status": "implemented", "limitations": "Safe GET/OPTIONS checks with OpenAPI discovery and auth-profile differential; GraphQL depth and write-method fuzzing need manual testing"},
    {"id": "NET", "area": "Network deep testing", "status": "implemented", "limitations": "Passive banners, read-only HTTP HEAD, TLS cert/protocol/cipher audit on explicitly selected ports; no active service exploitation or authenticated checks"},
    {"id": "BOUNTY", "area": "Bounty-ops policy snapshots, classification, quality gate, bounded retest & report pack", "status": "implemented", "limitations": "Policy snapshots are records/enforcement inputs, not legal authorization; retest is one bounded same-origin GET with conservative conclusions; manual proof and submission remain human tasks"},
]


def _log_value(logs: List[str], prefix: str, key: str) -> int:
    match = next((m for m in logs if m.startswith(prefix)), None)
    if not match:
        return 0
    found = re.search(rf"\b{re.escape(key)}=(\d+)", match)
    return int(found.group(1)) if found else 0


def build_scan_coverage(scan: Dict[str, Any], logs: List[Dict[str, Any]], findings: List[Dict[str, Any]]) -> Dict[str, Any]:
    messages = [l.get("message", "") for l in logs]
    scan_type = (scan.get("scan_type") or "web").lower()

    phase_stats = [
        {
            "phase": "W0/W1",
            "name": "Surface discovery & baseline checks",
            "executed": any("common sensitive paths" in m for m in messages) or scan_type != "web",
            "probes": 0,
            "notes": next((m for m in messages if "SPA/catch-all" in m), ""),
        },
        {
            "phase": "W2",
            "name": "Deep injection",
            "executed": any(m.startswith("W2:") or m.startswith("W2 complete") for m in messages),
            "probes": _log_value(messages, "W2 complete", "requests"),
            "notes": next((m for m in messages if m.startswith("W2 complete")), "W2: deep XSS/SSTI/SQLi and DOM/header review executed"),
        },
        {
            "phase": "W3",
            "name": "Auth, session, JWT & access control",
            "executed": any(m.startswith("W3 auth/session/IDOR:") for m in messages),
            "probes": _log_value(messages, "W3 auth/session/IDOR:", "requests"),
            "notes": next((m for m in messages if m.startswith("W3 auth/session/IDOR:")), ""),
        },
        {
            "phase": "W4",
            "name": "SSRF, traversal, upload, CSRF, business logic",
            "executed": any(m.startswith("W4 SSRF/upload/traversal/CSRF/biz:") for m in messages),
            "probes": _log_value(messages, "W4 SSRF/upload/traversal/CSRF/biz:", "requests"),
            "notes": next((m for m in messages if m.startswith("W4 SSRF/upload/traversal/CSRF/biz:")), ""),
        },
        {
            "phase": "AUTH",
            "name": "Auth profiles, authenticated crawl & role matrix",
            "executed": any(m.startswith("Auth phase (Phase 4):") for m in messages),
            "probes": _log_value(messages, "Auth phase (Phase 4):", "requests"),
            "notes": next((m for m in messages if m.startswith("Auth phase (Phase 4):")), "Not executed: select one or more auth profiles at scan launch"),
        },
        {
            "phase": "W6",
            "name": "Advanced bug classes (Host/cache, prototype pollution, CSV/SSI, JSONP/XSSI, GraphQL, OAuth)",
            "executed": any(m.startswith("W6 advanced classes:") for m in messages),
            "probes": _log_value(messages, "W6 advanced classes:", "requests"),
            "notes": next((m for m in messages if m.startswith("W6 advanced classes:")), "Not executed: W6 advanced checks were disabled or the scan was not a web scan"),
        },
        {
            "phase": "API",
            "name": "API deep (OpenAPI discovery, BOLA, auth, CORS, limits, injection, SSRF)",
            "executed": any(m.startswith("API deep:") for m in messages),
            "probes": _log_value(messages, "API deep:", "requests"),
            "notes": next((m for m in messages if m.startswith("API deep:")), ""),
        },
        {
            "phase": "NET",
            "name": "Network deep (passive banners, HTTP HEAD, TLS cert/protocol/cipher audit)",
            "executed": any(m.startswith("Network deep:") for m in messages),
            "probes": _log_value(messages, "Network deep:", "probes"),
            "notes": next((m for m in messages if m.startswith("Network deep:")), ""),
        },
    ]

    statuses = {"open": 0, "confirmed": 0, "false_positive": 0, "fixed": 0}
    by_category: Dict[str, int] = {}
    for f in findings:
        st = (f.get("status") or "open").lower()
        statuses[st] = statuses.get(st, 0) + 1
        cat = f.get("category") or "Other"
        by_category[cat] = by_category.get(cat, 0) + 1

    reviewed = statuses["confirmed"] + statuses["false_positive"] + statuses["fixed"]
    total = len(findings)
    priority_review = [
        {"id": f["id"], "title": f["title"], "severity": f["severity"], "status": f["status"]}
        for f in findings
        if (f.get("severity") or "").lower() in ("critical", "high") and (f.get("status") or "open") == "open"
    ]

    web_phases = [p for p in phase_stats if p["phase"] not in ("API", "NET", "AUTH")]
    executed_web = sum(1 for p in web_phases if p["executed"])
    auth_phase = next((p for p in phase_stats if p["phase"] == "AUTH"), None)
    gaps = []
    for c in CAPABILITY_MATRIX:
        if c["status"] == "planned" or (scan_type == "web" and c["id"] in ("API", "NET")) or (scan_type == "api" and c["id"] == "NET"):
            gaps.append(c["area"] + ": " + c["limitations"])
    if scan_type == "web" and not (auth_phase and auth_phase["executed"]):
        gaps.append("Auth profiles were not enabled: authenticated crawl, role matrix, and multi-step business-logic abuse require manual testing.")
    elif scan_type == "web":
        gaps.append("Authenticated role differentials are heuristic: confirm ownership/IDOR and multi-step business-logic abuse manually.")
    if scan_type == "web":
        gaps.append("W6 advanced classes are bounded GET-only indicators: validate Host/cache/prototype-pollution/OAuth impact manually; request smuggling, gadget chains and browser-driven XS-Leaks remain manual.")

    return {
        "scan_id": scan.get("id"),
        "scan_type": scan_type,
        "scan_status": scan.get("status"),
        "progress": scan.get("progress", 0),
        "assurance": "Heuristic automated coverage. Findings are candidates requiring manual validation; this is not a guarantee of 100% bug detection.",
        "capability_matrix": CAPABILITY_MATRIX,
        "phases": phase_stats,
        "web_phase_execution": f"{executed_web}/{len(web_phases)}" if scan_type == "web" else "n/a",
        "auth_phase_execution": (auth_phase or {}).get("executed", False),
        "findings_total": total,
        "findings_by_status": statuses,
        "findings_by_category": by_category,
        "manual_validation": {
            "reviewed": reviewed,
            "pending": statuses["open"],
            "percent_reviewed": round(100 * reviewed / total, 1) if total else 0.0,
            "priority_review": priority_review[:10],
        },
        "remaining_gaps": gaps,
    }
