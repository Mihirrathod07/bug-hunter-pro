"""W4 server-side fetch, file handling, CSRF and business-logic checks.

Safety baseline:
- Every outbound URL is checked against same-origin + configured scope.
- No external hosts, no cloud metadata endpoints, no destructive verbs or payloads.
- SSRF proof uses a benign marker path on the target's own origin only.
- Findings are heuristic candidates and require manual validation.
"""
import re
from typing import Any, Callable, Dict, List, Optional
from urllib.parse import parse_qs, urlencode, urlparse, urlunparse
import httpx

from app.services.scanner_web import _add, _fallback_matches, _get_scoped, _is_in_scope
from app.services.w2_injection import _similarity, _with_param

MAX_TOTAL_REQUESTS = 120
MAX_SSRF_URLS = 6
MAX_TRAVERSAL_URLS = 6
MAX_UPLOAD_FORMS = 2
MAX_CSRF_FORMS = 2
MAX_BIZ_URLS = 6

SSRF_PROBE_PATH = "/__bhpro_ssrf_probe__"
SSRF_MARKER = "BHPRO_SSRF_PROOF_9F3A2C"
FILE_SIGNATURES = ["root:x:0:0:", "[extensions]", "for 16-bit app support"]
CSRF_TOKEN_NAMES = re.compile(r"(csrf|xsrf|_token|authenticity_token|__requestverificationtoken|form_key|nonce)", re.I)
SSRF_PARAMS = {
    "url", "uri", "u", "link", "src", "source", "target", "callback", "webhook",
    "image", "img", "imgurl", "image_url", "feed", "endpoint", "fetch", "download",
    "redirect_uri", "next", "path",
}
FILE_PARAMS = {"file", "filename", "path", "doc", "document", "template", "page", "include", "load", "src", "asset"}
BIZ_PARAMS = {"price", "amount", "total", "qty", "quantity", "discount", "coupon", "balance", "cost", "points", "credit", "stock", "limit", "max"}
BIZ_KEYWORDS = ("total", "price", "amount", "discount", "quantity", "balance", "cost", "coupon", "order", "checkout", "cart")
TRAVERSAL_PAYLOADS = ["../../../../etc/passwd", "..%2f..%2f..%2f..%2fetc%2fpasswd", "....//....//....//etc/passwd"]


class _Budget:
    def __init__(self, limit: int = MAX_TOTAL_REQUESTS):
        self.left = limit
        self.spent = 0

    def allowed(self, needed: int = 1) -> bool:
        return self.left >= needed

    def take(self):
        self.left -= 1
        self.spent += 1


def _safe_get(client: httpx.Client, url: str, base_url: str, scope: dict, budget: _Budget, headers: Optional[dict] = None) -> Optional[httpx.Response]:
    if not budget.allowed() or not _is_in_scope(url, base_url, scope):
        return None
    try:
        budget.take()
        return _get_scoped(client, url, base_url, scope, timeout=8)
    except Exception:
        return None


def _safe_post(
    client: httpx.Client, url: str, base_url: str, scope: dict,
    budget: _Budget, data: dict, headers: Optional[dict] = None,
) -> Optional[httpx.Response]:
    """Bounded, non-redirecting POST with a benign probe body; scope is enforced."""
    if not budget.allowed() or not _is_in_scope(url, base_url, scope):
        return None
    try:
        budget.take()
        return client.post(url, data=data, headers=headers or {}, timeout=8, follow_redirects=False)
    except Exception:
        return None


def _numeric_tokens(body: str) -> set:
    return set(re.findall(r"-?\d+(?:\.\d+)?", body or ""))


def _looks_rejected(body: str, status: int) -> bool:
    low = (body or "").lower()
    if status >= 400:
        return True
    return any(k in low for k in (
        "invalid", "must be positive", "must be greater", "cannot be negative",
        "not allowed", "unprocessable", "bad request", "validation error",
        "rejected", "forbidden", "unauthorized",
    ))


def _redact(text: str, limit: int = 220) -> str:
    s = re.sub(r'(?i)(authorization|bearer|token|secret|password|cookie)\s*[:=]\s*[^\s;,]+', r'\1=[REDACTED]', text or "")
    return s[:limit]


def _is_soft_404(body: str, status: int) -> bool:
    low = (body or "").lower()
    if status >= 400:
        return True
    if len(low.strip()) < 400 and any(k in low for k in ("404", "not found", "no such", "does not exist", "invalid", "forbidden", "unauthorized")):
        return True
    return False


def _check_ssrf(
    client: httpx.Client, base_url: str, scope: dict, candidate_urls: List[str],
    fallback_body: str, issues: List[Dict[str, Any]], seen: set, budget: _Budget,
) -> Dict[str, int]:
    stats = {"probes": 0, "confirmed": 0, "suppressed": 0}
    parsed_base = urlparse(base_url)
    # Same-origin benign marker: proves server-side fetch without touching third-party/internal hosts
    marker_url = f"{parsed_base.scheme}://{parsed_base.netloc}{SSRF_PROBE_PATH}"
    tested = 0
    for u in candidate_urls:
        if tested >= MAX_SSRF_URLS or not budget.allowed():
            break
        params = parse_qs(urlparse(u).query, keep_blank_values=True)
        name = next((k for k in params if k.lower() in SSRF_PARAMS), None)
        if not name:
            continue
        r0 = _safe_get(client, u, base_url, scope, budget)
        if not r0:
            continue
        base_body = r0.text or ""
        if _fallback_matches(base_body, fallback_body):
            stats["suppressed"] += 1
            continue
        tested += 1
        stats["probes"] += 1
        for payload in (marker_url, "file:///etc/passwd"):
            if not budget.allowed():
                break
            test_url = _with_param(u, name, payload)
            r = _safe_get(client, test_url, base_url, scope, budget)
            if not r:
                continue
            body = r.text or ""
            if _fallback_matches(body, fallback_body):
                stats["suppressed"] += 1
                continue
            hit = None
            if payload == marker_url and SSRF_MARKER in body and SSRF_MARKER not in base_body:
                hit = "Server fetched the supplied same-origin marker endpoint and embedded its response body."
            if payload.startswith("file://") and any(sig in body.lower() for sig in FILE_SIGNATURES) and not any(sig in base_body.lower() for sig in FILE_SIGNATURES):
                hit = "Response matched a local-file signature after file:// URI was supplied (raw content redacted)."
            if hit:
                stats["confirmed"] += 1
                _add(issues, seen, {
                    "title": "Possible Server-Side Request Forgery (SSRF) / local file fetch",
                    "category": "Server-Side Request Forgery",
                    "owasp_category": "A10:2021 Server-Side Request Forgery",
                    "severity": "high", "cvss": 8.1,
                    "affected_url": test_url, "method": "GET", "parameter": name,
                    "payload": "same-origin marker URL" if payload == marker_url else "file:///etc/passwd",
                    "evidence": f"HTTP {r.status_code}; {hit}",
                    "request_evidence": f"GET {test_url[:300]}",
                    "response_evidence": _redact(body[:200]) if payload == marker_url else "[local file signature matched, content redacted]",
                    "impact": "Server-side fetch controlled by a client parameter can reach internal services or local files.",
                    "remediation": "Allowlist destination hosts/schemes, block non-HTTP schemes and internal/loopback/link-local IPs, and disable redirects to private ranges.",
                    "reproduction": f"Set parameter '{name}' to a controlled URL on the target origin (or file:// in an authorized lab) and check whether server-side content is returned.",
                    "confidence": "high" if payload == marker_url else "medium",
                })
                break
    return stats


def _check_traversal(
    client: httpx.Client, base_url: str, scope: dict, candidate_urls: List[str],
    fallback_body: str, issues: List[Dict[str, Any]], seen: set, budget: _Budget,
) -> Dict[str, int]:
    stats = {"probes": 0, "hits": 0, "suppressed": 0}
    tested = 0
    for u in candidate_urls:
        if tested >= MAX_TRAVERSAL_URLS or not budget.allowed():
            break
        params = parse_qs(urlparse(u).query, keep_blank_values=True)
        name = next((k for k in params if k.lower() in FILE_PARAMS), None)
        if not name:
            continue
        r0 = _safe_get(client, u, base_url, scope, budget)
        if not r0:
            continue
        base_body = r0.text or ""
        if _fallback_matches(base_body, fallback_body):
            stats["suppressed"] += 1
            continue
        tested += 1
        for payload in TRAVERSAL_PAYLOADS:
            if not budget.allowed():
                break
            stats["probes"] += 1
            test_url = _with_param(u, name, payload)
            r = _safe_get(client, test_url, base_url, scope, budget)
            if not r:
                continue
            body = (r.text or "").lower()
            if _fallback_matches(r.text or "", fallback_body):
                stats["suppressed"] += 1
                continue
            sig = next((s for s in FILE_SIGNATURES if s in body and s not in base_body.lower()), None)
            if sig:
                stats["hits"] += 1
                _add(issues, seen, {
                    "title": "Possible Path Traversal / Local File Inclusion",
                    "category": "Path Traversal",
                    "owasp_category": "A01:2021 Broken Access Control",
                    "severity": "critical", "cvss": 8.6,
                    "affected_url": test_url, "method": "GET", "parameter": name,
                    "payload": payload,
                    "evidence": f"HTTP {r.status_code}; local-file signature matched after traversal payload (raw content redacted).",
                    "request_evidence": f"GET {test_url[:300]}",
                    "response_evidence": "[local file signature matched, content redacted]",
                    "impact": "Unvalidated file path parameters may allow reading arbitrary server files.",
                    "remediation": "Resolve paths against a fixed allowlisted base directory, reject '..' and encoded separators, and avoid user-controlled filenames.",
                    "reproduction": f"Supply traversal payload in parameter '{name}' on an authorized test system and confirm file content disclosure.",
                    "confidence": "high",
                })
                break
    return stats


def _review_upload_forms(
    base_url: str, scope: dict, forms: List[dict],
    issues: List[Dict[str, Any]], seen: set,
) -> Dict[str, int]:
    stats = {"forms": 0, "probes": 0, "findings": 0}
    upload_forms = []
    for f in forms or []:
        action = f.get("action") or base_url
        if not _is_in_scope(action, base_url, scope):
            continue
        file_inputs = [i for i in (f.get("inputs") or []) if i.get("type") == "file" or "file" in (i.get("name") or "").lower() or "upload" in (i.get("name") or "").lower()]
        if file_inputs:
            upload_forms.append((action, f, file_inputs))
    for action, form, file_inputs in upload_forms[:MAX_UPLOAD_FORMS]:
        stats["forms"] += 1
        field = (file_inputs[0].get("name") or "file")
        accept = (file_inputs[0].get("accept") or "").strip()
        if not accept:
            stats["findings"] += 1
            _add(issues, seen, {
                "title": "File upload input has no accept restriction (server-side validation required)",
                "category": "Insecure File Upload",
                "owasp_category": "A04:2021 Insecure Design",
                "severity": "low", "cvss": 3.7,
                "affected_url": action, "method": (form.get("method") or "post").upper(),
                "parameter": field, "payload": "",
                "evidence": f"Upload form input '{field}' has no accept attribute; enctype={form.get('enctype') or '(not multipart)'}.",
                "request_evidence": f"GET form source at {action}", "response_evidence": "accept attribute absent",
                "impact": "Client-side unrestricted uploads increase risk if the server also lacks type/extension validation.",
                "remediation": "Enforce server-side allowlists for extension, MIME type, magic bytes and size; store uploads outside web root.",
                "reproduction": f"Inspect the upload form at {action} and attempt only authorized benign files to test server-side checks.",
                "confidence": "low",
        })
    return stats


def _check_csrf_post_origin(
    client: httpx.Client, base_url: str, scope: dict, forms: List[dict],
    issues: List[Dict[str, Any]], seen: set, budget: _Budget,
) -> Dict[str, int]:
    """Safe cross-origin Origin check using an empty/benign probe body.

    Never submits real form field values: only an unrecognized marker field is sent,
    so legitimate state-changing handlers should reject the request for missing inputs.
    Acceptance of both same-origin and cross-site Origin with identical outcome is a
    heuristic candidate requiring manual validation with an authorized session.
    """
    stats = {"forms": 0, "probes": 0, "bypass": 0}
    base_origin = f"{urlparse(base_url).scheme}://{urlparse(base_url).netloc}"
    cross_origin = "https://bughunter.invalid"
    probe_body = {"__bughunter_csrf_probe": "1"}
    tested = 0
    for form in forms or []:
        if tested >= MAX_CSRF_FORMS or not budget.allowed(2):
            break
        action = form.get("action") or base_url
        if (form.get("method") or "get").lower() != "post" or not _is_in_scope(action, base_url, scope):
            continue
        if any(CSRF_TOKEN_NAMES.search(i.get("name") or "") for i in (form.get("inputs") or [])):
            continue
        tested += 1
        stats["forms"] += 1
        r_same = _safe_post(client, action, base_url, scope, budget, probe_body, {
            "Origin": base_origin, "Sec-Fetch-Site": "same-origin",
        })
        r_cross = _safe_post(client, action, base_url, scope, budget, probe_body, {
            "Origin": cross_origin, "Sec-Fetch-Site": "cross-site",
        })
        if not r_same or not r_cross:
            continue
        stats["probes"] += 2
        if (
            200 <= r_same.status_code < 300
            and r_cross.status_code == r_same.status_code
            and not _looks_rejected(r_cross.text or "", r_cross.status_code)
            and _similarity(r_same.text or "", r_cross.text or "") >= 0.85
        ):
            stats["bypass"] += 1
            _add(issues, seen, {
                "title": "CSRF: cross-origin state-changing POST accepted",
                "category": "CSRF",
                "owasp_category": "A01:2021 Broken Access Control",
                "severity": "medium", "cvss": 5.4,
                "affected_url": action, "method": "POST", "parameter": "",
                "payload": "Origin: https://bughunter.invalid (benign empty probe body, no real form values)",
                "evidence": f"POST with cross-site Origin returned HTTP {r_cross.status_code}, matching the same-origin response; no CSRF token or origin rejection observed.",
                "request_evidence": f"POST {action[:250]} | Origin: {cross_origin} | Sec-Fetch-Site: cross-site | body={probe_body}",
                "response_evidence": _redact((r_cross.text or "")[:200]),
                "impact": "If authenticated cookie-based state changes are accepted cross-origin without tokens/Origin checks, attackers may perform actions as the victim.",
                "remediation": "Enforce anti-CSRF tokens or strict Origin/Sec-Fetch-Site validation plus SameSite=Lax/Strict session cookies on every state-changing endpoint.",
                "reproduction": "In an authorized session, manually verify whether a cross-origin form submission succeeds with real (non-destructive) form values; this probe intentionally omitted them.",
                "confidence": "low",
            })
    return stats


def _check_business_logic(
    client: httpx.Client, base_url: str, scope: dict, candidate_urls: List[str],
    fallback_body: str, issues: List[Dict[str, Any]], seen: set, budget: _Budget,
) -> Dict[str, int]:
    stats = {"probes": 0, "findings": 0, "suppressed": 0}
    tested = 0
    for u in candidate_urls:
        if tested >= MAX_BIZ_URLS or not budget.allowed():
            break
        params = parse_qs(urlparse(u).query, keep_blank_values=True)
        name = next((k for k, v in params.items() if k.lower() in BIZ_PARAMS and v and re.fullmatch(r"-?\d{1,9}", v[0])), None)
        if not name:
            continue
        r0 = _safe_get(client, u, base_url, scope, budget)
        if not r0:
            continue
        base_body = r0.text or ""
        if _fallback_matches(base_body, fallback_body):
            stats["suppressed"] += 1
            continue
        tested += 1
        for val in ("-1", "0"):
            if not budget.allowed():
                break
            stats["probes"] += 1
            test_url = _with_param(u, name, val)
            r = _safe_get(client, test_url, base_url, scope, budget)
            if not r:
                continue
            body = r.text or ""
            low = body.lower()
            if _fallback_matches(body, fallback_body) or _is_soft_404(body, r.status_code) or _looks_rejected(body, r.status_code):
                stats["suppressed"] += 1
                continue
            sim = _similarity(base_body, body)
            new_nums = _numeric_tokens(body) - _numeric_tokens(base_body)
            biz_context = any(k in low for k in BIZ_KEYWORDS)
            negative_reflected = val == "-1" and any(n.startswith("-") for n in new_nums)
            zero_accepted = val == "0" and "0" in new_nums and bool(_numeric_tokens(base_body))
            # Character similarity alone misses small but meaningful numeric output changes;
            # compare business-output numbers and reject on explicit validation errors.
            if biz_context and (negative_reflected or zero_accepted or sim <= 0.92):
                stats["findings"] += 1
                observed = ",".join(sorted(new_nums)[:6]) or "(output changed)"
                _add(issues, seen, {
                    "title": "Possible business logic / numeric bound validation issue",
                    "category": "Business Logic",
                    "owasp_category": "A04:2021 Insecure Design",
                    "severity": "medium" if negative_reflected else "low", "cvss": 5.3 if negative_reflected else 3.7,
                    "affected_url": test_url, "method": "GET", "parameter": name,
                    "payload": val,
                    "evidence": f"Value '{val}' accepted (HTTP {r.status_code}) and changed business output numbers [{observed}] (similarity={sim:.2f}); no validation error observed.",
                    "request_evidence": f"GET {test_url[:300]}",
                    "response_evidence": _redact(body[:200]),
                    "impact": "Missing server-side bounds/validation may allow negative prices, invalid quantities, or quota/discount abuse.",
                    "remediation": "Enforce strict server-side numeric ranges, non-negative constraints and authoritative price/total calculation.",
                    "reproduction": f"Request {test_url} on an authorized test system and verify whether the application accepts or rejects the negative/zero value.",
                    "confidence": "medium" if negative_reflected else "low",
                })
                break

        # HTTP parameter pollution / parser differential (bounded, GET only)
        first = list(params.keys())[0]
        orig = (params.get(first) or [""])[0]
        alt = "-1" if re.fullmatch(r"\d+", orig) else "bughunter-alt"
        dup = u + "&" + urlencode({first: alt})
        if budget.allowed():
            stats["probes"] += 1
            r_alt = _safe_get(client, _with_param(u, first, alt), base_url, scope, budget)
            r_dup = _safe_get(client, dup, base_url, scope, budget)
            if r_alt and r_dup:
                a, d = r_alt.text or "", r_dup.text or ""
                hpp_numeric = (
                    not _looks_rejected(d, r_dup.status_code)
                    and _numeric_tokens(d) != _numeric_tokens(base_body)
                    and _numeric_tokens(d) != _numeric_tokens(a)
                )
                if (200 <= r_dup.status_code < 300 and not _fallback_matches(d, fallback_body)
                        and not _is_soft_404(d, r_dup.status_code)
                        and (hpp_numeric or (_similarity(base_body, d) <= 0.85 and _similarity(a, d) <= 0.85))):
                    _add(issues, seen, {
                        "title": "Possible HTTP parameter pollution / parser differential",
                        "category": "Request Processing",
                        "owasp_category": "A04:2021 Insecure Design",
                        "severity": "low", "cvss": 3.7,
                        "affected_url": dup, "method": "GET", "parameter": first,
                        "payload": f"{orig} & {first}={alt}",
                        "evidence": f"Duplicate '{first}' produced a response distinct from both single-value requests.",
                        "request_evidence": f"GET {dup[:300]}",
                        "response_evidence": _redact(d[:200]),
                        "impact": "Disagreement between proxy and backend parameter parsing may bypass validation or access controls.",
                        "remediation": "Normalize duplicate parameters deterministically and reject ambiguous requests where appropriate.",
                        "reproduction": f"Compare GET {u}, GET {_with_param(u, first, alt)}, and GET {dup}.",
                        "confidence": "low",
                    })
    return stats


def run_w4_advanced(
    client: httpx.Client,
    base_url: str,
    candidate_urls: List[str],
    forms: List[dict],
    fallback_body: str,
    issues: List[Dict[str, Any]],
    seen: set,
    scope: dict,
    prog: Optional[Callable[[int, str], None]] = None,
) -> Dict[str, Any]:
    budget = _Budget()
    unique = []
    seen_u = set()
    for u in candidate_urls:
        if u and u not in seen_u and _is_in_scope(u, base_url, scope):
            seen_u.add(u)
            unique.append(u)

    def p(pct, msg):
        if prog:
            try:
                prog(pct, msg)
            except Exception:
                pass

    p(95, "W4: safe SSRF and path traversal indicator probes")
    ssrf = _check_ssrf(client, base_url, scope, unique, fallback_body, issues, seen, budget)
    trav = _check_traversal(client, base_url, scope, unique, fallback_body, issues, seen, budget)
    p(96, "W4: upload, CSRF and business-logic review")
    upl = _review_upload_forms(base_url, scope, forms, issues, seen)
    csrf = _check_csrf_post_origin(client, base_url, scope, forms, issues, seen, budget)
    biz = _check_business_logic(client, base_url, scope, unique, fallback_body, issues, seen, budget)
    stats = {
        "phase": "W4",
        "requests": budget.spent,
        "urls_considered": len(unique),
        **{f"ssrf_{k}": v for k, v in ssrf.items()},
        **{f"traversal_{k}": v for k, v in trav.items()},
        **{f"upload_{k}": v for k, v in upl.items()},
        **{f"csrf_{k}": v for k, v in csrf.items()},
        **{f"biz_{k}": v for k, v in biz.items()},
    }
    p(98, f"W4 complete: {budget.spent} safe probes, {len(issues)} total candidate issue(s)")
    return stats
