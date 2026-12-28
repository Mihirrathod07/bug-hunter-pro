"""W3 authentication, session, IDOR/BOLA and access-control checks.

Design constraints:
- Same-origin + configured scope enforced on every URL (including redirects).
- Non-destructive GET/OPTIONS requests only; no credential brute force, no state changes.
- SPA/catch-all and soft-404 fingerprinting to avoid false positives.
- Automated findings are candidates requiring manual ownership/role validation.
"""
import base64
import json
import re
import time
from datetime import datetime, timezone
from typing import Any, Callable, Dict, List, Optional
from urllib.parse import parse_qs, urlencode, urlparse, urlunparse
import httpx

from app.services.pinned_http import PinnedHTTPTransport
from app.services.scope import ScopeError
from app.services.scanner_web import _add, _fallback_matches, _get_scoped, _is_in_scope
from app.services.w2_injection import _similarity, _with_param

MAX_TOTAL_REQUESTS = 120
MAX_URLS = 12
MAX_IDOR = 10
MAX_ADMIN_PROBES = 8

ID_PARAMS = {
    "id", "uid", "userid", "user_id", "account_id", "accountid", "order_id", "orderid",
    "doc_id", "docid", "document_id", "invoice", "invoice_id", "item_id", "itemid",
    "object_id", "objectid", "resource_id", "tenant_id", "profile_id", "customer_id",
}
ROLE_PARAMS = {
    "role", "roles", "is_admin", "isadmin", "admin", "user_role", "userrole",
    "permission", "permissions", "level", "access_level", "group", "tenant", "scope",
}
SESSION_COOKIE_NAMES = ("session", "sid", "token", "auth", "jwt", "phpsessid", "jsessionid", "connect.sid", "access_token", "id_token")
SENSITIVE_PATH_HINTS = ("/api/", "/account", "/profile", "/admin", "/dashboard", "/order", "/user", "/basket", "/cart", "/private", "/manage", "/settings", "/me", "/checkout")
ADMIN_PROBE_PATHS = [
    "/admin", "/administrator", "/api/admin", "/api/users", "/api/orders",
    "/manage", "/api/debug", "/actuator/env", "/graphql", "/dashboard",
]


class _Budget:
    def __init__(self, limit: int = MAX_TOTAL_REQUESTS):
        self.left = limit
        self.spent = 0

    def allowed(self) -> bool:
        return self.left > 0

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


def _is_soft_404(body: str, status: int) -> bool:
    low = (body or "").lower()
    if status in (401, 403, 404, 410):
        return True
    if status >= 400:
        return True
    if len(low.strip()) < 400 and any(k in low for k in ("404", "not found", "no such", "does not exist", "invalid id", "forbidden", "unauthorized")):
        return True
    return False


def _redact(text: str, limit: int = 240) -> str:
    s = re.sub(r'(?i)(authorization|bearer|token|secret|password|cookie)\s*[:=]\s*[^\s;,]+', r'\1=[REDACTED]', text or "")
    return s[:limit]


def _decode_jwt_part(part: str) -> Optional[dict]:
    try:
        pad = "=" * (-len(part) % 4)
        raw = base64.urlsafe_b64decode(part + pad)
        obj = json.loads(raw.decode("utf-8", errors="replace"))
        return obj if isinstance(obj, dict) else None
    except Exception:
        return None


def _looks_like_jwt(value: str) -> bool:
    return bool(re.fullmatch(r"[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*", value or "")) and len(value) > 40


def _review_session_and_jwt(
    responses: List[httpx.Response],
    auth: dict,
    issues: List[Dict[str, Any]],
    seen: set,
    prog: Optional[Callable[[int, str], None]],
) -> Dict[str, int]:
    stats = {"cookies_reviewed": 0, "jwt_reviewed": 0, "weak_tokens": 0}
    cookie_samples = []
    for r in responses:
        for raw in r.headers.get_list("set-cookie"):
            cookie_samples.append((str(r.url), raw))
    cookie_samples = cookie_samples[:30]

    seen_cookies = set()
    for url, raw in cookie_samples:
        name = raw.split("=", 1)[0].strip() or "(unnamed)"
        val = raw.split("=", 1)[1].split(";", 1)[0].strip() if "=" in raw else ""
        key = (name, val[:16])
        if key in seen_cookies:
            continue
        seen_cookies.add(key)
        low_name = name.lower()
        if not any(s in low_name for s in SESSION_COOKIE_NAMES):
            continue
        stats["cookies_reviewed"] += 1
        is_session = any(s in low_name for s in ("session", "sid", "auth", "jsessionid", "phpsessid"))
        # Weak / predictable session token value (entropy review, never brute force)
        if val and (val.isdigit() or len(val) < 10 or len(set(val)) <= 3):
            stats["weak_tokens"] += 1
            _add(issues, seen, {
                "title": f"Weak or predictable session cookie value: {name}",
                "category": "Session Management",
                "owasp_category": "A07:2021 Identification and Authentication Failures",
                "severity": "high" if is_session else "medium", "cvss": 7.5 if is_session else 5.3,
                "affected_url": url, "method": "GET", "parameter": name, "payload": "",
                "evidence": f"Set-Cookie {name} value has low entropy/length={len(val)} (value redacted).",
                "request_evidence": f"GET {url}",
                "response_evidence": f"Set-Cookie: {name}=[REDACTED]; " + "; ".join(raw.split(";")[1:])[:200],
                "impact": "Predictable session identifiers may allow session hijacking or enumeration.",
                "remediation": "Generate cryptographically random >=128-bit session IDs and rotate on login.",
                "reproduction": "Inspect Set-Cookie header from an unauthenticated session request.",
                "confidence": "medium",
            })
        cc = ""
        for r in responses:
            if str(r.url) == url:
                cc = (r.headers.get("cache-control") or "").lower()
                break
        if is_session and "no-store" not in cc and "private" not in cc:
            _add(issues, seen, {
                "title": f"Session cookie issued without restrictive Cache-Control: {name}",
                "category": "Session Management",
                "owasp_category": "A07:2021 Identification and Authentication Failures",
                "severity": "low", "cvss": 3.1,
                "affected_url": url, "method": "GET", "parameter": name, "payload": "",
                "evidence": f"Set-Cookie {name} present; Cache-Control={cc or '(absent)'}.",
                "request_evidence": f"GET {url}", "response_evidence": f"Cache-Control: {cc or '(absent)'}",
                "impact": "Shared/browser caches may retain responses containing session cookies.",
                "remediation": "Send Cache-Control: no-store (and Pragma: no-cache) on responses that set session cookies.",
                "reproduction": f"Review response headers for GET {url}.",
                "confidence": "low",
            })

    # JWT passive decode (no signature verification, token value never persisted in evidence)
    jwt_tokens = []
    bearer = ((auth.get("headers") or {}).get("Authorization") or "")
    if bearer.lower().startswith("bearer ") and _looks_like_jwt(bearer[7:].strip()):
        jwt_tokens.append(("configured Authorization header", bearer[7:].strip()))
    for url, raw in cookie_samples:
        val = raw.split("=", 1)[1].split(";", 1)[0].strip() if "=" in raw else ""
        if _looks_like_jwt(val):
            jwt_tokens.append((f"cookie on {url}", val))
    for source, token in jwt_tokens[:3]:
        parts = token.split(".")
        header = _decode_jwt_part(parts[0]) or {}
        payload = _decode_jwt_part(parts[1]) or {}
        if not header and not payload:
            continue
        stats["jwt_reviewed"] += 1
        alg = str(header.get("alg") or "").lower()
        exp = payload.get("exp")
        now = int(time.time())
        claims_redacted = {k: "[REDACTED]" if k.lower() in ("password", "secret", "ssn", "card") else v for k, v in list(payload.items())[:12]}
        if alg in ("none", "") or "none" in header.get("typ", "").lower():
            _add(issues, seen, {
                "title": "JWT configured with 'none' or missing algorithm",
                "category": "Authentication",
                "owasp_category": "A07:2021 Identification and Authentication Failures",
                "severity": "critical", "cvss": 9.1,
                "affected_url": source, "method": "GET", "parameter": "Authorization/JWT", "payload": "",
                "evidence": f"JWT header alg={alg or '(missing)'} (token redacted).",
                "request_evidence": "Passive JWT header inspection (no token value stored)",
                "response_evidence": f"header={str(header)[:200]}",
                "impact": "Unsigned tokens may permit authentication bypass if accepted by the server.",
                "remediation": "Reject alg=none; enforce strong asymmetric or secret-backed signatures with key rotation.",
                "reproduction": "Decode the JWT header and confirm the alg value.",
                "confidence": "medium",
            })
        if exp is None:
            _add(issues, seen, {
                "title": "JWT missing expiration (exp) claim",
                "category": "Session Management",
                "owasp_category": "A07:2021 Identification and Authentication Failures",
                "severity": "medium", "cvss": 5.3,
                "affected_url": source, "method": "GET", "parameter": "Authorization/JWT", "payload": "",
                "evidence": f"Decoded claims (redacted): {str(claims_redacted)[:250]}",
                "request_evidence": "Passive JWT payload inspection", "response_evidence": "exp claim absent",
                "impact": "Tokens without expiry remain valid indefinitely if leaked.",
                "remediation": "Include a short-lived exp claim and use refresh-token rotation.",
                "reproduction": "Decode the JWT payload and check for the exp claim.",
                "confidence": "medium",
            })
        elif isinstance(exp, (int, float)) and exp > now + 30 * 86400:
            _add(issues, seen, {
                "title": "Long-lived JWT expiration (>30 days)",
                "category": "Session Management",
                "owasp_category": "A07:2021 Identification and Authentication Failures",
                "severity": "low", "cvss": 3.7,
                "affected_url": source, "method": "GET", "parameter": "Authorization/JWT", "payload": "",
                "evidence": f"exp={int(exp)} (~{round((exp - now) / 86400)} days from now); claims redacted.",
                "request_evidence": "Passive JWT payload inspection", "response_evidence": f"exp={int(exp)}",
                "impact": "Long-lived tokens extend the window for account takeover after theft.",
                "remediation": "Use short-lived access tokens with revocable refresh tokens.",
                "reproduction": "Decode JWT payload and compare exp with issuance time.",
                "confidence": "medium",
            })
        if "iss" not in payload or "aud" not in payload:
            _add(issues, seen, {
                "title": "JWT missing issuer/audience validation claims",
                "category": "Authentication",
                "owasp_category": "A07:2021 Identification and Authentication Failures",
                "severity": "low", "cvss": 3.1,
                "affected_url": source, "method": "GET", "parameter": "Authorization/JWT", "payload": "",
                "evidence": f"iss={'present' if 'iss' in payload else 'missing'}, aud={'present' if 'aud' in payload else 'missing'}.",
                "request_evidence": "Passive JWT payload inspection", "response_evidence": "iss/aud claim review",
                "impact": "Tokens issued for another service may be accepted if iss/aud are not enforced.",
                "remediation": "Set and strictly validate iss and aud on every token.",
                "reproduction": "Decode JWT payload and inspect iss and aud claims.",
                "confidence": "low",
            })
        sensitive = [k for k in payload.keys() if k.lower() in ("password", "secret", "ssn", "card", "credit_card")]
        if sensitive:
            _add(issues, seen, {
                "title": "Sensitive data exposed in JWT payload",
                "category": "Sensitive Data Exposure",
                "owasp_category": "A02:2021 Cryptographic Failures",
                "severity": "high", "cvss": 7.5,
                "affected_url": source, "method": "GET", "parameter": "Authorization/JWT", "payload": "",
                "evidence": f"Sensitive claim names present (values redacted): {', '.join(sensitive)}",
                "request_evidence": "Passive JWT payload inspection", "response_evidence": "Sensitive claim keys redacted",
                "impact": "JWT payloads are base64-encoded, not encrypted; sensitive claims are readable by anyone holding the token.",
                "remediation": "Store only minimal non-sensitive identifiers in JWT claims.",
                "reproduction": "Base64-decode the JWT payload and inspect claim names.",
                "confidence": "high",
            })
    return stats


def _check_auth_enforcement(
    client: httpx.Client,
    base_url: str,
    scope: dict,
    candidate_urls: List[str],
    fallback_body: str,
    issues: List[Dict[str, Any]],
    seen: set,
    auth: dict,
    pinned_ip: str,
    budget: _Budget,
    prog: Optional[Callable[[int, str], None]],
) -> Dict[str, int]:
    stats = {"auth_differentials": 0, "bypass_candidates": 0, "admin_probes": 0, "suppressed": 0}
    has_auth = bool((auth.get("headers") or {}) or (auth.get("cookies") or {}))
    unauth_headers = {"User-Agent": "BugHunterPro/0.1 (authorized testing)"}

    with httpx.Client(
        transport=PinnedHTTPTransport(base_url, pinned_ip),
        follow_redirects=False,
        timeout=8,
        headers=unauth_headers,
    ) as unauth:
        if has_auth:
            protected = [u for u in candidate_urls if any(h in u.lower() for h in SENSITIVE_PATH_HINTS)]
            for u in protected[:MAX_URLS]:
                r_auth = _safe_get(client, u, base_url, scope, budget)
                r_open = _safe_get(unauth, u, base_url, scope, budget)
                if not r_auth or not r_open:
                    continue
                a_body, o_body = r_auth.text or "", r_open.text or ""
                if _fallback_matches(a_body, fallback_body) or _fallback_matches(o_body, fallback_body):
                    stats["suppressed"] += 1
                    continue
                if 200 <= r_auth.status_code < 300 and _is_soft_404(a_body, r_auth.status_code):
                    continue
                if r_open.status_code in (401, 403) and 200 <= r_auth.status_code < 300:
                    stats["auth_differentials"] += 1
                    continue
                if (200 <= r_auth.status_code < 300 and 200 <= r_open.status_code < 300
                        and len(a_body.strip()) > 40 and _similarity(a_body, o_body) >= 0.88):
                    stats["bypass_candidates"] += 1
                    _add(issues, seen, {
                        "title": "Possible missing authentication on protected endpoint",
                        "category": "Broken Access Control",
                        "owasp_category": "A01:2021 Broken Access Control",
                        "severity": "high", "cvss": 8.1,
                        "affected_url": u, "method": "GET", "parameter": "", "payload": "",
                        "evidence": f"Unauthenticated GET returned HTTP {r_open.status_code} with body similarity {_similarity(a_body, o_body):.2f} to authenticated response.",
                        "request_evidence": "GET with configured auth vs GET without auth",
                        "response_evidence": _redact(o_body[:220]),
                        "impact": "Sensitive resources may be readable without authentication.",
                        "remediation": "Enforce authentication middleware on every non-public endpoint; deny by default.",
                        "reproduction": f"Request {u} with and without the configured Authorization/Cookie; compare responses.",
                        "confidence": "medium",
                    })
                elif 200 <= r_open.status_code < 300 and _is_soft_404(r_auth.text or "", r_auth.status_code):
                    stats["bypass_candidates"] += 1
                    _add(issues, seen, {
                        "title": "Unauthenticated access to endpoint that rejects authenticated context",
                        "category": "Broken Access Control",
                        "owasp_category": "A01:2021 Broken Access Control",
                        "severity": "medium", "cvss": 6.5,
                        "affected_url": u, "method": "GET", "parameter": "", "payload": "",
                        "evidence": f"Without auth: HTTP {r_open.status_code} (len={len(o_body)}); with auth: HTTP {r_auth.status_code}.",
                        "request_evidence": f"GET {u} (no credentials)",
                        "response_evidence": _redact(o_body[:220]),
                        "impact": "Inconsistent identity handling may indicate broken session/authorization logic.",
                        "remediation": "Normalize authentication enforcement across all routes and methods.",
                        "reproduction": f"Compare GET {u} with and without credentials.",
                        "confidence": "low",
                    })

        # Unauthenticated privileged/admin path probes (safe GET only)
        from urllib.parse import urljoin
        parsed_base = urlparse(base_url)
        origin = f"{parsed_base.scheme}://{parsed_base.netloc}"
        for path in ADMIN_PROBE_PATHS[:MAX_ADMIN_PROBES]:
            u = urljoin(origin + "/", path.lstrip("/"))
            if not _is_in_scope(u, base_url, scope):
                continue
            r = _safe_get(unauth, u, base_url, scope, budget)
            if not r:
                continue
            stats["admin_probes"] += 1
            body = r.text or ""
            if r.status_code != 200 or len(body.strip()) <= 40:
                continue
            if _fallback_matches(body, fallback_body) or _is_soft_404(body, r.status_code):
                stats["suppressed"] += 1
                continue
            if "login" in body.lower()[:600] and "password" in body.lower()[:1200]:
                continue  # login redirect page is not a bypass
            _add(issues, seen, {
                "title": "Unauthenticated access to administrative/privileged path",
                "category": "Broken Access Control",
                "owasp_category": "A01:2021 Broken Access Control",
                "severity": "high", "cvss": 8.2,
                "affected_url": u, "method": "GET", "parameter": "", "payload": "",
                "evidence": f"HTTP {r.status_code}, body length {len(body)} without credentials (not SPA fallback, not soft-404).",
                "request_evidence": f"GET {u} (unauthenticated)",
                "response_evidence": _redact(body[:240]),
                "impact": "Administrative functionality or data may be exposed to anonymous users.",
                "remediation": "Require authentication and role-based authorization on all administrative endpoints.",
                "reproduction": f"Send an unauthenticated GET to {u}.",
                "confidence": "medium",
            })

        # Access-control bypass via URL/method override headers (unauthenticated, GET only)
        if has_auth and _is_in_scope(base_url, base_url, scope):
            override_candidates = [u for u in candidate_urls if any(h in u.lower() for h in ("/api/", "/admin", "/account", "/private"))]
            bypass_found = 0
            for u in override_candidates:
                if bypass_found >= 3 or not budget.allowed():
                    break
                r0 = _safe_get(unauth, u, base_url, scope, budget)
                if not r0 or r0.status_code not in (401, 403):
                    continue
                for hdr in ({"X-Original-URL": urlparse(u).path}, {"X-Rewrite-URL": urlparse(u).path}):
                    if not budget.allowed():
                        break
                    try:
                        budget.take()
                        rr = unauth.get(base_url, headers=hdr, timeout=8, follow_redirects=False)
                    except Exception:
                        continue
                    b = rr.text or ""
                    if rr.status_code == 200 and len(b.strip()) > 40 and not _fallback_matches(b, fallback_body) and not _is_soft_404(b, rr.status_code):
                        if _similarity(b, r0.text or "") < 0.80:
                            bypass_found += 1
                            _add(issues, seen, {
                                "title": "Possible access-control bypass via URL override header",
                                "category": "Broken Access Control",
                                "owasp_category": "A01:2021 Broken Access Control",
                                "severity": "high", "cvss": 8.1,
                                "affected_url": u, "method": "GET", "parameter": list(hdr.keys())[0],
                                "payload": list(hdr.values())[0],
                                "evidence": f"Direct unauthenticated GET {u} returned {r0.status_code}; GET {base_url} with {list(hdr.keys())[0]} returned {rr.status_code} (len={len(b)}).",
                                "request_evidence": f"GET {base_url} with {list(hdr.keys())[0]}: {list(hdr.values())[0]}",
                                "response_evidence": _redact(b[:220]),
                                "impact": "Proxy/framework path-override handling may skip upstream authorization checks.",
                                "remediation": "Ignore untrusted X-Original-URL/X-Rewrite-URL headers and enforce authz on the normalized resolved path.",
                                "reproduction": f"Compare GET {u} with GET {base_url} + {list(hdr.keys())[0]}: {list(hdr.values())[0]} without credentials.",
                                "confidence": "medium",
                            })
                            break
    return stats


def _numeric_sibling(value: str) -> Optional[tuple]:
    if not re.fullmatch(r"\d{1,9}", value):
        return None
    n = int(value)
    if n < 1 or n > 2147483646:
        return None
    return str(n + 1), str(999999997)


def _check_idor_and_role_tampering(
    client: httpx.Client,
    base_url: str,
    scope: dict,
    candidate_urls: List[str],
    fallback_body: str,
    issues: List[Dict[str, Any]],
    seen: set,
    budget: _Budget,
    prog: Optional[Callable[[int, str], None]],
) -> Dict[str, int]:
    stats = {"idor_probes": 0, "idor_candidates": 0, "role_probes": 0, "suppressed": 0}
    checked = 0

    for u in candidate_urls:
        if checked >= MAX_IDOR or not budget.allowed():
            break
        parsed = urlparse(u)
        params = parse_qs(parsed.query, keep_blank_values=True)
        id_param = next((k for k, v in params.items() if k.lower() in ID_PARAMS and v and _numeric_sibling(v[0])), None)
        path_ids = []
        segments = [s for s in parsed.path.split("/") if s]
        for idx, seg in enumerate(segments):
            if _numeric_sibling(seg) and seg not in ("80", "443", "3000", "8080"):
                path_ids.append((idx, seg))

        if id_param:
            original = params[id_param][0]
            sib, sentinel = _numeric_sibling(original)
            r_orig = _safe_get(client, u, base_url, scope, budget)
            r_sib = _safe_get(client, _with_param(u, id_param, sib), base_url, scope, budget)
            r_bad = _safe_get(client, _with_param(u, id_param, sentinel), base_url, scope, budget)
            if r_orig and r_sib and r_bad:
                checked += 1
                stats["idor_probes"] += 1
                ob, sb, bb = r_orig.text or "", r_sib.text or "", r_bad.text or ""
                if _fallback_matches(sb, fallback_body) or _fallback_matches(bb, fallback_body):
                    stats["suppressed"] += 1
                    continue
                sim_os = _similarity(ob, sb)
                sim_sb = _similarity(sb, bb)
                if (200 <= r_sib.status_code < 300 and not _is_soft_404(sb, r_sib.status_code)
                        and (r_bad.status_code != r_sib.status_code or sim_sb <= 0.82)
                        and 0.30 <= sim_os <= 0.98):
                    stats["idor_candidates"] += 1
                    _add(issues, seen, {
                        "title": "Possible IDOR / BOLA (adjacent object ID returns distinct record)",
                        "category": "Broken Access Control",
                        "owasp_category": "A01:2021 Broken Access Control",
                        "severity": "high", "cvss": 7.5,
                        "affected_url": _with_param(u, id_param, sib), "method": "GET",
                        "parameter": id_param, "payload": f"{original} -> {sib}",
                        "evidence": f"Original {original} (HTTP {r_orig.status_code}, len={len(ob)}), sibling {sib} (HTTP {r_sib.status_code}, len={len(sb)}), invalid sentinel {sentinel} (HTTP {r_bad.status_code}, len={len(bb)}); similarity orig/sib={sim_os:.2f}, sib/invalid={sim_sb:.2f}.",
                        "request_evidence": f"GET {_with_param(u, id_param, sib)} with same authenticated context",
                        "response_evidence": _redact(sb[:240]),
                        "impact": "Changing an object identifier may expose records belonging to other users/tenants.",
                        "remediation": "Validate object ownership/tenant on every request; use unguessable IDs as defense in depth only.",
                        "reproduction": f"With the same account/session, request {u}, then change {id_param} from {original} to {sib}; verify whether the returned record belongs to another principal.",
                        "confidence": "medium",
                    })
            continue

        if path_ids and budget.left >= 3:
            idx, original = path_ids[0]
            sib, sentinel = _numeric_sibling(original)
            def _rebuild(seg_val: str) -> str:
                parts = list(segments)
                parts[idx] = seg_val
                return urlunparse(parsed._replace(path="/" + "/".join(parts)))
            r_orig = _safe_get(client, u, base_url, scope, budget)
            r_sib = _safe_get(client, _rebuild(sib), base_url, scope, budget)
            r_bad = _safe_get(client, _rebuild(sentinel), base_url, scope, budget)
            if r_orig and r_sib and r_bad:
                checked += 1
                stats["idor_probes"] += 1
                ob, sb, bb = r_orig.text or "", r_sib.text or "", r_bad.text or ""
                if _fallback_matches(sb, fallback_body) or _fallback_matches(bb, fallback_body):
                    stats["suppressed"] += 1
                    continue
                sim_os, sim_sb = _similarity(ob, sb), _similarity(sb, bb)
                if (200 <= r_sib.status_code < 300 and not _is_soft_404(sb, r_sib.status_code)
                        and (r_bad.status_code != r_sib.status_code or sim_sb <= 0.82)
                        and 0.30 <= sim_os <= 0.98):
                    stats["idor_candidates"] += 1
                    _add(issues, seen, {
                        "title": "Possible path-based IDOR / BOLA (adjacent object ID)",
                        "category": "Broken Access Control",
                        "owasp_category": "A01:2021 Broken Access Control",
                        "severity": "high", "cvss": 7.5,
                        "affected_url": _rebuild(sib), "method": "GET",
                        "parameter": f"path-segment[{idx}]", "payload": f"{original} -> {sib}",
                        "evidence": f"ID {original} -> {sib}: HTTP {r_sib.status_code} len={len(sb)}, invalid {sentinel}: HTTP {r_bad.status_code} len={len(bb)}, similarity orig/sib={sim_os:.2f}, sib/invalid={sim_sb:.2f}.",
                        "request_evidence": f"GET {_rebuild(sib)} with same authenticated context",
                        "response_evidence": _redact(sb[:240]),
                        "impact": "Path-based object references may expose data owned by other users.",
                        "remediation": "Enforce object-level authorization on every path-derived resource ID.",
                        "reproduction": f"Replace path segment {original} with {sib} using the same session and check data ownership.",
                        "confidence": "medium",
                    })
            continue

        # Client-controlled role/permission parameter tampering (GET only, non-destructive)
        role_param = next((k for k in params.keys() if k.lower() in ROLE_PARAMS), None)
        if role_param and budget.left >= 2:
            r_orig = _safe_get(client, u, base_url, scope, budget)
            new_val = "true" if role_param.lower().startswith("is_") else "admin"
            r_tamper = _safe_get(client, _with_param(u, role_param, new_val), base_url, scope, budget)
            if r_orig and r_tamper:
                stats["role_probes"] += 1
                ob, tb = r_orig.text or "", r_tamper.text or ""
                sim = _similarity(ob, tb)
                if (r_tamper.status_code != r_orig.status_code or sim <= 0.85) and not _fallback_matches(tb, fallback_body) and not _is_soft_404(tb, r_tamper.status_code):
                    _add(issues, seen, {
                        "title": "Possible client-controlled role/permission parameter influence",
                        "category": "Broken Access Control",
                        "owasp_category": "A01:2021 Broken Access Control",
                        "severity": "high", "cvss": 7.5,
                        "affected_url": _with_param(u, role_param, new_val), "method": "GET",
                        "parameter": role_param, "payload": new_val,
                        "evidence": f"Changing '{role_param}' to '{new_val}' changed response (HTTP {r_orig.status_code}->{r_tamper.status_code}, similarity={sim:.2f}).",
                        "request_evidence": f"GET {_with_param(u, role_param, new_val)}",
                        "response_evidence": _redact(tb[:220]),
                        "impact": "If trusted server-side, client-supplied role fields can cause privilege escalation or mass assignment.",
                        "remediation": "Derive role/tenant/permissions exclusively from the authenticated server-side session; ignore client role parameters.",
                        "reproduction": f"Compare GET {u} with GET {_with_param(u, role_param, new_val)} using the same account.",
                        "confidence": "low",
                    })
    return stats


def run_w3_access_control(
    client: httpx.Client,
    base_url: str,
    candidate_urls: List[str],
    responses: List[httpx.Response],
    fallback_body: str,
    issues: List[Dict[str, Any]],
    seen: set,
    scope: dict,
    config: Optional[dict] = None,
    prog: Optional[Callable[[int, str], None]] = None,
) -> Dict[str, Any]:
    """Run W3 phase and return stats. Every outbound request is scope-checked and budgeted."""
    from app.services.scanner_web import _parse_auth_config

    config = config or {}
    pinned_ip = config.get("pinned_ip")
    if not isinstance(pinned_ip, str) or not pinned_ip:
        raise ScopeError("Validated target IP pin is missing")
    auth = _parse_auth_config(config)
    budget = _Budget()
    unique = []
    seen_u = set()
    for u in candidate_urls:
        if u and u not in seen_u and _is_in_scope(u, base_url, scope):
            seen_u.add(u)
            unique.append(u)

    if prog:
        prog(90, "W3: reviewing session cookies, JWT claims and authentication enforcement")

    s_stats = _review_session_and_jwt(responses, auth, issues, seen, prog)
    a_stats = _check_auth_enforcement(
        client,
        base_url,
        scope,
        unique,
        fallback_body,
        issues,
        seen,
        auth,
        pinned_ip,
        budget,
        prog,
    )
    if prog:
        prog(93, "W3: probing IDOR/BOLA and role/access-control differentials")
    i_stats = _check_idor_and_role_tampering(client, base_url, scope, unique, fallback_body, issues, seen, budget, prog)

    stats = {
        "phase": "W3",
        "requests": budget.spent,
        "urls_considered": len(unique),
        **{f"session_{k}": v for k, v in s_stats.items()},
        **{f"auth_{k}": v for k, v in a_stats.items()},
        **{f"access_{k}": v for k, v in i_stats.items()},
    }
    if prog:
        prog(94, f"W3 complete: {budget.spent} safe authz probes, {len(issues)} total candidate issue(s)")
    return stats
