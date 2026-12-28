"""Phase 2: API-security deep checks (OWASP API Top 10, safe GET/OPTIONS only).

Safety baseline:
- Exact-origin/path scope enforced on every URL and every redirect hop.
- GET and OPTIONS only; no state-changing verbs, brute force or destructive payloads.
- Bounded request budget and SPA/soft-404 suppression.
- Findings are heuristic candidates requiring manual validation.
"""
import json
import re
from typing import Any, Callable, Dict, List, Optional, Tuple
from urllib.parse import parse_qs, urlencode, urljoin, urlparse, urlunparse
import httpx

from app.services.scanner_web import _add, _fallback_matches, _is_in_scope, _get_scoped
from app.services.w2_injection import SQLI_ERROR_SIGNATURES, _similarity, _with_param
from app.services.w3_access_control import _numeric_sibling, _redact
from app.services.w4_advanced import _check_ssrf

MAX_REQUESTS = 130
MAX_OPENAPI_DOCS = 4
MAX_CANDIDATE_URLS = 24
MAX_BOLA_URLS = 6
MAX_AUTH_URLS = 8
MAX_INJECTION_URLS = 6
MAX_CORS_URLS = 6
MAX_LIMIT_URLS = 4

API_DOC_PATHS = [
    "/openapi.json", "/swagger.json", "/swagger/v1/swagger.json",
    "/v3/api-docs", "/api-docs", "/api/openapi.json", "/api/swagger.json",
]
COMMON_API_PATHS = [
    "/api", "/api/v1", "/api/v2", "/api/users", "/api/users/1",
    "/api/admin", "/api/admin/config", "/api/admin/users", "/api/orders",
    "/api/account", "/api/account/profile", "/api/profile", "/api/items",
    "/api/products", "/api/search", "/api/fetch", "/api/config", "/api/debug",
    "/graphql", "/actuator/health",
]
SENSITIVE_PATH = re.compile(
    r"(?i)(admin|user|account|order|profile|invoice|payment|ticket|private|internal|secret|token|key|config|debug|actuator|export|backup|audit)"
)
SENSITIVE_FIELDS = re.compile(
    r"(?i)(role|isadmin|admin|owner|ownerid|userid|balance|price|total|discount|verified|permission|scope|email|password|ssn|token|apikey)"
)
STACK_SIGNATURES = (
    "traceback (most recent call last)", "java.lang.", "at org.springframework",
    "sqlstate", "ora-", "pg::", "sqlite3.operationalerror", "stack trace",
    "django.core", "express", "node_modules", "php fatal error",
)
RATE_LIMIT_HEADERS = ("ratelimit", "x-ratelimit-limit", "rate-limit", "x-ratelimit-remaining")
JS_API_PATH = re.compile(r"""["'`](/api(?:/[A-Za-z0-9_.\-{}$]+)+)["'`]""")
PATH_PARAM = re.compile(r"\{([^}]+)\}")
SAMPLE_UUID = "00000000-0000-4000-8000-00000000000{}"


class _Budget:
    def __init__(self, limit: int = MAX_REQUESTS):
        self.left = limit
        self.spent = 0

    def allowed(self, needed: int = 1) -> bool:
        return self.left >= needed

    def take(self, n: int = 1):
        self.left -= n
        self.spent += n


def _is_json(body: str) -> bool:
    s = (body or "").strip()
    if not s or not (s.startswith("{") or s.startswith("[")):
        return False
    try:
        json.loads(s)
        return True
    except Exception:
        return False


def _records_distinct(a: str, b: str) -> bool:
    """Two adjacent records may differ in only a few characters; compare data, not boilerplate."""
    if a.strip() == b.strip():
        return False
    try:
        ja, jb = json.loads(a), json.loads(b)
        if isinstance(ja, dict) and isinstance(jb, dict):
            return ja != jb
        if isinstance(ja, list) and isinstance(jb, list):
            return ja != jb
    except Exception:
        pass
    return _similarity(a, b) <= 0.98


def _looks_like_record(body: str) -> bool:
    s = (body or "").strip()
    if not (_is_json(s) or s.startswith("<")):
        return False
    return len(s) > 30 and bool(SENSITIVE_FIELDS.search(s)) or (_is_json(s) and len(s) > 60)


def _ok(body: str, status: int, fallback: str) -> bool:
    if status >= 400 or not (body or "").strip():
        return False
    if _fallback_matches(body, fallback):
        return False
    low = body.lower()
    if len(low.strip()) < 400 and any(k in low for k in (
        "404", "not found", "no such", "does not exist", "forbidden", "unauthorized",
        "method not allowed", "route not found",
    )):
        return False
    return True


def _safe_call(
    client: httpx.Client, method: str, url: str, base_url: str,
    scope: dict, budget: _Budget, headers: Optional[dict] = None,
    cookies: Optional[dict] = None,
) -> Optional[httpx.Response]:
    method = method.upper()
    if method not in ("GET", "OPTIONS") or not budget.allowed() or not _is_in_scope(url, base_url, scope):
        return None
    current = url
    visited = set()
    for _ in range(6):
        if not _is_in_scope(current, base_url, scope) or current in visited:
            return None
        visited.add(current)
        budget.take()
        try:
            if method == "GET":
                r = client.get(current, timeout=8, follow_redirects=False, headers=headers, cookies=cookies)
            else:
                preflight_headers = {
                    "Origin": "https://bughunter.invalid",
                    "Access-Control-Request-Method": "GET",
                }
                preflight_headers.update(headers or {})
                r = client.options(current, timeout=8, follow_redirects=False, headers=preflight_headers, cookies=cookies)
        except Exception:
            return None
        if r.status_code not in (301, 302, 303, 307, 308):
            return r
        location = r.headers.get("location")
        if not location:
            return r
        current = urljoin(str(r.url), location)
    return None


def _sample_path(path: str, idx: str = "1") -> str:
    def repl(m):
        name = m.group(1).lower()
        if "uuid" in name or "guid" in name:
            return SAMPLE_UUID.format(idx)
        return idx
    return PATH_PARAM.sub(repl, path)


def _join(base_url: str, path: str) -> str:
    return urljoin(base_url.rstrip("/") + "/", path.lstrip("/"))


def _add_issue(issues: List[Dict[str, Any]], seen: set, **kwargs):
    _add(issues, seen, kwargs)


def _discover_spec_and_paths(
    client: httpx.Client, base_url: str, scope: dict, fallback: str,
    budget: _Budget, issues: List[Dict[str, Any]], seen: set,
) -> Tuple[List[Dict[str, Any]], Dict[str, int]]:
    stats = {"docs_checked": 0, "spec_paths": 0, "js_paths": 0}
    candidates: List[Dict[str, Any]] = []
    seen_paths = set()
    spec_found = False

    for path in API_DOC_PATHS[:MAX_OPENAPI_DOCS]:
        if not budget.allowed():
            break
        url = _join(base_url, path)
        r = _safe_call(client, "GET", url, base_url, scope, budget)
        if not r or not _ok(r.text or "", r.status_code, fallback):
            continue
        stats["docs_checked"] += 1
        body = (r.text or "").strip()
        try:
            spec = json.loads(body) if body.startswith("{") else None
        except Exception:
            spec = None
        if isinstance(spec, dict) and ("openapi" in spec or "swagger" in spec):
            spec_found = True
            paths = spec.get("paths") or {}
            schemas = ((spec.get("components") or {}).get("schemas") or {})
            count = 0
            for p, ops in (paths.items() if isinstance(paths, dict) else []):
                if not isinstance(ops, dict) or count >= MAX_CANDIDATE_URLS:
                    break
                get_op = ops.get("get") or {}
                params = list(ops.get("parameters") or []) + list(get_op.get("parameters") or [])
                q_names = [p.get("name") for p in params
                           if isinstance(p, dict) and p.get("in") == "query" and p.get("name")]
                if PATH_PARAM.search(p):
                    count += 1
                    for sample in ("1", "2"):
                        u = _join(base_url, _sample_path(p, sample))
                        if q_names:
                            u += "?" + urlencode({q_names[0]: "1"})
                        if _is_in_scope(u, base_url, scope) and u not in seen_paths:
                            seen_paths.add(u)
                            candidates.append({"url": u, "source": "openapi", "path": p, "query": q_names})
                    continue
                u = _join(base_url, p)
                if q_names:
                    u += "?" + urlencode({q_names[0]: "1"})
                if _is_in_scope(u, base_url, scope) and u not in seen_paths:
                    seen_paths.add(u)
                    candidates.append({"url": u, "source": "openapi", "path": p, "query": q_names})
                count += 1
            stats["spec_paths"] = count
            _add_issue(issues, seen,
                title="API specification exposed without authentication",
                category="API9:2023 Improper Inventory Management",
                owasp_category="API9:2023 Improper Inventory Management",
                severity="medium", cvss=5.3, affected_url=url, method="GET", parameter="",
                payload="", evidence=f"HTTP {r.status_code}; OpenAPI/Swagger specification lists {count} path(s).",
                request_evidence=f"GET {url}", response_evidence=_redact(body[:220]),
                impact="Exposed API schemas reveal endpoints, parameters, and object models useful for targeted attacks.",
                remediation="Disable production API docs or require authentication and network restrictions.",
                reproduction=f"GET {url} and confirm whether the full API schema is accessible to unauthenticated users.",
                confidence="high",
            )
            # API3: writable sensitive properties in requestBody schemas
            sensitive_props = []
            for p, ops in (paths.items() if isinstance(paths, dict) else []):
                if not isinstance(ops, dict):
                    continue
                for op_name, op in ops.items():
                    if not isinstance(op, dict) or op_name.lower() not in ("post", "put", "patch"):
                        continue
                    rb = op.get("requestBody") or {}
                    content = rb.get("content") or {}
                    for media in content.values():
                        sch = (media or {}).get("schema") or {}
                        ref = sch.get("$ref") or ""
                        sname = ref.rsplit("/", 1)[-1]
                        props = (schemas.get(sname) or {}).get("properties") or sch.get("properties") or {}
                        if isinstance(props, dict):
                            sensitive_props.extend(k for k in props if SENSITIVE_FIELDS.search(str(k)))
            if sensitive_props:
                _add_issue(issues, seen,
                    title="API schema allows client-controlled sensitive object properties (mass assignment hint)",
                    category="API3:2023 Object Property Level Authorization",
                    owasp_category="API3:2023 Object Property Level Authorization",
                    severity="medium", cvss=5.0, affected_url=url, method="POST", parameter="",
                    payload="", evidence=f"Writable schema fields include: {', '.join(sorted(set(sensitive_props))[:10])}. No state-changing request was sent.",
                    request_evidence=f"Passive schema review at {url}", response_evidence="[schema properties reviewed; no POST sent]",
                    impact="If the server binds these properties without authorization checks, clients may alter roles, ownership, or prices.",
                    remediation="Use explicit allowlists for client-writable DTO fields and enforce property-level authorization server-side.",
                    reproduction="Review the corresponding POST/PUT/PATCH handlers in an authorized environment; no write request was sent by the scanner.",
                    confidence="medium",
                )
            break

    # Baseline + JS/HTML path discovery
    r0 = _safe_call(client, "GET", base_url, base_url, scope, budget)
    if r0:
        for path in COMMON_API_PATHS:
            u = _join(base_url, path)
            if _is_in_scope(u, base_url, scope) and u not in seen_paths:
                seen_paths.add(u)
                candidates.append({"url": u, "source": "common", "path": "/" + path, "query": []})
        for m in JS_API_PATH.findall(r0.text or ""):
            if len(seen_paths) >= MAX_CANDIDATE_URLS + 12:
                break
            u = _join(base_url, m)
            if _is_in_scope(u, base_url, scope) and u not in seen_paths:
                seen_paths.add(u)
                candidates.append({"url": u, "source": "js", "path": m, "query": []})
                stats["js_paths"] += 1
    if not spec_found and not candidates and r0 and _ok(r0.text or "", r0.status_code, fallback):
        _add_issue(issues, seen,
            title="API root reachable without exposed specification",
            category="API9:2023 Improper Inventory Management",
            owasp_category="API9:2023 Improper Inventory Management",
            severity="info", cvss=0.0, affected_url=base_url, method="GET", parameter="",
            payload="", evidence=f"HTTP {r0.status_code}; no OpenAPI/Swagger document or discoverable API paths found.",
            request_evidence=f"GET {base_url}", response_evidence=_redact((r0.text or "")[:180]),
            impact="Inventory is incomplete; undocumented or shadow API endpoints may exist.",
            remediation="Maintain an authoritative API inventory and disable undocumented/shadow endpoints.",
            reproduction="Review server routes, gateways, and versioned prefixes in an authorized environment.",
            confidence="low",
        )
    return candidates, stats


def _check_bola(
    client: httpx.Client, base_url: str, scope: dict, fallback: str,
    candidates: List[Dict[str, Any]], budget: _Budget,
    issues: List[Dict[str, Any]], seen: set,
) -> Dict[str, int]:
    stats = {"probes": 0, "findings": 0, "suppressed": 0}
    tested = 0
    for cand in candidates:
        if tested >= MAX_BOLA_URLS:
            break
        if not budget.allowed(2):
            break
        u = cand["url"]
        parsed = urlparse(u)
        q = parse_qs(parsed.query, keep_blank_values=True)
        id_param = None
        if PATH_PARAM.search(cand.get("path") or ""):
            id_param = "(path)"
        else:
            id_param = next((k for k, v in q.items() if k.lower() in ("id", "userid", "orderid", "accountid", "docid", "objectid") and v and re.fullmatch(r"\d{1,9}", v[0])), None)
        if not id_param:
            continue
        first = _sample_path(cand.get("path") or parsed.path, "1") if id_param == "(path)" else u
        sibling = _sample_path(cand.get("path") or parsed.path, "2") if id_param == "(path)" else _with_param(u, id_param, "2")
        full_first = _join(base_url, first) if id_param == "(path)" else first
        full_sibling = _join(base_url, sibling) if id_param == "(path)" else sibling
        r1 = _safe_call(client, "GET", full_first, base_url, scope, budget)
        r2 = _safe_call(client, "GET", full_sibling, base_url, scope, budget)
        if not r1 or not r2:
            continue
        stats["probes"] += 2
        b1, b2 = r1.text or "", r2.text or ""
        if not (_ok(b1, r1.status_code, fallback) and _ok(b2, r2.status_code, fallback)):
            stats["suppressed"] += 1
            continue
        if not (_looks_like_record(b1) and _looks_like_record(b2)):
            stats["suppressed"] += 1
            continue
        if not _records_distinct(b1, b2):
            stats["suppressed"] += 1
            continue
        tested += 1
        stats["findings"] += 1
        _add_issue(issues, seen,
            title="Possible API1 BOLA/IDOR (adjacent object ID returned distinct record)",
            category="API1:2023 Broken Object Level Authorization",
            owasp_category="API1:2023 Broken Object Level Authorization",
            severity="high", cvss=7.5, affected_url=full_sibling, method="GET",
            parameter=id_param, payload="adjacent object id=2",
            evidence=f"HTTP {r1.status_code} vs {r2.status_code}; adjacent object IDs returned distinct records (similarity={_similarity(b1,b2):.2f}).",
            request_evidence=f"GET {full_first[:250]}\nGET {full_sibling[:250]}",
            response_evidence=_redact(b2[:220]),
            impact="Clients may access other users' objects by changing an identifier if ownership is not enforced.",
            remediation="Enforce object-level authorization checks on every API request against the authenticated principal.",
            reproduction=f"Request both {full_first} and {full_sibling} in an authorized test session with two different accounts to verify ownership enforcement.",
            confidence="medium",
        )
    return stats


def _check_auth_and_bfla(
    client: httpx.Client, base_url: str, scope: dict, fallback: str,
    candidates: List[Dict[str, Any]], config: dict, budget: _Budget,
    issues: List[Dict[str, Any]], seen: set,
) -> Dict[str, int]:
    stats = {"probes": 0, "findings": 0, "suppressed": 0}
    auth_headers = dict((config.get("auth") or {}).get("headers") or {})
    auth_cookies = dict((config.get("auth") or {}).get("cookies") or {})
    token = (config.get("auth") or {}).get("bearer_token") or ""
    if token:
        auth_headers["Authorization"] = f"Bearer {token}"
    has_auth = bool(auth_headers or auth_cookies)
    tested = 0
    for cand in candidates:
        if tested >= MAX_AUTH_URLS or not budget.allowed():
            break
        u = cand["url"]
        if not SENSITIVE_PATH.search(cand.get("path") or urlparse(u).path):
            continue
        if not SENSITIVE_PATH.search(cand.get("path") or urlparse(u).path):
            continue
        r = _safe_call(client, "GET", u, base_url, scope, budget)
        if not r:
            continue
        stats["probes"] += 1
        body = r.text or ""
        if not (_ok(body, r.status_code, fallback) and (_is_json(body) or SENSITIVE_FIELDS.search(body))):
            stats["suppressed"] += 1
            continue
        # If auth credentials were configured, compare authenticated vs unauthenticated result
        if has_auth:
            if not budget.allowed():
                break
            authed = _safe_call(client, "GET", u, base_url, scope, budget, headers=auth_headers or None, cookies=auth_cookies or None)
            if authed and authed.status_code in (401, 403) and r.status_code == 200:
                tested += 1
                stats["findings"] += 1
                _add_issue(issues, seen,
                    title="API2/API5 missing authentication on sensitive endpoint (auth differential)",
                    category="API2:2023 Broken Authentication",
                    owasp_category="API2:2023 Broken Authentication",
                    severity="high", cvss=7.5, affected_url=u, method="GET", parameter="",
                    payload="unauthenticated request",
                    evidence=f"Unauthenticated HTTP {r.status_code} returned content while authenticated request returned HTTP {authed.status_code}.",
                    request_evidence=f"GET {u[:250]} (no credentials)",
                    response_evidence=_redact(body[:200]),
                    impact="Sensitive data or privileged functions may be accessible without authentication.",
                    remediation="Require authentication and authorization on every non-public API endpoint by default.",
                    reproduction=f"GET {u} with and without valid credentials in an authorized environment.",
                    confidence="high",
                )
            continue
        tested += 1
        stats["findings"] += 1
        is_admin = bool(re.search(r"(?i)(admin|internal|debug|actuator|config|backup|export)", cand.get("path") or u))
        _add_issue(issues, seen,
            title="Possible missing authentication on sensitive API endpoint" if not is_admin
                  else "Possible unauthenticated administrative API endpoint (BFLA hint)",
            category="API5:2023 Broken Function Level Authorization" if is_admin else "API2:2023 Broken Authentication",
            owasp_category="API5:2023 Broken Function Level Authorization" if is_admin else "API2:2023 Broken Authentication",
            severity="high" if is_admin else "medium", cvss=7.5 if is_admin else 5.3,
            affected_url=u, method="GET", parameter="", payload="",
            evidence=f"HTTP {r.status_code}; sensitive endpoint returned data without configured auth credentials. Manual verification required.",
            request_evidence=f"GET {u[:250]}", response_evidence=_redact(body[:200]),
            impact="May expose protected data or privileged functionality to unauthenticated callers.",
            remediation="Enforce default-deny authentication and function-level authorization on all sensitive endpoints.",
            reproduction=f"GET {u} without credentials in an authorized test environment and confirm data sensitivity.",
            confidence="low",
        )
    return stats


def _check_cors_and_methods(
    client: httpx.Client, base_url: str, scope: dict, budget: _Budget,
    candidates: List[Dict[str, Any]], issues: List[Dict[str, Any]], seen: set,
) -> Dict[str, int]:
    stats = {"probes": 0, "findings": 0}
    checked = 0
    cors_reported = False
    methods_reported = False
    seen_bases = set()
    unique_urls = []
    for cand in candidates + [{"url": _join(base_url, p)} for p in COMMON_API_PATHS]:
        path = urlparse(cand["url"]).path.rstrip("/")
        base_path = re.sub(r"/(?:[0-9]{1,9}|[0-9a-f-]{36})$", "", path, flags=re.I) or path
        if base_path in seen_bases:
            continue
        seen_bases.add(base_path)
        unique_urls.append(_join(base_url, base_path))
        if len(unique_urls) >= MAX_CORS_URLS:
            break
    for u in unique_urls:
        if not budget.allowed():
            break
        r = _safe_call(client, "OPTIONS", u, base_url, scope, budget)
        if not r:
            continue
        stats["probes"] += 1
        checked += 1
        h = {k.lower(): v for k, v in r.headers.items()}
        acao = (h.get("access-control-allow-origin") or "").strip()
        acac = (h.get("access-control-allow-credentials") or "").strip().lower() == "true"
        allow = (h.get("allow") or "").upper()
        arbitrary_reflection = False
        if acao == "*" or (acao and acao.lower() != "https://bughunter.invalid" and acac):
            arbitrary_reflection = True
        elif acao == "https://bughunter.invalid" and budget.allowed():
            # Confirm arbitrary origin reflection with a second distinct foreign origin
            second = _safe_call(client, "OPTIONS", u, base_url, scope, budget,
                                headers={"Origin": "https://bughunter-verify.invalid"})
            if second:
                stats["probes"] += 1
                acao2 = (second.headers.get("access-control-allow-origin") or "").strip()
                arbitrary_reflection = acao2 == "https://bughunter-verify.invalid"
        if arbitrary_reflection and not cors_reported:
            cors_reported = True
            stats["findings"] += 1
            _add_issue(issues, seen,
                title="API permissive CORS preflight response",
                category="API7:2023 Security Misconfiguration",
                owasp_category="API7:2023 Security Misconfiguration",
                severity="medium" if acac else "low", cvss=5.4 if acac else 3.7,
                affected_url=u, method="OPTIONS", parameter="Origin",
                payload="Origin: https://bughunter.invalid",
                evidence=f"ACAO={acao[:120]}, ACAC={acac or 'absent'} on cross-origin preflight (arbitrary origin reflection confirmed).",
                request_evidence=f"OPTIONS {u[:250]} | Origin: https://bughunter.invalid | Access-Control-Request-Method: GET",
                response_evidence=_redact(f"HTTP {r.status_code}; ACAO: {acao}; ACAC: {acac}"),
                impact="Cross-origin browser contexts may read authenticated API responses if credentials/cookies are allowed.",
                remediation="Allowlist trusted origins explicitly and avoid combining wildcard ACAO with allow-credentials.",
                reproduction=f"Send an OPTIONS preflight with a foreign Origin to {u} and review ACAO/ACAC headers.",
                confidence="high",
            )
        if any(m in allow for m in ("DELETE", "PUT", "PATCH", "TRACE")) and not methods_reported:
            methods_reported = True
            _add_issue(issues, seen,
                title="API advertises state-changing or unsafe HTTP methods",
                category="API7:2023 Security Misconfiguration",
                owasp_category="API7:2023 Security Misconfiguration",
                severity="low", cvss=3.1, affected_url=u, method="OPTIONS", parameter="",
                payload="", evidence=f"Allow: {allow[:160]}",
                request_evidence=f"OPTIONS {u[:250]}", response_evidence=f"HTTP {r.status_code}; Allow: {allow[:160]}",
                impact="Unused write methods widen the attack surface if authorization or CSRF controls are weak.",
                remediation="Disable unused HTTP methods and enforce auth/CSRF controls on allowed write methods.",
                reproduction=f"Send OPTIONS {u} and verify which methods are actually permitted.",
                confidence="medium",
            )
    return stats


def _check_resource_limits(
    client: httpx.Client, base_url: str, scope: dict, fallback: str,
    candidates: List[Dict[str, Any]], budget: _Budget,
    issues: List[Dict[str, Any]], seen: set,
) -> Dict[str, int]:
    stats = {"probes": 0, "findings": 0, "suppressed": 0}
    tested = 0
    for cand in candidates:
        if tested >= MAX_LIMIT_URLS or not budget.allowed(2):
            break
        u = cand["url"]
        if "limit=" in urlparse(u).query:
            continue
        if not re.search(r"(?i)(users|orders|items|products|list|search|logs|records|events)", cand.get("path") or u):
            continue
        base = _safe_call(client, "GET", u, base_url, scope, budget)
        if not base or not _ok(base.text or "", base.status_code, fallback):
            continue
        big = _with_param(u, "limit", "10000")
        r = _safe_call(client, "GET", big, base_url, scope, budget)
        if not r:
            continue
        stats["probes"] += 2
        if not _ok(r.text or "", r.status_code, fallback):
            stats["suppressed"] += 1
            continue
        if len(r.text or "") > max(2048, 3 * len(base.text or "")) and _is_json(r.text or ""):
            tested += 1
            stats["findings"] += 1
            _add_issue(issues, seen,
                title="Possible API4 unrestricted resource consumption (large page size accepted)",
                category="API4:2023 Unrestricted Resource Consumption",
                owasp_category="API4:2023 Unrestricted Resource Consumption",
                severity="medium", cvss=5.3, affected_url=big, method="GET", parameter="limit",
                payload="limit=10000",
                evidence=f"HTTP {r.status_code}; response grew from {len(base.text or '')} to {len(r.text or '')} bytes with limit=10000.",
                request_evidence=f"GET {big[:250]}", response_evidence=_redact((r.text or "")[:180]),
                impact="Large unbounded responses can exhaust server, database, or client resources.",
                remediation="Enforce a strict maximum page size, server-side pagination, and rate limiting.",
                reproduction=f"Request {big} in an authorized environment and verify whether the cap is enforced.",
                confidence="medium",
            )
    return stats


def _check_injection_and_errors(
    client: httpx.Client, base_url: str, scope: dict, fallback: str,
    candidates: List[Dict[str, Any]], budget: _Budget,
    issues: List[Dict[str, Any]], seen: set,
) -> Dict[str, int]:
    stats = {"probes": 0, "findings": 0, "suppressed": 0}
    urls = []
    seen_u = set()
    for cand in candidates:
        u = cand["url"]
        q = parse_qs(urlparse(u).query)
        if q and u not in seen_u and not u.split("?", 1)[1].startswith("limit="):
            seen_u.add(u)
            urls.append(u)
    for u in urls[:MAX_INJECTION_URLS]:
        q = parse_qs(urlparse(u).query, keep_blank_values=True)
        pname = next(iter(q.keys()), None)
        if not pname or not budget.allowed(4):
            continue
        baseline = _safe_call(client, "GET", u, base_url, scope, budget)
        if not baseline or not _ok(baseline.text or "", baseline.status_code, fallback):
            stats["suppressed"] += 1
            continue
        base_body = baseline.text or ""
        stats["probes"] += 1
        probe_defs = [
            ("'", "SQLi error / verbose error", SQLI_ERROR_SIGNATURES + list(STACK_SIGNATURES)),
            ("<svg/onload=alert(1)>", "Reflected XSS", None),
            ("{{7*7}}", "SSTI", None),
        ]
        for payload, kind, signatures in probe_defs:
            if not budget.allowed():
                break
            probe = _with_param(u, pname, payload)
            r = _safe_call(client, "GET", probe, base_url, scope, budget)
            if not r:
                continue
            stats["probes"] += 1
            body = r.text or ""
            low = body.lower()
            if _fallback_matches(body, fallback) or (len(body.strip()) < 400 and any(
                k in low for k in ("404", "not found", "no such", "route not found", "does not exist")
            )):
                continue
            if kind == "SQLi error / verbose error" and signatures:
                sig = next((s for s in signatures if s in low and s not in base_body.lower()), None)
                if sig:
                    stats["findings"] += 1
                    _add_issue(issues, seen,
                        title="API SQL error or verbose stack trace disclosure",
                        category="API8:2023 Injection",
                        owasp_category="API8:2023 Injection",
                        severity="medium", cvss=5.3, affected_url=probe, method="GET", parameter=pname,
                        payload=payload, evidence=f"HTTP {r.status_code}; matched error signature '{sig}' (content redacted).",
                        request_evidence=f"GET {probe[:250]}", response_evidence="[error signature matched, content redacted]",
                        impact="Database errors or stack traces reveal internals and may indicate injectable parameters.",
                        remediation="Use parameterized queries, return generic error messages, and disable debug output.",
                        reproduction=f"Send an invalid value in '{pname}' on {u} and check for leaked error details.",
                        confidence="medium",
                    )
            elif kind == "Reflected XSS" and payload in body and payload not in base_body:
                stats["findings"] += 1
                _add_issue(issues, seen,
                    title="API reflected XSS / unsafe HTML reflection",
                    category="API8:2023 Injection",
                    owasp_category="API8:2023 Injection",
                    severity="high", cvss=7.1, affected_url=probe, method="GET", parameter=pname,
                    payload=payload, evidence=f"HTTP {r.status_code}; payload reflected unencoded in API response.",
                    request_evidence=f"GET {probe[:250]}", response_evidence=_redact(body[:200]),
                    impact="Reflected markup rendered as HTML can execute script in a victim browser.",
                    remediation="Encode output contextually, set correct Content-Type, and avoid returning raw HTML in JSON APIs.",
                    reproduction=f"Request {probe} in an authorized browser context.",
                    confidence="medium",
                )
            elif kind == "SSTI" and "49" in body and payload not in body and "49" not in base_body:
                stats["findings"] += 1
                _add_issue(issues, seen,
                    title="API possible server-side template injection (arithmetic probe)",
                    category="API8:2023 Injection",
                    owasp_category="API8:2023 Injection",
                    severity="critical", cvss=9.0, affected_url=probe, method="GET", parameter=pname,
                    payload=payload, evidence=f"HTTP {r.status_code}; template expression evaluated to 49.",
                    request_evidence=f"GET {probe[:250]}", response_evidence=_redact(body[:200]),
                    impact="Evaluated template expressions can escalate to server-side code execution.",
                    remediation="Never render user input as template source; use static templates with autoescaping.",
                    reproduction=f"Request {probe} and confirm arithmetic evaluation.",
                    confidence="medium",
                )
    # API4 passive rate-limit header check (once per scan)
    if candidates and budget.allowed():
        r = _safe_call(client, "GET", candidates[0]["url"], base_url, scope, budget)
        if r and not any(h.lower() in {k.lower() for k in r.headers.keys()} for h in RATE_LIMIT_HEADERS):
            _add_issue(issues, seen,
                title="API responses do not advertise rate-limit headers",
                category="API4:2023 Unrestricted Resource Consumption",
                owasp_category="API4:2023 Unrestricted Resource Consumption",
                severity="info", cvss=0.0, affected_url=candidates[0]["url"], method="GET", parameter="",
                payload="", evidence="No RateLimit / X-RateLimit-* response header observed.",
                request_evidence=f"GET {candidates[0]['url'][:250]}",
                response_evidence="Rate-limit headers absent",
                impact="Absence of advertised quotas may indicate missing throttling; verify server-side enforcement.",
                remediation="Enforce per-client quotas and publish RateLimit headers on API responses.",
                reproduction="Inspect response headers on repeated authorized requests.",
                confidence="low",
            )
    return stats


def run_api_deep(
    base_url: str, config: Optional[dict] = None,
    progress_cb: Optional[Callable[[int, str], None]] = None,
) -> Dict[str, Any]:
    config = config or {}
    scope = config.get("scope") or {}
    pinned_ip = config.get("pinned_ip")
    if not pinned_ip:
        raise ValueError("Validated target IP pin is missing")
    budget = _Budget()
    issues: List[Dict[str, Any]] = []
    seen = set()

    def prog(pct, msg):
        if progress_cb:
            try:
                progress_cb(pct, msg)
            except Exception:
                pass

    with httpx.Client(
        transport=__import__("app.services.pinned_http", fromlist=["PinnedHTTPTransport"]).PinnedHTTPTransport(base_url, pinned_ip),
        follow_redirects=False, timeout=10,
        headers={"User-Agent": "BugHunterPro/0.1 (authorized testing)"},
    ) as client:
        prog(20, "API: baseline reachability and OpenAPI/JS inventory discovery")
        fallback = ""
        baseline_url = base_url if _is_in_scope(base_url, base_url, scope) else next(
            (_join(base_url, p) for p in API_DOC_PATHS + COMMON_API_PATHS
             if _is_in_scope(_join(base_url, p), base_url, scope)), None
        )
        try:
            if baseline_url:
                r0 = client.get(baseline_url, timeout=10, follow_redirects=False)
                fallback = r0.text or ""
            else:
                return {"issues": [], "endpoints": [], "summary": "No in-scope API baseline URL.", "api_stats": {}}
        except Exception as e:
            return {"issues": [{"title": "API target unreachable", "category": "Availability", "owasp_category": "",
                                "severity": "info", "cvss": 0.0, "affected_url": base_url, "method": "GET",
                                "parameter": "", "payload": "", "evidence": str(e),
                                "impact": "Could not connect to target.", "remediation": "Verify URL and authorization.",
                                "reproduction": f"GET {base_url}", "confidence": "high"}],
                    "endpoints": [], "summary": "Target unreachable", "api_stats": {}}

        candidates, disc = _discover_spec_and_paths(client, base_url, scope, fallback, budget, issues, seen)
        prog(40, f"API: discovered {len(candidates)} candidate endpoint(s); checking BOLA and broken auth")
        bola = _check_bola(client, base_url, scope, fallback, candidates, budget, issues, seen)
        auth = _check_auth_and_bfla(client, base_url, scope, fallback, candidates, config, budget, issues, seen)
        prog(60, "API: CORS preflight, methods and resource limits")
        cors = _check_cors_and_methods(client, base_url, scope, budget, candidates, issues, seen)
        limits = _check_resource_limits(client, base_url, scope, fallback, candidates, budget, issues, seen)
        prog(75, "API: injection, verbose errors and safe SSRF indicators")
        inj = _check_injection_and_errors(client, base_url, scope, fallback, candidates, budget, issues, seen)
        ssrf = _check_ssrf(client, base_url, scope, [c["url"] for c in candidates], fallback, issues, seen, budget)
        prog(95, f"API deep complete: {budget.spent} safe probes, {len(issues)} candidate issue(s)")

    sev_order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    issues.sort(key=lambda x: (sev_order.get((x.get("severity") or "info").lower(), 9), -(float(x.get("cvss") or 0))))
    stats = {
        "phase": "API deep", "requests": budget.spent, "candidates": len(candidates), **disc,
        **{f"bola_{k}": v for k, v in bola.items()},
        **{f"auth_{k}": v for k, v in auth.items()},
        **{f"cors_{k}": v for k, v in cors.items()},
        **{f"limits_{k}": v for k, v in limits.items()},
        **{f"inj_{k}": v for k, v in inj.items()},
        **{f"ssrf_{k}": v for k, v in ssrf.items()},
    }
    endpoints = [{"url": c["url"], "method": "GET", "source": c["source"], "has_params": "?" in c["url"]} for c in candidates]
    return {
        "issues": issues, "endpoints": endpoints,
        "summary": f"Discovered {len(candidates)} API endpoint(s); executed {budget.spent} safe GET/OPTIONS probes; found {len(issues)} candidate issue(s).",
        "api_stats": stats,
    }
