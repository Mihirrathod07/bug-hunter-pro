"""W6 advanced web bug-class heuristics (safe, bounded, same-origin GET only).

Covers high-value modern classes from docs/ADVANCED_BUG_CLASS_SUPPLEMENT.md:
- WEB-H-20  Host-header / X-Forwarded-Host poisoning indicators
- WEB-H-18  Web cache poisoning / cache deception indicators
- WEB-B-15  Prototype pollution inert canary (no gadget execution)
- WEB-A-15  CSV / spreadsheet formula injection (inert canary on export URLs)
- WEB-A-14  SSI benign directive expansion (harmless DATE_GMT echo only)
- WEB-B-16  JSONP callback reflection and script-context (XSSI) signals
- WEB-K-09  GraphQL introspection-lite (single low-complexity query)
- WEB-M-10  OAuth/OIDC redirect_uri & state passive review

Safety baseline:
- Pinned transport + same-origin + configured path scope on every request and redirect hop.
- GET only, no state-changing verbs, no external hosts, no email/link delivery, no gadget chains.
- Small fixed request budget; findings are low/medium-confidence candidates requiring manual validation.
"""
import hashlib
import json
import re
import secrets
from typing import Any, Callable, Dict, List, Optional
from urllib.parse import parse_qsl, urlencode, urljoin, urlparse, urlunparse

import httpx

from app.services.scanner_web import _add, _is_in_scope, _fallback_matches
from app.services.w4_advanced import _redact

MAX_REQUESTS = 42
MAX_CANDIDATE_URLS = 6
MAX_CANARY_URLS = 6
PROBE_HOST = "bughunter-probe.invalid"
CANARY_KEY = "bughunter_canary"
CANARY_VALUE = "bhpro_safe_probe_1"
HOST_URL_REF = re.compile(
    r"(?i)(?:https?://" + re.escape(PROBE_HOST) + r"|(?:href|action|src|location|url)\s*[=:]\s*[\"']?[^\s\"'>]*" + re.escape(PROBE_HOST) + r")"
)
CACHE_INDICATOR = re.compile(r"(?i)(public|max-age|s-maxage|immutable|x-cache|cf-cache-status|age|surrogate-control)")
CSV_URL_HINT = re.compile(r"(?i)(export|\.csv|csv|download|report)", re.I)
CALLBACK_PARAM = re.compile(r"(?i)^(callback|jsonp|cb|jsonp_callback|func|function)$")
SENSITIVE_JSON_FIELD = re.compile(
    r"(?i)[\"'](password|passwd|secret|token|api[_-]?key|session|csrf|email|ssn|private[_-]?key)[\"']\s*:"
)
SCRIPT_JSON_ASSIGN = re.compile(r"^\s*(?:window\.|self\.|var\s+|const\s+|let\s+)?[A-Za-z_$][\w$]*\s*=\s*[\{\[]")
SSI_DATE_ECHO = re.compile(
    r"\b(?:Mon|Tue|Wed|Thu|Fri|Sat|Sun),\s+\d{2}\s+(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)\s+\d{4}\s+\d{2}:\d{2}:\d{2}\s+GMT\b"
)
SSI_MARKER = '<!--#echo var="DATE_GMT" -->'
OAUTH_PARAM = re.compile(r"(?i)(redirect_uri|state|response_type|client_id)")
OAUTH_PATH = re.compile(r"(?i)(/oauth|/oidc|/authorize|/login|/signin)")


class _Budget:
    def __init__(self, limit: int = MAX_REQUESTS):
        self.left = limit
        self.spent = 0

    def allowed(self) -> bool:
        return self.left > 0

    def take(self):
        self.left -= 1
        self.spent += 1


def _safe_get(
    client: httpx.Client,
    url: str,
    base_url: str,
    scope: dict,
    budget: _Budget,
    stats: Dict[str, int],
    headers: Optional[dict] = None,
) -> Optional[httpx.Response]:
    """GET with pinned transport, exact scope enforcement and safe redirect handling."""
    if not budget.allowed() or not _is_in_scope(url, base_url, scope):
        return None
    budget.take()
    stats["requests"] += 1
    try:
        resp = client.get(url, timeout=8, follow_redirects=False, headers=headers)
    except Exception:
        stats["errors"] += 1
        return None
    if resp.status_code in (301, 302, 303, 307, 308):
        location = resp.headers.get("location")
        if location and not _is_in_scope(urljoin(_resp_url(resp, url), location), base_url, scope):
            stats["blocked"] += 1
            return None
    return resp


def _with_query(url: str, updates: Dict[str, str]) -> str:
    parts = urlparse(url)
    pairs = parse_qsl(parts.query, keep_blank_values=True)
    keys = {k.lower() for k in updates}
    pairs = [(k, v) for k, v in pairs if k.lower() not in keys]
    pairs.extend(updates.items())
    return urlunparse(parts._replace(query=urlencode(pairs)))


def _resp_url(resp: httpx.Response, fallback: str = "") -> str:
    try:
        return str(resp.url)
    except RuntimeError:
        return fallback


def _body_digest(resp: Optional[httpx.Response]) -> str:
    if resp is None:
        return ""
    return hashlib.sha256(resp.content or b"").hexdigest()[:16]


def _candidate_urls(urls: List[str], base_url: str, scope: dict, limit: int = MAX_CANDIDATE_URLS) -> List[str]:
    out: List[str] = []
    seen = set()
    for url in urls:
        if url in seen or not _is_in_scope(url, base_url, scope):
            continue
        parsed = urlparse(url)
        if parsed.path.lower().endswith((".css", ".js", ".png", ".jpg", ".svg", ".ico", ".woff", ".woff2")):
            continue
        seen.add(url)
        out.append(url)
        if len(out) >= limit:
            break
    return out


def _issue(
    title: str,
    category: str,
    owasp: str,
    severity: str,
    cvss: float,
    affected_url: str,
    parameter: str,
    payload: str,
    evidence: str,
    impact: str,
    remediation: str,
    confidence: str = "low",
    method: str = "GET",
    response_evidence: str = "",
) -> Dict[str, Any]:
    return {
        "title": title,
        "category": category,
        "owasp_category": owasp,
        "severity": severity,
        "cvss": cvss,
        "affected_url": affected_url,
        "method": method,
        "parameter": parameter,
        "payload": _redact(payload, 180),
        "evidence": _redact(evidence, 400),
        "request_evidence": _redact(f"GET {affected_url[:220]}" + (f" | {parameter}={payload}" if parameter else ""), 260),
        "response_evidence": _redact(response_evidence, 260),
        "impact": impact,
        "remediation": remediation,
        "reproduction": _redact(
            f"Send a single authorized GET to {affected_url[:200]} with the benign marker and compare the response.",
            300,
        ),
        "confidence": confidence,
    }


def _check_host_header(
    client: httpx.Client, base_url: str, scope: dict, budget: _Budget,
    stats: Dict[str, int], baseline: Optional[httpx.Response],
    issues: List[Dict[str, Any]], seen: set, fallback_body: str,
) -> int:
    hits = 0
    variants = [
        ("Host", {"Host": PROBE_HOST}),
        ("X-Forwarded-Host", {"X-Forwarded-Host": PROBE_HOST}),
    ]
    for name, headers in variants:
        if not budget.allowed():
            break
        resp = _safe_get(client, base_url, base_url, scope, budget, stats, headers=headers)
        if resp is None or resp.status_code >= 500:
            continue
        body = resp.text or ""
        location = resp.headers.get("location", "")
        reflected = bool(HOST_URL_REF.search(body) or HOST_URL_REF.search(location))
        if not reflected or _fallback_matches(body, fallback_body):
            continue
        hits += 1
        sev = "high" if resp.status_code in (301, 302, 303, 307, 308) else "medium"
        _add(issues, seen, _issue(
            title=f"Host-header poisoning indicator ({name} reflected)",
            category="Security Misconfiguration",
            owasp="A05:2021 Security Misconfiguration / CWE-20, CWE-444",
            severity=sev, cvss=7.1 if sev == "high" else 5.4,
            affected_url=base_url, parameter=name, payload=PROBE_HOST,
            evidence=f"Controlled test host '{PROBE_HOST}' appeared in an absolute URL or Location header after {name} override (HTTP {resp.status_code}). No link or message was delivered.",
            impact="Attacker-controlled Host/X-Forwarded-Host values may generate poisoned absolute links (e.g. password-reset URLs) or redirect victims to a malicious origin.",
            remediation="Validate Host and forwarded-host headers against a strict origin allowlist and generate absolute links from a trusted configured base URL.",
            confidence="low",
            response_evidence=(location or body[:220]),
        ))
    return hits


def _check_cache(
    client: httpx.Client, base_url: str, scope: dict, budget: _Budget,
    stats: Dict[str, int], baseline: Optional[httpx.Response],
    responses_seen: List[httpx.Response], issues: List[Dict[str, Any]], seen: set,
    fallback_body: str,
) -> int:
    hits = 0
    if baseline is None:
        return hits
    headers = {k.lower(): v for k, v in baseline.headers.items()}
    cacheable = bool(CACHE_INDICATOR.search(
        " ".join(f"{k}:{v}" for k, v in headers.items() if k in (
            "cache-control", "age", "x-cache", "cf-cache-status", "surrogate-control",
        ))
    ))
    has_cookie = "set-cookie" in headers
    vary = headers.get("vary", "").lower()
    if cacheable and has_cookie and "cookie" not in vary:
        hits += 1
        _add(issues, seen, _issue(
            title="Cacheable response sets cookies without varying on Cookie",
            category="Security Misconfiguration",
            owasp="A02:2025 Cache & Configuration Weakness / CWE-524",
            severity="medium", cvss=5.4, affected_url=base_url,
            parameter="Cache-Control / Vary / Set-Cookie", payload="",
            evidence="A response with caching indicators also sets a cookie while Vary does not include Cookie; shared caches may mix user-specific responses.",
            impact="Potential web cache deception or cross-user leakage of personalized responses (manual verification required).",
            remediation="Set Cache-Control: private/no-store for authenticated or cookie-dependent responses, or include Cookie in Vary.",
            confidence="low",
            response_evidence=f"Cache-Control={headers.get('cache-control', '')[:80]}, Vary={headers.get('vary', '(absent)')[:80]}, Set-Cookie present (value redacted)",
        ))
    if cacheable and budget.allowed():
        canary = secrets.token_hex(6)
        probe = _safe_get(
            client, base_url, base_url, scope, budget, stats,
            headers={"X-BHPRO-Canary": canary},
        )
        clean = _safe_get(client, base_url, base_url, scope, budget, stats)
        if (
            probe is not None and clean is not None
            and probe.status_code == clean.status_code
            and _body_digest(probe) != _body_digest(clean)
            and not _fallback_matches(probe.text or "", fallback_body)
        ):
            hits += 1
            _add(issues, seen, _issue(
                title="Potential unkeyed-header cache poisoning indicator",
                category="Security Misconfiguration",
                owasp="A02:2025 Cache & Configuration Weakness / CWE-524",
                severity="medium", cvss=5.4, affected_url=base_url,
                parameter="X-BHPRO-Canary", payload=canary,
                evidence="A benign custom header changed the cached response body on a cacheable URL. No manipulated content was served to other users.",
                impact="If the cache ignores this header as a cache key, an attacker may be able to store attacker-influenced responses for other visitors.",
                remediation="Key caches on all headers that influence the response, normalize cache keys strictly, and avoid reflecting unkeyed headers into cached bodies.",
                confidence="low",
                response_evidence=f"body_sha256: {_body_digest(probe)} vs clean {_body_digest(clean)}",
            ))
    for resp in responses_seen[:12]:
        rh = {k.lower(): v for k, v in resp.headers.items()}
        ct = rh.get("content-type", "").lower()
        cc = rh.get("cache-control", "").lower()
        path = urlparse(_resp_url(resp, base_url)).path or ""
        if "public" in cc and path.lower().endswith((".css", ".js", ".png", ".jpg", ".svg")) and (
            "text/html" in ct or SENSITIVE_JSON_FIELD.search(resp.text or "")
        ):
            hits += 1
            _add(issues, seen, _issue(
                title="Cacheable static path serves dynamic/sensitive content (cache deception indicator)",
                category="Security Misconfiguration",
                owasp="A02:2025 Cache & Configuration Weakness / CWE-524",
                severity="medium", cvss=5.3, affected_url=_resp_url(resp, base_url),
                parameter="Cache-Control", payload="",
                evidence="A path ending in a static asset extension is served as public-cacheable dynamic content.",
                impact="Caches or CDNs configured by extension may store and serve sensitive responses to unauthorized users.",
                remediation="Do not serve dynamic/sensitive content under static-asset URL patterns; set Cache-Control: private/no-store.",
                confidence="low",
            ))
    return hits


def _check_prototype_pollution(
    client: httpx.Client, base_url: str, scope: dict, budget: _Budget,
    stats: Dict[str, int], urls: List[str],
    issues: List[Dict[str, Any]], seen: set,
) -> int:
    hits = 0
    for url in urls[:MAX_CANARY_URLS]:
        if not budget.allowed():
            break
        probe_url = _with_query(url, {f"__proto__[{CANARY_KEY}]": CANARY_VALUE})
        if not _is_in_scope(probe_url, base_url, scope):
            continue
        resp = _safe_get(client, probe_url, base_url, scope, budget, stats)
        if resp is None or resp.status_code >= 400:
            continue
        body = resp.text or ""
        # Remove verbatim echoes of the submitted URL/query; any remaining canary
        # indicates it was parsed into the response structure rather than echoed raw.
        stripped = body
        query = urlparse(probe_url).query
        for echo in (probe_url, query, query.replace("+", "%20")):
            stripped = stripped.replace(echo, "")
        has_key = (CANARY_KEY in stripped or CANARY_VALUE in stripped) and (
            "__proto__" in stripped or "constructor" in stripped or "{" in stripped
        )
        if has_key:
            hits += 1
            _add(issues, seen, _issue(
                title="Prototype pollution inert canary reflected into response",
                category="Injection",
                owasp="A05:2025 Injection / CWE-1321, CWE-915",
                severity="medium", cvss=5.9, affected_url=url,
                parameter=f"__proto__[{CANARY_KEY}]", payload=CANARY_VALUE,
                evidence="An inert __proto__ canary appeared in parsed response structure rather than only in the submitted URL. No gadget chain or auth bypass was attempted.",
                impact="Unsafe object merging may allow prototype pollution; security impact depends on reachable sinks and must be manually proven.",
                remediation="Reject __proto__, constructor and prototype keys from untrusted input and use null-prototype objects or safe deep-merge libraries.",
                confidence="low",
                response_evidence=body[:220],
            ))
    return hits


def _check_csv_formula(
    client: httpx.Client, base_url: str, scope: dict, budget: _Budget,
    stats: Dict[str, int], urls: List[str],
    issues: List[Dict[str, Any]], seen: set,
) -> int:
    hits = 0
    export_urls = [
        u for u in urls
        if CSV_URL_HINT.search(urlparse(u).path + "?" + urlparse(u).query)
        and not urlparse(u).path.lower().endswith((".js", ".css", ".png", ".svg"))
    ][:MAX_CANARY_URLS]
    for url in export_urls:
        if not budget.allowed():
            break
        marker = "=BH_PROBE_SAFE"
        parts = urlparse(url)
        params = parse_qsl(parts.query, keep_blank_values=True)
        if params:
            k, _v = params[0]
            pairs = [(k, marker)] + params[1:]
        else:
            pairs = [("q", marker)]
        probe_url = urlunparse(parts._replace(query=urlencode(pairs)))
        if not _is_in_scope(probe_url, base_url, scope):
            continue
        resp = _safe_get(client, probe_url, base_url, scope, budget, stats)
        if resp is None or resp.status_code >= 400:
            continue
        body = resp.text or ""
        ct = (resp.headers.get("content-type") or "").lower()
        is_csv = (
            "text/csv" in ct or "application/csv" in ct or "ms-excel" in ct
            or ("," in body and "\n" in body and len(body.splitlines()) >= 2)
        )
        if not is_csv:
            continue
        unescaped = bool(re.search(r'(?:^|[,\n])(?:"?' + re.escape(marker) + r'"?)', body))
        if unescaped:
            hits += 1
            _add(issues, seen, _issue(
                title="CSV formula injection (unescaped formula marker in export)",
                category="Injection",
                owasp="A05:2025 Injection / CWE-1236",
                severity="medium", cvss=5.4, affected_url=url,
                parameter=parts.query.split("=", 1)[0] or "q" if parts.query else "q",
                payload=marker,
                evidence="A benign formula-prefixed canary was reflected unescaped into a CSV/export response.",
                impact="If exported and opened in a spreadsheet, attacker-controlled cells may be interpreted as formulas.",
                remediation="Prefix cells beginning with =, +, -, @, tab or CR with a single quote or escape them before export, and set Content-Disposition/Content-Type safely.",
                confidence="medium",
                response_evidence=body[:220],
            ))
    return hits


def _check_ssi_esi(
    client: httpx.Client, base_url: str, scope: dict, budget: _Budget,
    stats: Dict[str, int], urls: List[str], baseline_body: str,
    issues: List[Dict[str, Any]], seen: set,
) -> int:
    hits = 0
    baseline_has_date = bool(SSI_DATE_ECHO.search(baseline_body))
    for url in urls[:4]:
        if not budget.allowed():
            break
        parts = urlparse(url)
        params = parse_qsl(parts.query, keep_blank_values=True)
        if not params:
            continue
        k, _v = params[0]
        probe_url = urlunparse(parts._replace(query=urlencode([(k, SSI_MARKER)] + params[1:])))
        if not _is_in_scope(probe_url, base_url, scope):
            continue
        resp = _safe_get(client, probe_url, base_url, scope, budget, stats)
        if resp is None or resp.status_code >= 400:
            continue
        body = resp.text or ""
        if SSI_MARKER not in body and SSI_DATE_ECHO.search(body) and not baseline_has_date:
            hits += 1
            _add(issues, seen, _issue(
                title="SSI directive expansion observed (harmless DATE_GMT echo)",
                category="Injection",
                owasp="A05:2025 Injection / CWE-611, CWE-74",
                severity="medium", cvss=6.5, affected_url=url,
                parameter=k, payload=SSI_MARKER,
                evidence="A benign server-side include date-echo directive submitted in a parameter was expanded by the server instead of returned literally. No file read or command execution was attempted.",
                impact="Server-side include processing on user input can escalate to local file inclusion or command execution if more powerful directives are reachable.",
                remediation="Disable SSI/ESI processing on user-controlled input and encode/escape template directive delimiters.",
                confidence="low",
                response_evidence=_redact(body[:220], 200),
            ))
    return hits


def _check_jsonp_xssi(
    client: httpx.Client, base_url: str, scope: dict, budget: _Budget,
    stats: Dict[str, int], urls: List[str], responses_seen: List[httpx.Response],
    issues: List[Dict[str, Any]], seen: set,
) -> int:
    hits = 0
    for resp in responses_seen[:12]:
        ct = (resp.headers.get("content-type") or "").lower()
        body = resp.text or ""
        if ("javascript" in ct or "ecmascript" in ct) and SCRIPT_JSON_ASSIGN.match(body) and SENSITIVE_JSON_FIELD.search(body):
            hits += 1
            _add(issues, seen, _issue(
                title="Sensitive JSON served in script context (XSSI candidate)",
                category="Information Disclosure",
                owasp="A05:2025 Injection / CWE-200, CWE-79",
                severity="medium", cvss=5.4, affected_url=_resp_url(resp, base_url),
                parameter="Content-Type", payload="",
                evidence="A script-content-type response contains a JSON-like object with sensitive field names; cross-site script inclusion may expose it.",
                impact="External pages may include the script URL and read assigned JSON data cross-origin.",
                remediation="Serve JSON with application/json and X-Content-Type-Options: nosniff; require authentication and enforce same-origin checks.",
                confidence="low",
                response_evidence="[REDACTED] sensitive field names observed in script-context JSON object",
            ))
    for url in urls[:MAX_CANARY_URLS]:
        if not budget.allowed():
            break
        parts = urlparse(url)
        params = parse_qsl(parts.query, keep_blank_values=True)
        cb = next((k for k, _ in params if CALLBACK_PARAM.match(k)), None)
        if not cb:
            continue
        cb_name = "BHProSafeCb123"
        probe_url = _with_query(url, {cb: cb_name})
        if not _is_in_scope(probe_url, base_url, scope):
            continue
        resp = _safe_get(client, probe_url, base_url, scope, budget, stats)
        if resp is None or resp.status_code >= 400:
            continue
        body = (resp.text or "").strip()
        ct = (resp.headers.get("content-type") or "").lower()
        if body.startswith(cb_name + "(") and ("javascript" in ct or "json" in ct or body.endswith(")")):
            hits += 1
            _add(issues, seen, _issue(
                title="JSONP callback reflection (XSSI / callback abuse candidate)",
                category="Injection",
                owasp="A05:2025 Injection / CWE-200, CWE-79",
                severity="medium", cvss=5.4, affected_url=url,
                parameter=cb, payload=cb_name,
                evidence="A caller-controlled JSONP callback name was reflected as executable JavaScript.",
                impact="Cross-site script inclusion can expose JSONP data or enable callback-based script injection if callback names are not strictly validated.",
                remediation="Avoid JSONP; use CORS with an origin allowlist, or restrict callbacks to a strict identifier allowlist with JSON/JS escaping.",
                confidence="medium",
                response_evidence=body[:220],
            ))
    return hits


def _check_graphql(
    client: httpx.Client, base_url: str, scope: dict, budget: _Budget,
    stats: Dict[str, int], issues: List[Dict[str, Any]], seen: set,
) -> int:
    url = urljoin(base_url, "/graphql")
    if not budget.allowed() or not _is_in_scope(url, base_url, scope):
        return 0
    resp = _safe_get(client, _with_query(url, {"query": "{__typename}"}), base_url, scope, budget, stats)
    if resp is None or resp.status_code != 200:
        return 0
    body = (resp.text or "").strip()
    try:
        data = json.loads(body)
    except Exception:
        return 0
    if not isinstance(data, dict):
        return 0
    is_gql = ("__typename" in body or "__schema" in body) and ("data" in data or "errors" in data)
    if not is_gql:
        return 0
    introspection = "__schema" in body
    _add(issues, seen, _issue(
        title="GraphQL introspection/typename query accepted without restriction",
        category="Security Misconfiguration",
        owasp="A06:2025 Resource & Misconfiguration / CWE-770",
        severity="low" if introspection else "info", cvss=3.7 if introspection else 0.0,
        affected_url=url, parameter="query", payload="{__typename}",
        evidence="A single low-complexity GraphQL query succeeded"
        + (" and __schema introspection data was returned" if introspection else " with __typename resolution")
        + ". No depth or batch amplification was attempted.",
        impact="Exposed schema/typename information aids attacker reconnaissance; unrestricted complex queries may enable resource exhaustion.",
        remediation="Disable introspection in production unless required, enforce query depth/complexity limits and authorization on every field.",
        confidence="medium",
        response_evidence=body[:220],
    ))
    return 1


def _check_oauth_passive(
    urls: List[str], base_url: str, scope: dict,
    issues: List[Dict[str, Any]], seen: set,
) -> int:
    hits = 0
    checked = 0
    for url in urls:
        if checked >= 6:
            break
        if not _is_in_scope(url, base_url, scope) or not OAUTH_PATH.search(urlparse(url).path or ""):
            continue
        params = dict(parse_qsl(urlparse(url).query, keep_blank_values=True))
        if not OAUTH_PARAM.search(" ".join(params)):
            continue
        checked += 1
        redirect = params.get("redirect_uri", "") or params.get("redirect", "")
        response_type = (params.get("response_type") or "").lower()
        if response_type == "code" and not params.get("state"):
            hits += 1
            _add(issues, seen, _issue(
                title="OAuth authorization URL missing state parameter",
                category="Broken Authentication",
                owasp="A07:2021 Identification and Authentication Failures / CWE-287",
                severity="medium", cvss=5.4, affected_url=url.split("?")[0],
                parameter="state", payload="",
                evidence="An in-scope authorization-code flow URL was observed without a state parameter (passive review; no token exchange performed).",
                impact="Absence of state can permit CSRF/login-CSRF against the OAuth flow.",
                remediation="Generate a cryptographically random state value per authorization request, bind it to the session, and verify it on callback.",
                confidence="medium",
            ))
        if "*" in redirect or re.search(r"(?i)https?://(localhost|127\.0\.0\.1)\b", redirect) and urlparse(base_url).hostname not in ("localhost", "127.0.0.1"):
            hits += 1
            _add(issues, seen, _issue(
                title="OAuth redirect_uri permits wildcard or loopback target",
                category="Broken Authentication",
                owasp="A07:2021 Identification and Authentication Failures / CWE-601",
                severity="medium", cvss=6.1, affected_url=url.split("?")[0],
                parameter="redirect_uri", payload="",
                evidence="An in-scope OAuth URL contained a wildcard or loopback redirect_uri (passive observation; no authorization request was sent).",
                impact="Overly broad redirect_uri validation can enable authorization-code theft.",
                remediation="Use exact-match allowlisting of registered redirect URIs and reject wildcards and user-controlled hosts.",
                confidence="medium",
            ))
    return hits


def run_w6_advanced(
    client: httpx.Client,
    base_url: str,
    urls: List[str],
    responses_seen: List[httpx.Response],
    baseline: Optional[httpx.Response],
    html_samples: List[Any],
    issues: List[Dict[str, Any]],
    seen: set,
    scope: dict,
    progress_cb: Optional[Callable[[int, str], None]] = None,
) -> Dict[str, int]:
    """Run bounded W6 advanced class checks and return per-class counters."""
    budget = _Budget()
    stats = {
        "requests": 0, "blocked": 0, "errors": 0,
        "host": 0, "cache": 0, "proto": 0, "csv": 0,
        "ssi": 0, "jsonp": 0, "graphql": 0, "oauth": 0,
    }
    fallback_body = html_samples[0][1] if html_samples and isinstance(html_samples[0], (tuple, list)) else ""
    candidates = _candidate_urls(urls, base_url, scope)
    param_urls = [u for u in candidates if "?" in urlparse(u).query or "=" in urlparse(u).query]

    def prog(msg: str):
        if progress_cb:
            try:
                progress_cb(97, msg)
            except Exception:
                pass

    try:
        stats["host"] = _check_host_header(client, base_url, scope, budget, stats, baseline, issues, seen, fallback_body)
    except Exception:
        pass
    prog("W6 advanced: host-header & cache review")
    try:
        stats["cache"] = _check_cache(client, base_url, scope, budget, stats, baseline, responses_seen, issues, seen, fallback_body)
    except Exception:
        pass
    try:
        stats["proto"] = _check_prototype_pollution(client, base_url, scope, budget, stats, param_urls, issues, seen)
    except Exception:
        pass
    try:
        stats["csv"] = _check_csv_formula(client, base_url, scope, budget, stats, candidates, issues, seen)
    except Exception:
        pass
    try:
        baseline_body = baseline.text if baseline is not None else fallback_body
        stats["ssi"] = _check_ssi_esi(client, base_url, scope, budget, stats, param_urls, baseline_body, issues, seen)
    except Exception:
        pass
    prog("W6 advanced: injection, script-context & protocol review")
    try:
        stats["jsonp"] = _check_jsonp_xssi(client, base_url, scope, budget, stats, param_urls, responses_seen, issues, seen)
    except Exception:
        pass
    try:
        stats["graphql"] = _check_graphql(client, base_url, scope, budget, stats, issues, seen)
    except Exception:
        pass
    try:
        stats["oauth"] = _check_oauth_passive(candidates + urls[:40], base_url, scope, issues, seen)
    except Exception:
        pass
    stats["findings"] = sum(stats[k] for k in ("host", "cache", "proto", "csv", "ssi", "jsonp", "graphql", "oauth"))
    return stats
