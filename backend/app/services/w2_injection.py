"""W2 deep injection checks (XSS contexts, SQLi boolean/error, SSTI, CRLF, header/DOM heuristics).

All payloads are non-destructive proof-of-concept strings. Requests are bounded and
same-origin scope is enforced by the caller.
"""
from typing import Any, Callable, Dict, List, Optional
from urllib.parse import parse_qs, urlencode, urlparse, urlunparse
import difflib
import re
import httpx

from app.services.scanner_web import _add, _is_in_scope

XSS_CONTEXT_PAYLOADS = [
    ("html", "<svg/onload=alert(1)>"),
    ("attribute-double-quote", '"><svg/onload=alert(1)>'),
    ("attribute-single-quote", "'><svg/onload=alert(1)>"),
    ("script-context", "';alert(1)//"),
    ("comment-breakout", "--><svg/onload=alert(1)>"),
]
SSTI_PAYLOADS = [("jinja/twig", "{{7*7}}"), ("velocity/el", "${7*7}"), ("erb/jsp", "<%= 7*7 %>")]
SQLI_ERROR_SIGNATURES = [
    "sql syntax", "you have an error in your sql", "unclosed quotation mark",
    "incorrect syntax near", "mysql", "sqlite", "postgresql", "psql:", "pg_query",
    "psycopg2", "ora-0", "sqlstate", "odbc", "pdoexception", "java.sql",
    "org.hibernate", "microsoft ole db", "near \"", "syntax error at or near",
]
OTHER_ERROR_SIGNATURES = [
    ("command injection indicator", ["sh: 1:", "/bin/sh:", "cmd.exe", "command not found"]),
    ("XPath/LDAP error indicator", ["xpath", "ldap_search", "invalid ldap filter"]),
    ("XML parser error indicator", ["xmlparse", "unexpected end of xml", "saxparseexception"]),
]
REDIRECT_PARAMS = {"next", "url", "redirect", "return", "returnurl", "continue", "dest", "destination", "r", "path", "goto"}
DOM_SOURCES = ["location.hash", "location.search", "document.referrer", "window.name", "document.cookie", "postMessage"]
DOM_SINKS = ["innerHTML", "outerHTML", "document.write", "document.writeln", "insertAdjacentHTML", "eval(", "new Function(", "dangerouslySetInnerHTML", "setAttribute('href'"]

MAX_URLS = 12
MAX_PARAMS_PER_URL = 4


def _with_param(url: str, name: str, new_value: str) -> str:
    parsed = urlparse(url)
    params = parse_qs(parsed.query, keep_blank_values=True)
    params[name] = [new_value]
    flat = {k: (v[0] if v else "") for k, v in params.items()}
    return urlunparse(parsed._replace(query=urlencode(flat)))


def _similarity(a: str, b: str) -> float:
    if a == b:
        return 1.0
    if not a or not b:
        return 0.0
    return difflib.SequenceMatcher(None, a[:4000], b[:4000], autojunk=False).ratio()


def deep_xss(client: httpx.Client, url: str, issues: List[Dict[str, Any]], seen: set):
    parsed = urlparse(url)
    params = parse_qs(parsed.query, keep_blank_values=True)
    if not params:
        return
    for name in list(params.keys())[:MAX_PARAMS_PER_URL]:
        for context, payload in XSS_CONTEXT_PAYLOADS:
            test_url = _with_param(url, name, payload)
            try:
                r = client.get(test_url, timeout=8, follow_redirects=False)
                body = r.text or ""
                ct = (r.headers.get("content-type") or "").lower()
                if payload not in body or ("html" not in ct and "<" not in body[:300].lower()):
                    continue
                _add(issues, seen, {
                    "title": f"Reflected XSS ({context} context)",
                    "category": "Cross-Site Scripting",
                    "owasp_category": "A03:2021 Injection",
                    "severity": "high", "cvss": 7.1,
                    "affected_url": test_url, "method": "GET", "parameter": name, "payload": payload,
                    "evidence": f"Payload reflected unencoded in HTTP {r.status_code} HTML response; context={context}.",
                    "request_evidence": f"GET {test_url}",
                    "response_evidence": body[:300],
                    "impact": "Attacker-controlled script may execute in victim browser context.",
                    "remediation": "Use context-aware output encoding, trusted templating, and a strict CSP.",
                    "reproduction": f"Request with parameter '{name}' set to {payload}.",
                    "confidence": "medium",
                })
                break
            except Exception:
                continue
        # Server-side template injection (safe arithmetic probe)
        for engine, payload in SSTI_PAYLOADS:
            test_url = _with_param(url, name, payload)
            try:
                r = client.get(test_url, timeout=8, follow_redirects=False)
                body = r.text or ""
                if "49" in body and payload not in body:
                    _add(issues, seen, {
                        "title": f"Possible Server-Side Template Injection ({engine} probe evaluated)",
                        "category": "Injection",
                        "owasp_category": "A03:2021 Injection",
                        "severity": "critical", "cvss": 9.0,
                        "affected_url": test_url, "method": "GET", "parameter": name, "payload": payload,
                        "evidence": f"Template expression {payload} was evaluated to 49 in HTTP {r.status_code} response.",
                        "request_evidence": f"GET {test_url}",
                        "response_evidence": body[:300],
                        "impact": "Template injection can lead to remote code execution and data disclosure.",
                        "remediation": "Never render user input as template source; use sandboxed templates and strict input validation.",
                        "reproduction": f"Submit {payload} in parameter '{name}' and observe arithmetic evaluation.",
                        "confidence": "medium",
                    })
                    break
            except Exception:
                continue


def deep_sqli(client: httpx.Client, url: str, issues: List[Dict[str, Any]], seen: set):
    parsed = urlparse(url)
    params = parse_qs(parsed.query, keep_blank_values=True)
    if not params:
        return
    for name in list(params.keys())[:MAX_PARAMS_PER_URL]:
        original = (params.get(name) or [""])[0]
        if not original or len(original) > 120:
            continue
        # Error-based (expanded DBMS signatures)
        for payload in ["'", '"', "' OR '1'='1", "1' ORDER BY 1--", ") OR 1=1--"]:
            test_url = _with_param(url, name, payload)
            try:
                r = client.get(test_url, timeout=8, follow_redirects=False)
                body = (r.text or "").lower()
                hit = next((s for s in SQLI_ERROR_SIGNATURES if s in body), None)
                if hit:
                    _add(issues, seen, {
                        "title": "SQL Injection (DBMS error signature)",
                        "category": "SQL Injection", "owasp_category": "A03:2021 Injection",
                        "severity": "high", "cvss": 8.2,
                        "affected_url": test_url, "method": "GET", "parameter": name, "payload": payload,
                        "evidence": f"Error signature '{hit}' observed in HTTP {r.status_code} response.",
                        "request_evidence": f"GET {test_url}",
                        "response_evidence": f"Matched signature: {hit}",
                        "impact": "Database structure/data may be exposed or manipulated.",
                        "remediation": "Use parameterized queries/prepared statements; suppress verbose DB errors.",
                        "reproduction": f"Set '{name}' to {payload} and observe DBMS error.",
                        "confidence": "medium",
                    })
                    break
            except Exception:
                continue
        # Boolean-based differential (safe, read-only boolean predicates)
        try:
            base = client.get(url, timeout=8, follow_redirects=False)
            true_url = _with_param(url, name, f"{original}' AND '1'='1")
            false_url = _with_param(url, name, f"{original}' AND '1'='2")
            rt = client.get(true_url, timeout=8, follow_redirects=False)
            rf = client.get(false_url, timeout=8, follow_redirects=False)
            bt, bf, bb = base.text or "", rt.text or "", rf.text or ""
            if any(s in (bt + bt).lower() for s in ["sql syntax", "unclosed quotation", "sqlstate", "ora-0"]):
                continue
            sim_t = _similarity(bb, bt)
            sim_f = _similarity(bb, bf)
            sim_tf = _similarity(bt, bf)
            len_delta = abs(len(bt) - len(bf))
            suspicious = (
                (rt.status_code != rf.status_code)
                or (sim_t >= 0.90 and sim_f <= 0.80)
                or (sim_tf <= 0.80 and (len_delta > 40 or sim_t >= sim_f + 0.15))
                or (len_delta > 40 and sim_t >= 0.85 and sim_f < sim_t - 0.10)
            )
            if suspicious:
                _add(issues, seen, {
                    "title": "Possible Boolean-Based SQL Injection (response differential)",
                    "category": "SQL Injection", "owasp_category": "A03:2021 Injection",
                    "severity": "high", "cvss": 8.1,
                    "affected_url": true_url, "method": "GET", "parameter": name,
                    "payload": f"{original}' AND '1'='1  vs  {original}' AND '1'='2",
                    "evidence": (f"Baseline(len={len(bb)}, status={base.status_code}) vs "
                                 f"TRUE(len={len(bt)}, status={rt.status_code}, sim={sim_t:.2f}) vs "
                                 f"FALSE(len={len(bf)}, status={rf.status_code}, sim={sim_f:.2f})."),
                    "request_evidence": f"GET {url}\nGET {true_url}\nGET {false_url}",
                    "response_evidence": f"TRUE prefix={bt[:160]!r}\nFALSE prefix={bf[:160]!r}",
                    "impact": "Boolean-blind SQL injection may allow data extraction via true/false oracle.",
                    "remediation": "Use parameterized queries and uniform error/response handling.",
                    "reproduction": f"Compare responses for '{name}' with AND '1'='1 vs AND '1'='2.",
                    "confidence": "medium",
                })
        except Exception:
            continue
        # Passive other-injection error indicators
        try:
            r = client.get(_with_param(url, name, "'"), timeout=8, follow_redirects=False)
            body = (r.text or "").lower()
            for label, sigs in OTHER_ERROR_SIGNATURES:
                hit = next((s for s in sigs if s in body), None)
                if hit:
                    _add(issues, seen, {
                        "title": f"Possible {label}",
                        "category": "Injection", "owasp_category": "A03:2021 Injection",
                        "severity": "medium", "cvss": 5.3,
                        "affected_url": url, "method": "GET", "parameter": name, "payload": "'",
                        "evidence": f"Response contained '{hit}' after meta-character probe; requires manual validation.",
                        "request_evidence": f"GET {_with_param(url, name, chr(39))}",
                        "response_evidence": (r.text or "")[:250],
                        "impact": "Backend interpreter errors may indicate command/XPath/LDAP injection.",
                        "remediation": "Avoid passing untrusted input to interpreters; use safe APIs and parameterized calls.",
                        "reproduction": "Send a single quote or shell meta-character and inspect backend error output.",
                        "confidence": "low",
                    })
                    break
        except Exception:
            continue


def crlf_and_header_probes(client: httpx.Client, url: str, issues: List[Dict[str, Any]], seen: set):
    parsed = urlparse(url)
    params = parse_qs(parsed.query, keep_blank_values=True)
    for name in list(params.keys())[:MAX_PARAMS_PER_URL]:
        if name.lower() not in REDIRECT_PARAMS:
            continue
        payload = "https://evil.example.test/%0d%0aX-Injected: bhpro"
        test_url = _with_param(url, name, payload)
        try:
            r = client.get(test_url, timeout=8, follow_redirects=False)
            hdrs = {k.lower(): v for k, v in r.headers.items()}
            if "x-injected" in hdrs or "\r\n" in str(r.headers):
                _add(issues, seen, {
                    "title": "Possible HTTP Response Splitting / CRLF Injection",
                    "category": "Injection", "owasp_category": "A03:2021 Injection",
                    "severity": "high", "cvss": 7.5,
                    "affected_url": test_url, "method": "GET", "parameter": name, "payload": payload,
                    "evidence": "Injected CRLF header appeared in response headers.",
                    "request_evidence": f"GET {test_url}", "response_evidence": str(r.headers)[:400],
                    "impact": "May enable header manipulation, cache poisoning, or session fixation.",
                    "remediation": "Reject CR/LF characters in parameters and encode redirect targets.",
                    "reproduction": f"Set '{name}' to a value containing %0d%0aX-Injected: bhpro.",
                    "confidence": "high",
                })
        except Exception:
            continue
    # Reflected header values (UA / X-Forwarded-For)
    payload = "<svg/onload=alert(1)>"
    for hname in ["User-Agent", "X-Forwarded-For"]:
        try:
            r = client.get(url, timeout=8, follow_redirects=False, headers={hname: payload})
            if payload in (r.text or "") and "html" in (r.headers.get("content-type") or "").lower():
                _add(issues, seen, {
                    "title": f"Header value reflected in HTML ({hname})",
                    "category": "Cross-Site Scripting", "owasp_category": "A03:2021 Injection",
                    "severity": "medium", "cvss": 6.1,
                    "affected_url": url, "method": "GET", "parameter": f"Header:{hname}", "payload": payload,
                    "evidence": f"Header {hname} reflected unencoded in HTML response (HTTP {r.status_code}).",
                    "request_evidence": f"GET {url} with {hname}: {payload}",
                    "response_evidence": (r.text or "")[:250],
                    "impact": "If logged and rendered in an admin panel, may enable stored/second-order XSS.",
                    "remediation": "Encode header values before display; do not trust client-supplied headers.",
                    "reproduction": f"Send {hname}: {payload} and check where it is rendered.",
                    "confidence": "low",
                })
        except Exception:
            continue


def dom_sink_review(body: str, url: str, issues: List[Dict[str, Any]], seen: set):
    low = (body or "").lower()
    sources = [s for s in DOM_SOURCES if s.lower() in low]
    sinks = [s for s in DOM_SINKS if s.lower() in low]
    if sources and sinks:
        _add(issues, seen, {
            "title": "Potential DOM XSS sink/source pattern (manual review)",
            "category": "Cross-Site Scripting", "owasp_category": "A03:2021 Injection",
            "severity": "info", "cvss": 0.0,
            "affected_url": url, "method": "GET", "parameter": "", "payload": "",
            "evidence": f"Sources: {', '.join(sources[:5])}; Sinks: {', '.join(sinks[:5])}",
            "request_evidence": f"GET {url}",
            "response_evidence": "Static source-to-sink heuristic only; not a confirmed exploit.",
            "impact": "Untrusted DOM sources flowing into dangerous sinks may allow client-side script execution.",
            "remediation": "Audit data flow from sources to sinks; sanitize/encode before DOM insertion.",
            "reproduction": "Inspect JS code paths connecting identified sources to sinks.",
            "confidence": "low",
        })


def run_w2_injection(
    client: httpx.Client,
    base_url: str,
    url_candidates: List[str],
    html_samples: List[str],
    issues: List[Dict[str, Any]],
    seen: set,
    scope: dict,
    prog: Optional[Callable[[int, str], None]] = None,
    config: Optional[dict] = None,
) -> dict:
    """Run bounded W2 deep injection checks over in-scope parameterized URLs."""
    cfg = (config or {}).get("w2") or {}
    max_urls = min(MAX_URLS, max(1, int(cfg.get("max_urls", MAX_URLS))))
    params_urls = []
    for u in url_candidates:
        if "?" in u and _is_in_scope(u, base_url, scope) and u not in params_urls:
            params_urls.append(u)
    params_urls = params_urls[:max_urls]
    stats = {"param_urls_tested": len(params_urls), "checks": 0}

    def p(pct, msg):
        if prog:
            try:
                prog(pct, msg)
            except Exception:
                pass

    p(70, f"W2: deep XSS/SSTI/SQLi on {len(params_urls)} parameterized URL(s)")
    for u in params_urls:
        deep_xss(client, u, issues, seen)
        deep_sqli(client, u, issues, seen)
        crlf_and_header_probes(client, u, issues, seen)
        stats["checks"] += 1

    p(85, "W2: DOM sink/source and header reflection review")
    for sample_url, sample_body in html_samples[:5]:
        dom_sink_review(sample_body, sample_url, issues, seen)
    return stats
