import httpx
from urllib.parse import urljoin, urlparse, parse_qs, urlencode, urlunparse
from typing import List, Dict, Any, Callable, Optional
import re
from app.services.pinned_http import PinnedHTTPTransport
from app.services.scope import is_url_in_scope, same_origin, ScopeError
from app.services.html_parse import extract_links, extract_forms, extract_script_sources

SECURITY_HEADERS = {
    "content-security-policy": ("Missing Content-Security-Policy", "Security Misconfiguration", "medium", 5.4, "CSP helps mitigate XSS and content injection.", "Define a strict Content-Security-Policy appropriate for the application.", "A05:2021 Security Misconfiguration"),
    "strict-transport-security": ("Missing Strict-Transport-Security (HSTS)", "Security Misconfiguration", "low", 3.7, "Without HSTS, browsers may access the site over insecure HTTP.", "Add HSTS header on HTTPS responses (e.g. max-age=31536000; includeSubDomains).", "A05:2021 Security Misconfiguration"),
    "x-content-type-options": ("Missing X-Content-Type-Options", "Security Misconfiguration", "low", 3.1, "Browsers may MIME-sniff responses, increasing XSS risk.", "Set X-Content-Type-Options: nosniff.", "A05:2021 Security Misconfiguration"),
    "x-frame-options": ("Missing X-Frame-Options / frame protection", "Security Misconfiguration", "low", 3.1, "Pages may be embedded by malicious sites (clickjacking).", "Set X-Frame-Options: DENY/SAMEORIGIN or use CSP frame-ancestors.", "A05:2021 Security Misconfiguration"),
    "referrer-policy": ("Missing Referrer-Policy", "Information Disclosure", "info", 0.0, "Sensitive URLs may leak via Referer header.", "Set a safe Referrer-Policy (e.g. strict-origin-when-cross-origin).", "A05:2021 Security Misconfiguration"),
    "permissions-policy": ("Missing Permissions-Policy", "Security Misconfiguration", "info", 0.0, "Browser features are not explicitly restricted.", "Set Permissions-Policy to disable unused browser features.", "A05:2021 Security Misconfiguration"),
}
XSS_PAYLOADS = ["<script>alert(1)</script>", "\"'><img src=x onerror=alert(1)>"]
SQLI_PAYLOADS = ["'", "' OR '1'='1", "\" OR \"1\"=\"1"]
REDIRECT_PARAMS = ["next", "url", "redirect", "return", "returnUrl", "continue", "dest", "destination", "r", "path"]


SITEWIDE_TITLES = {
    "Insecure HTTP transport (no TLS)",
    "Server version/banner disclosure",
    *(v[0] for v in SECURITY_HEADERS.values()),
}


def _add(issues: List[Dict[str, Any]], seen: set, issue: Dict[str, Any]):
    # Site-wide header/transport misconfigurations are reported once per scan,
    # anchored to the first affected page, instead of repeating on every crawled URL.
    sitewide = (
        issue.get("title") in SITEWIDE_TITLES
        and not issue.get("parameter")
        and not issue.get("payload")
    )
    key = (issue.get("title"),) if sitewide else (
        issue.get("title"), issue.get("affected_url"), issue.get("parameter"),
        issue.get("payload"), issue.get("method"),
    )
    if key in seen:
        return
    seen.add(key)
    issues.append(issue)


def scan_headers(url: str, resp: httpx.Response, issues: List[Dict[str, Any]], seen: set):
    headers = {k.lower(): v for k, v in resp.headers.items()}
    if url.lower().startswith("http://"):
        _add(issues, seen, {"title":"Insecure HTTP transport (no TLS)","category":"Security Misconfiguration","owasp_category":"A02:2021 Cryptographic Failures","severity":"medium","cvss":5.9,"affected_url":url,"method":"GET","parameter":"","payload":"","evidence":"Target/page served over http://","impact":"Traffic can be intercepted or modified (MITM).","remediation":"Use HTTPS with valid TLS configuration and redirect HTTP to HTTPS.","confidence":"high"})
    for h, (title, cat, sev, cvss, impact, rem, owasp) in SECURITY_HEADERS.items():
        if h not in headers:
            if h == "x-frame-options" and "content-security-policy" in headers and "frame-ancestors" in headers.get("content-security-policy", "").lower():
                continue
            if h == "strict-transport-security" and not url.lower().startswith("https://"):
                continue
            _add(issues, seen, {"title": title, "category": cat, "owasp_category": owasp, "severity": sev, "cvss": cvss, "affected_url": url, "method":"GET", "parameter":"", "payload":"", "evidence": f"Response missing header: {h}", "impact": impact, "remediation": rem, "confidence": "high"})
    hsts = headers.get("strict-transport-security")
    if hsts and url.lower().startswith("https://"):
        max_age = None
        for directive in hsts.split(";"):
            name, separator, value = directive.strip().partition("=")
            if name.strip().lower() == "max-age":
                if separator and value.strip().isdigit():
                    max_age = int(value.strip())
                break
        if max_age is None or max_age < 15_768_000:
            _add(issues, seen, {
                "title": "Short or invalid HSTS max-age",
                "category": "Security Misconfiguration",
                "owasp_category": "A05:2021 Security Misconfiguration",
                "severity": "low",
                "cvss": 3.7,
                "affected_url": url,
                "method": "GET",
                "parameter": "Strict-Transport-Security",
                "payload": "",
                "evidence": f"HSTS max-age is {max_age if max_age is not None else 'missing or invalid'} seconds; six months is used as the review threshold.",
                "impact": "A short or invalid HSTS lifetime gives browsers less persistent protection against downgrade attempts.",
                "remediation": "Set a deliberate HSTS max-age of at least six months after confirming HTTPS works for the host.",
                "confidence": "medium",
            })
    csp_policies = resp.headers.get_list("content-security-policy")
    if len(csp_policies) == 1 and "," not in csp_policies[0]:
        directives = {}
        for directive in csp_policies[0].split(";"):
            parts = directive.split()
            if parts:
                directives.setdefault(parts[0].lower(), [part.lower() for part in parts[1:]])

        script_sources = directives.get("script-src", directives.get("default-src"))
        weaknesses = []
        if script_sources is None:
            weaknesses.append("no script-src/default-src restriction")
        else:
            has_nonce_or_hash = any(
                source.startswith(("'nonce-", "'sha256-", "'sha384-", "'sha512-"))
                for source in script_sources
            )
            if "'unsafe-eval'" in script_sources:
                weaknesses.append("'unsafe-eval'")
            if "'unsafe-inline'" in script_sources and not has_nonce_or_hash:
                weaknesses.append("'unsafe-inline'")
            weaknesses.extend(
                source for source in ("*", "http:", "https:", "data:")
                if source in script_sources
            )

        if weaknesses:
            severity = "medium" if any(
                weakness in {"'unsafe-eval'", "*", "http:", "https:", "data:"}
                for weakness in weaknesses
            ) else "low"
            _add(issues, seen, {
                "title": "Weak Content-Security-Policy script restrictions",
                "category": "Security Misconfiguration",
                "owasp_category": "A05:2021 Security Misconfiguration",
                "severity": severity,
                "cvss": 5.4 if severity == "medium" else 3.7,
                "affected_url": url,
                "method": "GET",
                "parameter": "Content-Security-Policy",
                "payload": "",
                "evidence": "Script policy concerns: " + ", ".join(weaknesses),
                "impact": "Weak script-source restrictions can reduce CSP protection against script injection.",
                "remediation": "Define a restrictive script-src (or default-src) using trusted sources and nonces/hashes; avoid unsafe-eval and broad source expressions.",
                "confidence": "low",
            })
    for cookie in resp.headers.get_list("set-cookie"):
        name = cookie.split("=", 1)[0].strip() or "(unnamed)"
        cookie_attributes = {}
        for attribute in cookie.split(";")[1:]:
            attribute_name, separator, value = attribute.strip().partition("=")
            if attribute_name:
                cookie_attributes[attribute_name.lower()] = value.strip() if separator else ""
        # Never persist raw cookie/token values in findings or reports
        if "=" in cookie:
            _n, _rest = cookie.split("=", 1)
            attrs = _rest.split(";", 1)[1] if ";" in _rest else ""
            safe_cookie = f"{_n}=[REDACTED]" + (f"; {attrs}" if attrs else "")
        else:
            safe_cookie = f"{name}=[REDACTED]"
        same_site = cookie_attributes.get("samesite", "").lower()
        if "secure" not in cookie_attributes and (
            url.lower().startswith("https://") or same_site == "none"
        ):
            title = (
                f"Cookie SameSite=None is missing Secure flag: {name}"
                if same_site == "none"
                else f"Cookie missing Secure flag: {name}"
            )
            _add(issues, seen, {"title": title, "category":"Session Management","owasp_category":"A07:2021 Identification and Authentication Failures","severity":"medium","cvss":4.3,"affected_url":url,"method":"GET","parameter":name,"payload":"","evidence":safe_cookie[:300],"impact":"Cookie may be rejected or sent without the required secure transport protection.","remediation":"Use Secure cookies over HTTPS, especially when SameSite=None is required.","confidence":"high"})
        if "httponly" not in cookie_attributes:
            _add(issues, seen, {"title": f"Cookie missing HttpOnly flag: {name}", "category":"Session Management","owasp_category":"A07:2021 Identification and Authentication Failures","severity":"low","cvss":3.1,"affected_url":url,"method":"GET","parameter":name,"payload":"","evidence":safe_cookie[:300],"impact":"Cookie may be accessible to JavaScript (XSS impact increases).","remediation":"Set HttpOnly for session cookies where possible.","confidence":"high"})
        if "samesite" not in cookie_attributes:
            _add(issues, seen, {"title": f"Cookie missing SameSite attribute: {name}", "category":"Session Management","owasp_category":"A01:2021 Broken Access Control","severity":"low","cvss":3.1,"affected_url":url,"method":"GET","parameter":name,"payload":"","evidence":safe_cookie[:300],"impact":"Cookie may be sent in cross-site contexts (CSRF risk).","remediation":"Set SameSite=Lax or Strict as appropriate.","confidence":"medium"})
    server = headers.get("server")
    if server:
        _add(issues, seen, {"title":"Server version/banner disclosure","category":"Information Disclosure","owasp_category":"A05:2021 Security Misconfiguration","severity":"info","cvss":0.0,"affected_url":url,"method":"GET","parameter":"","payload":"","evidence":f"Server: {server}","impact":"Technology fingerprinting helps attackers target known issues.","remediation":"Minimize server banner/version disclosure.","confidence":"high"})
    xpb = headers.get("x-powered-by")
    if xpb:
        _add(issues, seen, {"title":"X-Powered-By technology disclosure","category":"Information Disclosure","owasp_category":"A05:2021 Security Misconfiguration","severity":"info","cvss":0.0,"affected_url":url,"method":"GET","parameter":"","payload":"","evidence":f"X-Powered-By: {xpb}","impact":"Reveals backend technology stack.","remediation":"Remove X-Powered-By header.","confidence":"high"})
    cc = headers.get("cache-control", "").lower()
    if url.lower().startswith("https://") and not cc:
        _add(issues, seen, {"title":"Missing Cache-Control header","category":"Security Misconfiguration","owasp_category":"A05:2021 Security Misconfiguration","severity":"info","cvss":0.0,"affected_url":url,"method":"GET","parameter":"","payload":"","evidence":"No Cache-Control header observed on response.","impact":"Sensitive pages may be cached by browsers/proxies depending on context.","remediation":"Set appropriate Cache-Control/Pragma for sensitive content (e.g., no-store).","confidence":"low"})


def _html_attribute(markup: str, name: str) -> Optional[str]:
    match = re.search(
        r"\b" + re.escape(name) + r"""\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))""",
        markup,
        re.I,
    )
    if not match:
        return None
    return next(value for value in match.groups() if value is not None)


def scan_html_passive(url: str, body: str, issues: List[Dict[str, Any]], seen: set):
    text = body or ""
    low = text.lower()
    m2 = re.search(r'<meta[^>]+name=["\']generator["\'][^>]+content=["\']([^"\']+)["\']', text, re.I)
    if m2:
        val = m2.group(1)
        _add(issues, seen, {"title":"Meta generator/version disclosure","category":"Information Disclosure","owasp_category":"A05:2021 Security Misconfiguration","severity":"info","cvss":0.0,"affected_url":url,"method":"GET","parameter":"meta[name=generator]","payload":"","evidence":f"generator={val[:120]}","impact":"Technology/version fingerprinting may help attackers.","remediation":"Remove unnecessary generator metadata.","confidence":"medium"})
    comments = re.findall(r'<!--(.*?)-->', text, re.I|re.S)
    keywords = ["todo", "fixme", "password", "secret", "api_key", "apikey", "token", "admin", "debug", "private key"]
    for c in comments[:10]:
        c_low = c.lower()
        hit = next((k for k in keywords if k in c_low), None)
        if hit and len(c.strip()) >= 8:
            _add(issues, seen, {"title":"Potentially sensitive information in HTML comment","category":"Information Disclosure","owasp_category":"A05:2021 Security Misconfiguration","severity":"low","cvss":3.1,"affected_url":url,"method":"GET","parameter":"","payload":"","evidence":c.strip()[:250],"impact":"Comments may leak implementation details or secrets.","remediation":"Remove sensitive comments from production responses.","confidence":"low"})
            break
    if "index of /" in low and ("<title>index of" in low or "directory listing for" in low):
        _add(issues, seen, {"title":"Possible directory listing enabled","category":"Sensitive Data Exposure","owasp_category":"A05:2021 Security Misconfiguration","severity":"medium","cvss":5.3,"affected_url":url,"method":"GET","parameter":"","payload":"","evidence":"Response appears to contain a directory listing page.","impact":"Directory listings may expose files and sensitive endpoints.","remediation":"Disable directory listing on the web server.","confidence":"medium"})
    if url.lower().startswith("https://"):
        mhttp = re.search(r'''(?:src|href)=["'](http://[^"']+)["']''', text, re.I)
        if mhttp:
            _add(issues, seen, {"title":"Possible mixed content reference (http resource on https page)","category":"Security Misconfiguration","owasp_category":"A05:2021 Security Misconfiguration","severity":"low","cvss":3.7,"affected_url":url,"method":"GET","parameter":"","payload":"","evidence":mhttp.group(1)[:200],"impact":"Mixed content can weaken transport security and be blocked/modified.","remediation":"Serve all subresources over HTTPS.","confidence":"medium"})
    if re.search(r'<input[^>]+type=["\']password["\'][^>]*>', text, re.I):
        pw_inputs = re.findall(r'<input[^>]+type=["\']password["\'][^>]*>', text, re.I)
        for inp in pw_inputs[:3]:
            il = inp.lower()
            if 'autocomplete="off"' not in il and "autocomplete='off'" not in il and "autocomplete=\"new-password\"" not in il:
                _add(issues, seen, {"title":"Password field may allow browser autocomplete","category":"Security Misconfiguration","owasp_category":"A07:2021 Identification and Authentication Failures","severity":"info","cvss":0.0,"affected_url":url,"method":"GET","parameter":"password input","payload":"","evidence":inp[:200],"impact":"Browsers may store/autofill credentials on shared systems depending on policy.","remediation":"Use appropriate autocomplete attributes and UX/security controls for sensitive forms.","confidence":"low"})
                break
    forms = re.findall(r'<form\b(.*?)>(.*?)</form>', text, re.I|re.S)
    for attrs, inner in forms[:10]:
        mth = (_html_attribute(attrs, "method") or "get").lower()
        action = _html_attribute(attrs, "action") or ""
        action_url = urljoin(url, action) if action else url
        has_password = bool(re.search(
            r"""<input\b[^>]*\btype\s*=\s*(?:"password"|'password'|password(?:\s|/?>))""",
            inner,
            re.I,
        ))
        if (
            urlparse(url).scheme.lower() == "https"
            and urlparse(action_url).scheme.lower() == "http"
        ):
            _add(issues, seen, {
                "title": "HTTPS form submits to HTTP",
                "category": "Security Misconfiguration",
                "owasp_category": "A02:2021 Cryptographic Failures",
                "severity": "medium" if has_password else "low",
                "cvss": 6.5 if has_password else 3.7,
                "affected_url": url,
                "method": mth.upper(),
                "parameter": "form action",
                "payload": "",
                "evidence": "Form on an HTTPS page submits to an HTTP destination.",
                "impact": "Form values can be exposed or modified in transit; credentials are especially sensitive.",
                "remediation": "Submit forms only to HTTPS destinations and avoid sending sensitive values in URLs.",
                "confidence": "high" if has_password else "medium",
            })
        if mth == "get" and has_password:
            _add(issues, seen, {
                "title": "Password form submits with GET",
                "category": "Security Misconfiguration",
                "owasp_category": "A04:2021 Insecure Design",
                "severity": "medium",
                "cvss": 6.5,
                "affected_url": url,
                "method": "GET",
                "parameter": "password form",
                "payload": "",
                "evidence": "Password input is inside a GET form; submitted values can appear in the URL.",
                "impact": "Credentials may be retained in browser history, server logs, and referrer data.",
                "remediation": "Submit credentials using POST over HTTPS and avoid placing secrets in URLs.",
                "confidence": "high",
            })
        if mth == 'post':
            has_token = bool(re.search(r'(csrf|_token|authenticity_token|__requestverificationtoken|xsrf)', inner, re.I))
            if not has_token:
                act = _html_attribute(attrs, "action") or "(same page)"
                _add(issues, seen, {"title":"POST form missing obvious CSRF token (heuristic)","category":"CSRF","owasp_category":"A01:2021 Broken Access Control","severity":"low","cvss":3.5,"affected_url":url,"method":"POST","parameter":"","payload":"","evidence":f"Form action={act[:120]} has no obvious CSRF token field name.","impact":"If endpoint relies only on cookies, attacker may trigger unwanted actions.","remediation":"Implement anti-CSRF tokens and SameSite cookie strategy; verify server-side.","confidence":"low"})
                break


def extract_js_endpoints(text: str, base_url: str, limit: int = 30) -> List[Dict[str, Any]]:
    out = []
    if not text:
        return out
    pats = [
        r'''["'](/(?:api|rest|graphql|admin|auth|login|logout|user|users|account|v1|v2)[^"'\s<>]*)["']''',
        r'''(?:fetch|axios\.[a-z]+|open)\(\s*["']([^"'\s]+)["']''',
    ]
    for pat in pats:
        for m in re.findall(pat, text, re.I):
            cand = (m or '').strip()
            if not cand or cand.startswith(('mailto:','tel:','javascript:')):
                continue
            absu = urljoin(base_url, cand).split('#')[0]
            if same_origin(base_url, absu):
                out.append({"url": absu, "method":"GET", "source":"js", "has_params":"?" in absu, "notes":"discovered from HTML/JS"})
    seen=set(); uniq=[]
    for e in out:
        k=(e['method'],e['url'])
        if k in seen: continue
        seen.add(k); uniq.append(e)
        if len(uniq)>=limit: break
    return uniq


def test_reflected_xss(client: httpx.Client, url: str, issues: List[Dict[str, Any]], seen: set, method: str="GET", form_data: Optional[dict]=None):
    if method.upper() == "GET":
        parsed = urlparse(url); params = parse_qs(parsed.query, keep_blank_values=True)
        if not params: return
        target_params = list(params.keys())[:6]
        for name in target_params:
            for payload in XSS_PAYLOADS:
                test_params = {k: (payload if k == name else (v[0] if v else "")) for k,v in params.items()}
                test_url = urlunparse(parsed._replace(query=urlencode(test_params, doseq=False)))
                try:
                    r = client.get(test_url, timeout=10, follow_redirects=False)
                    body = r.text or ""
                    if payload in body:
                        ct = (r.headers.get("content-type") or "").lower()
                        if "html" in ct or "<" in body[:200].lower():
                            _add(issues, seen, {"title":"Possible Reflected XSS (payload reflected unencoded)","category":"Cross-Site Scripting","owasp_category":"A03:2021 Injection","severity":"high","cvss":7.1,"affected_url":test_url,"method":"GET","parameter":name,"payload":payload,"evidence":f"Payload reflected in HTTP {r.status_code} HTML response (len {len(body)}).","request_evidence":f"GET {test_url}","response_evidence":f"Content-Type: {ct}; body contains payload.","impact":"Attacker may execute JavaScript in victim browser context.","remediation":"Apply context-aware output encoding, input validation, and CSP.","reproduction":f"Send GET request to URL with parameter '{name}' set to payload.","confidence":"medium"})
                            break
                except Exception:
                    continue
    else:
        data = dict(form_data or {})
        if not data: return
        for name in list(data.keys())[:6]:
            for payload in XSS_PAYLOADS:
                test_data = {k: (payload if k == name else v) for k,v in data.items()}
                try:
                    r = client.post(url, data=test_data, timeout=10, follow_redirects=False)
                    body = r.text or ""
                    if payload in body:
                        _add(issues, seen, {"title":"Possible Reflected XSS in form POST (payload reflected)","category":"Cross-Site Scripting","owasp_category":"A03:2021 Injection","severity":"high","cvss":7.1,"affected_url":url,"method":"POST","parameter":name,"payload":payload,"evidence":f"Payload reflected in HTTP {r.status_code} response body (len {len(body)}).","request_evidence":f"POST {url} data[{name}]={payload}","response_evidence":"Response body contains payload.","impact":"Attacker may execute JavaScript in victim browser context.","remediation":"Apply context-aware output encoding, input validation, and CSP.","reproduction":f"Submit form to {url} with '{name}' set to payload.","confidence":"medium"})
                        break
                except Exception:
                    continue


def test_sqli_error(client: httpx.Client, url: str, issues: List[Dict[str, Any]], seen: set):
    parsed = urlparse(url); params = parse_qs(parsed.query, keep_blank_values=True)
    if not params: return
    error_signatures = ["sql syntax","mysql","sqlite","postgresql","ora-","syntax error","unclosed quotation","odbc","pdo","sqlstate","you have an error in your sql","warning: mysql","psql:", "pg_query"]
    for name in list(params.keys())[:6]:
        for payload in SQLI_PAYLOADS:
            test_params = {k: (payload if k == name else (v[0] if v else "")) for k,v in params.items()}
            test_url = urlunparse(parsed._replace(query=urlencode(test_params, doseq=False)))
            try:
                r = client.get(test_url, timeout=10, follow_redirects=False)
                body = (r.text or "").lower()
                hit = next((sig for sig in error_signatures if sig in body), None)
                if hit:
                    _add(issues, seen, {"title":"Possible SQL Injection (database error signature observed)","category":"SQL Injection","owasp_category":"A03:2021 Injection","severity":"high","cvss":8.2,"affected_url":test_url,"method":"GET","parameter":name,"payload":payload,"evidence":f"Response contained SQL/error signature '{hit}' (HTTP {r.status_code}).","request_evidence":f"GET {test_url}","response_evidence":f"Matched signature: {hit}","impact":"Attacker may manipulate database queries, extract or modify data.","remediation":"Use parameterized queries/prepared statements and input validation.","reproduction":f"Send GET request with parameter '{name}' set to payload and observe DB error.","confidence":"medium"})
                    break
            except Exception:
                continue


def test_open_redirect(client: httpx.Client, url: str, issues: List[Dict[str, Any]], seen: set):
    parsed = urlparse(url); params = parse_qs(parsed.query, keep_blank_values=True)
    if not params:
        return
    payload = "https://evil.example.test/redirect"
    for name in list(params.keys()):
        if name.lower() not in [p.lower() for p in REDIRECT_PARAMS]:
            continue
        test_params = {k: (payload if k == name else (v[0] if v else "")) for k,v in params.items()}
        test_url = urlunparse(parsed._replace(query=urlencode(test_params, doseq=False)))
        try:
            r = client.get(test_url, timeout=10, follow_redirects=False)
            loc = r.headers.get("location", "")
            if r.status_code not in (301, 302, 303, 307, 308) or not loc:
                continue
            destination = urljoin(str(r.url), loc)
            parsed_destination = urlparse(destination)
            hostname = (parsed_destination.hostname or "").lower()
            if (
                parsed_destination.scheme.lower() in {"http", "https"}
                and hostname == "evil.example.test"
                and not same_origin(url, destination)
            ):
                external_origin = f"{parsed_destination.scheme.lower()}://{hostname}"
                _add(issues, seen, {
                    "title": "Possible Open Redirect",
                    "category": "Open Redirect",
                    "owasp_category": "A01:2021 Broken Access Control",
                    "severity": "medium",
                    "cvss": 6.1,
                    "affected_url": test_url,
                    "method": "GET",
                    "parameter": name,
                    "payload": payload,
                    "evidence": f"HTTP {r.status_code} redirected to external origin {external_origin}.",
                    "request_evidence": f"GET {test_url}",
                    "response_evidence": f"Location resolves to external origin {external_origin}.",
                    "impact": "Attacker can redirect users to malicious sites (phishing/token theft chains).",
                    "remediation": "Allow only trusted local paths/domains; validate redirect targets server-side.",
                    "reproduction": f"Set '{name}' to an external URL and observe redirect.",
                    "confidence": "high",
                })
        except Exception:
            continue


def _fallback_matches(body: str, fallback: str) -> bool:
    if not fallback:
        return False
    a = (body or "").strip()
    b = fallback.strip()
    if not a:
        return False
    if a == b:
        return True
    # SPA catch-all pages often serve identical HTML with tiny dynamic differences
    if len(a) == len(b) and a[:300] == b[:300]:
        return True
    return False


def _path_content_valid(path: str, body: str, content_type: str) -> bool:
    b = (body or "").strip()
    low = b.lower()
    ct = (content_type or "").lower()
    if not b:
        return False
    if path == "/robots.txt":
        return "user-agent" in low or "disallow" in low or "allow" in low
    if path == "/.well-known/security.txt":
        return "contact:" in low
    if path == "/.git/config":
        return "repositoryformatversion" in low and "[core]" in low
    if path == "/.env":
        lines = [ln for ln in b.splitlines() if "=" in ln and not ln.strip().startswith(("#", "<", "//"))]
        return len(lines) >= 2 and "<html" not in low and "<!doctype" not in low
    if path == "/.DS_Store":
        return "bud1" in b or "ds_store" in low
    if path == "/server-status":
        return ("apache server status" in low or "serverstatus" in low or "total accesses" in low) and "<!doctype" not in low
    if path == "/phpinfo.php":
        return "php version" in low and "phpinfo" in low
    if path == "/actuator/health":
        return '"status"' in low and '"' in b and "<html" not in low
    if path.endswith(".json"):
        if "<html" in low or "<!doctype" in low:
            return False
        try:
            import json
            json.loads(b)
            return True
        except Exception:
            return False
    if path.endswith(".xml"):
        return "<" in b and ">" in b and ("cross-domain-policy" in low or "access-policy" in low or "<urlset" in low or "<url" in low)
    return True


def check_common_paths(client: httpx.Client, base_url: str, issues: List[Dict[str, Any]], seen: set, fallback_body: str = "", scope: Optional[dict] = None) -> dict:
    checks = [
        ("/robots.txt","Robots.txt exposed (informational)","Information Disclosure","info",0.0,"Robots may reveal sensitive paths.","Review robots.txt for sensitive path disclosure.","A01:2021 Broken Access Control"),
        ("/sitemap.xml","Sitemap exposed (informational)","Information Disclosure","info",0.0,"Sitemap reveals application structure.","Review sitemap exposure for sensitive paths.","A01:2021 Broken Access Control"),
        ("/.git/config","Possible exposed .git config","Sensitive Data Exposure","high",7.5,"Source repository metadata may be exposed.","Block access to .git and remove from web root.","A05:2021 Security Misconfiguration"),
        ("/.env","Possible exposed .env file","Sensitive Data Exposure","critical",9.1,"Secrets/configuration may be exposed.","Remove .env from web root and rotate exposed secrets.","A05:2021 Security Misconfiguration"),
        ("/.DS_Store","Possible .DS_Store file exposed","Sensitive Data Exposure","low",3.7,"May reveal directory/file names.","Remove .DS_Store files from web root.","A05:2021 Security Misconfiguration"),
        ("/server-status","Possible server status page exposed","Information Disclosure","medium",5.3,"Server status may leak operational data.","Restrict server-status to trusted admins only.","A05:2021 Security Misconfiguration"),
        ("/phpinfo.php","Possible phpinfo exposure","Information Disclosure","high",7.5,"phpinfo reveals sensitive environment/config details.","Remove phpinfo from production.","A05:2021 Security Misconfiguration"),
        ("/actuator/health","Possible actuator/health endpoint exposed","Information Disclosure","low",3.1,"Health endpoints can leak environment/runtime details.","Restrict management endpoints to trusted networks/auth.","A05:2021 Security Misconfiguration"),
        ("/swagger.json","Possible API schema exposed (swagger.json)","Information Disclosure","low",3.7,"API schema exposure increases attack surface discovery.","Restrict API docs/schemas in production or require auth.","A05:2021 Security Misconfiguration"),
        ("/openapi.json","Possible API schema exposed (openapi.json)","Information Disclosure","low",3.7,"API schema exposure increases attack surface discovery.","Restrict API docs/schemas in production or require auth.","A05:2021 Security Misconfiguration"),
        ("/crossdomain.xml","crossdomain.xml exposed (review policy)","Security Misconfiguration","info",0.0,"Legacy cross-domain policy may allow overly broad access.","Review and restrict crossdomain.xml if present.","A05:2021 Security Misconfiguration"),
        ("/clientaccesspolicy.xml","clientaccesspolicy.xml exposed (review policy)","Security Misconfiguration","info",0.0,"Legacy client access policy may be overly permissive.","Review and restrict clientaccesspolicy.xml if present.","A05:2021 Security Misconfiguration"),
        ("/.well-known/security.txt","security.txt found (informational)","Information Disclosure","info",0.0,"Security contact disclosure file is present.","Ensure security.txt is intentional and up to date.","A05:2021 Security Misconfiguration"),
    ]
    stats = {"checked": 0, "suppressed_spa_fallback": 0, "suppressed_invalid_content": 0}
    for path, title, cat, sev, cvss, impact, rem, owasp in checks:
        url = urljoin(base_url, path)
        if scope and not _is_in_scope(url, base_url, scope):
            continue
        try:
            r = client.get(url, timeout=8, follow_redirects=False)
            body = r.text or ""
            stats["checked"] += 1
            if r.status_code != 200 or len(body.strip()) <= 20:
                continue
            if _fallback_matches(body, fallback_body):
                stats["suppressed_spa_fallback"] += 1
                continue
            if not _path_content_valid(path, body, r.headers.get("content-type", "")):
                stats["suppressed_invalid_content"] += 1
                continue
            _add(issues, seen, {"title":title,"category":cat,"owasp_category":owasp,"severity":sev,"cvss":cvss,"affected_url":url,"method":"GET","parameter":"","payload":"","evidence":f"HTTP {r.status_code}, content-length approx {len(body)}.","request_evidence":f"GET {url}","response_evidence":body[:300],"impact":impact,"remediation":rem,"confidence":"medium" if sev in ("critical","high") else "low"})
        except Exception:
            continue
    return stats


def check_cors_and_methods(client: httpx.Client, url: str, issues: List[Dict[str, Any]], seen: set):
    try:
        r = client.options(url, timeout=8, headers={"Origin":"https://evil.example"})
        headers = {k.lower(): v for k, v in r.headers.items()}
        acao = headers.get("access-control-allow-origin", "")
        acac = headers.get("access-control-allow-credentials", "").lower()
        if acao == "https://evil.example" and acac == "true":
            _add(issues, seen, {"title":"CORS misconfiguration: arbitrary origin reflected with credentials","category":"Security Misconfiguration","owasp_category":"A05:2021 Security Misconfiguration","severity":"high","cvss":8.1,"affected_url":url,"method":"OPTIONS","parameter":"Origin","payload":"https://evil.example","evidence":f"ACAO: {acao}, ACAC: {acac}","request_evidence":"OPTIONS with Origin: https://evil.example","response_evidence":f"ACAO={acao}, ACAC={acac}","impact":"Malicious sites may read authenticated responses cross-origin.","remediation":"Use strict allowlist of trusted origins; avoid reflecting arbitrary Origin with credentials.","confidence":"high"})
        elif acao == "*":
            _add(issues, seen, {"title":"CORS allows wildcard origin (*)","category":"Security Misconfiguration","owasp_category":"A05:2021 Security Misconfiguration","severity":"low","cvss":3.7,"affected_url":url,"method":"OPTIONS","parameter":"Origin","payload":"","evidence":"Access-Control-Allow-Origin: *","impact":"Any origin can read public responses; risky if sensitive endpoints are exposed.","remediation":"Restrict CORS to trusted origins where possible.","confidence":"medium"})
        try:
            r2 = client.get(url, timeout=8, headers={"Origin":"null"})
            h2 = {k.lower(): v for k,v in r2.headers.items()}
            acao2 = h2.get("access-control-allow-origin","")
            acac2 = h2.get("access-control-allow-credentials","").lower()
            if acao2 == "null":
                sev = "high" if acac2 == "true" else "medium"
                _add(issues, seen, {"title":"CORS allows null origin","category":"Security Misconfiguration","owasp_category":"A05:2021 Security Misconfiguration","severity":sev,"cvss":7.4 if sev=="high" else 5.4,"affected_url":url,"method":"GET","parameter":"Origin","payload":"null","evidence":f"ACAO: {acao2}, ACAC: {acac2 or '(not set)'}","request_evidence":"GET with Origin: null","response_evidence":f"ACAO={acao2}, ACAC={acac2 or '(not set)'}","impact":"Null origin can be abused in sandboxed contexts.","remediation":"Do not allow null origin; use strict trusted origin allowlist.","confidence":"medium"})
        except Exception:
            pass
        allow = headers.get("allow", "")
        risky = [m for m in ["PUT","DELETE","TRACE","CONNECT"] if m in allow.upper()]
        if risky:
            _add(issues, seen, {"title":f"Potentially risky HTTP methods enabled: {', '.join(risky)}","category":"Security Misconfiguration","owasp_category":"A05:2021 Security Misconfiguration","severity":"low","cvss":3.7,"affected_url":url,"method":"OPTIONS","parameter":"","payload":"","evidence":f"Allow: {allow}","impact":"Unnecessary methods can expand attack surface.","remediation":"Disable unused HTTP methods on the server.","confidence":"medium"})
    except Exception:
        pass


def _same_origin_url(base: str, candidate: str) -> bool:
    try:
        return same_origin(base, candidate)
    except Exception:
        return False


def _is_in_scope(url: str, base: str, scope: dict) -> bool:
    return is_url_in_scope(url, base, scope)


def _script_asset_endpoints(html: str, page_url: str, target_url: str, scope: dict) -> List[Dict[str, Any]]:
    return [
        {
            "url": asset_url,
            "method": "GET",
            "source": "script",
            "has_params": "?" in asset_url,
            "notes": "same-origin script reference; asset not fetched",
        }
        for asset_url in extract_script_sources(html, page_url, limit=20)
        if _is_in_scope(asset_url, target_url, scope)
    ]


def _active_endpoints(endpoints: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    return [endpoint for endpoint in endpoints if endpoint.get("source") != "script"]


def _get_scoped(client: httpx.Client, url: str, base_url: str, scope: dict, timeout: int = 8) -> httpx.Response:
    current_url = url
    visited = set()

    for _ in range(6):
        if not _is_in_scope(current_url, base_url, scope):
            raise ScopeError(f"Request URL is outside the configured scope: {current_url}")
        if current_url in visited:
            raise ScopeError("Redirect loop detected within the configured scope")
        visited.add(current_url)

        response = client.get(current_url, timeout=timeout, follow_redirects=False)
        if response.status_code not in (301, 302, 303, 307, 308):
            return response

        location = response.headers.get("location")
        if not location:
            return response
        next_url = urljoin(str(response.url), location)
        if not _is_in_scope(next_url, base_url, scope):
            raise ScopeError("Redirect target is outside the configured scope")
        current_url = next_url

    raise ScopeError("Redirect chain exceeded the maximum of 5 hops")


def _parse_auth_config(config: dict) -> dict:
    auth = config.get("auth") or {}
    headers = dict(auth.get("headers") or {})
    cookies = dict(auth.get("cookies") or {})
    token = (auth.get("bearer_token") or "").strip()
    if token:
        headers.setdefault("Authorization", f"Bearer {token}")
    return {"headers": headers, "cookies": cookies}


def run_web_scan(base_url: str, config: Optional[dict] = None, progress_cb: Optional[Callable[[int,str], None]] = None) -> Dict[str, Any]:
    from app.services.w2_injection import run_w2_injection

    config = config or {}
    scope = config.get("scope") or {}
    pinned_ip = config.get("pinned_ip")
    if not pinned_ip:
        raise ScopeError("Validated target IP pin is missing")
    crawl_cfg = config.get("crawl") or {}
    max_pages = int(crawl_cfg.get("max_pages", 20))
    max_pages = max(1, min(max_pages, 100))
    issues: List[Dict[str, Any]] = []
    seen_issues = set()
    pages_scanned: List[str] = []
    html_samples: List[str] = []
    responses_seen: List[httpx.Response] = []
    discovered_endpoints: List[Dict[str, Any]] = []
    visited = set()

    def prog(p, m=""):
        if progress_cb:
            try: progress_cb(p, m)
            except Exception: pass

    auth = _parse_auth_config(config)
    client_headers = {"User-Agent":"BugHunterPro/0.1 (authorized testing)"}
    client_headers.update({k:str(v) for k,v in (auth.get("headers") or {}).items()})

    with httpx.Client(
        transport=PinnedHTTPTransport(base_url, pinned_ip),
        follow_redirects=False,
        timeout=10,
        headers=client_headers,
        cookies=auth.get("cookies") or None,
    ) as client:
        prog(15, "Fetching baseline page")
        try:
            resp = _get_scoped(client, base_url, base_url, scope, timeout=10)
        except ScopeError:
            raise
        except httpx.HTTPError as e:
            return {"issues":[{"title":"Target unreachable","category":"Availability","owasp_category":"","severity":"info","cvss":0.0,"affected_url":base_url,"method":"GET","parameter":"","payload":"","evidence":str(e),"impact":"Scan could not connect to target.","remediation":"Verify URL is reachable and authorized for testing.","reproduction":f"GET {base_url}","confidence":"high"}], "pages":[], "endpoints":[], "summary":"Target unreachable"}

        base_final = str(resp.url)
        pages_scanned.append(base_final)
        html_samples.append((base_final, resp.text or ""))
        responses_seen.append(resp)
        visited.add(base_final.split('#')[0])
        scan_headers(base_final, resp, issues, seen_issues)
        scan_html_passive(base_final, resp.text or "", issues, seen_issues)
        check_cors_and_methods(client, base_final, issues, seen_issues)
        prog(30, "Checking common sensitive paths")
        path_stats = check_common_paths(client, base_url, issues, seen_issues, fallback_body=resp.text or "", scope=scope)

        suppressed = path_stats.get("suppressed_spa_fallback", 0) + path_stats.get("suppressed_invalid_content", 0)
        if suppressed:
            prog(38, f"SPA/catch-all false-positive filter suppressed {suppressed} of {path_stats.get('checked', 0)} common-path probes (server returned index.html or non-matching content)")
        prog(40, "Crawling same-origin links, forms, and script references")
        links = extract_links(resp.text or "", base_final, limit=max_pages)
        forms = extract_forms(resp.text or "", base_final)
        js_eps = extract_js_endpoints(resp.text or "", base_final, limit=40)
        discovered_endpoints.extend(
            _script_asset_endpoints(resp.text or "", base_final, base_url, scope)
        )
        for l in links:
            if _is_in_scope(l, base_url, scope):
                discovered_endpoints.append({"url": l, "method":"GET", "source":"crawl", "has_params":"?" in l, "notes":""})
        for ep in js_eps:
            if _is_in_scope(ep["url"], base_url, scope):
                discovered_endpoints.append(ep)
        for f in forms:
            action = f.get("action", base_url)
            if _is_in_scope(action, base_url, scope):
                discovered_endpoints.append({"url": action, "method": (f.get("method") or "GET").upper(), "source":"form", "has_params": bool(f.get("inputs")), "notes": f"inputs={len(f.get('inputs') or [])}"})

        for i, link in enumerate(links[:max_pages], start=1):
            link = link.split('#')[0]
            if link in visited: continue
            if not _is_in_scope(link, base_url, scope): continue
            visited.add(link)
            try:
                r = _get_scoped(client, link, base_url, scope, timeout=8)
                final_url = str(r.url)
                if not _is_in_scope(final_url, base_url, scope):
                    continue
                pages_scanned.append(final_url)
                if len(html_samples) < 5:
                    html_samples.append((final_url, r.text or ""))
                if len(responses_seen) < 12:
                    responses_seen.append(r)
                scan_headers(final_url, r, issues, seen_issues)
                scan_html_passive(final_url, r.text or "", issues, seen_issues)
                for ep in extract_js_endpoints(r.text or "", final_url, limit=10):
                    if _is_in_scope(ep["url"], base_url, scope):
                        discovered_endpoints.append(ep)
                discovered_endpoints.extend(
                    _script_asset_endpoints(r.text or "", final_url, base_url, scope)
                )
                test_open_redirect(client, final_url, issues, seen_issues)
            except ScopeError as e:
                prog(60, f"Blocked out-of-scope redirect while crawling {link}: {e}")
                continue
            except httpx.HTTPError as e:
                prog(60, f"Could not fetch in-scope page {link}: {e}")
                continue
            if i % 5 == 0:
                prog(40 + min(20, i), f"Crawled {len(pages_scanned)} page(s)")

        active_endpoints = _active_endpoints(discovered_endpoints)
        candidates = []
        for u in [base_final] + pages_scanned + links + [e['url'] for e in active_endpoints]:
            if "?" in u and _is_in_scope(u, base_url, scope):
                candidates.append(u)
        uniq = []
        seen_u = set()
        for u in candidates:
            if u not in seen_u:
                seen_u.add(u); uniq.append(u)
        prog(65, f"Testing {min(len(uniq),10)} parameterized URL(s) for XSS/SQLi/Open Redirect")
        for u in uniq[:10]:
            test_open_redirect(client, u, issues, seen_issues)
            test_reflected_xss(client, u, issues, seen_issues)
            test_sqli_error(client, u, issues, seen_issues)

        w2_stats = run_w2_injection(
            client, base_url, uniq + pages_scanned, html_samples,
            issues, seen_issues, scope, prog=prog, config=config,
        )
        prog(88, f"Testing {min(len(forms),5)} discovered form(s)")
        for form in forms[:5]:
            action = form.get("action") or base_url
            if not _is_in_scope(action, base_url, scope):
                continue
            method = (form.get("method") or "get").upper()
            inputs = form.get("inputs") or []
            data = {}
            for inp in inputs:
                n = inp.get("name")
                if not n: continue
                t = (inp.get("type") or "text").lower()
                if t in ("email",): data[n] = "test@example.com"
                elif t in ("number",): data[n] = "1"
                elif t in ("password",): data[n] = "Test@12345"
                else: data[n] = "test"
            if method == "POST" and data:
                test_reflected_xss(client, action, issues, seen_issues, method="POST", form_data=data)
            elif method == "GET" and data:
                test_url = action + ("&" if "?" in action else "?") + urlencode(data)
                if _is_in_scope(test_url, base_url, scope):
                    test_open_redirect(client, test_url, issues, seen_issues)
                    test_reflected_xss(client, test_url, issues, seen_issues)
                    test_sqli_error(client, test_url, issues, seen_issues)

        from app.services.w3_access_control import run_w3_access_control
        w3_urls = uniq + pages_scanned + [e["url"] for e in active_endpoints if _is_in_scope(e["url"], base_url, scope)]
        w3_stats = run_w3_access_control(
            client, base_url, w3_urls, responses_seen, resp.text or "",
            issues, seen_issues, scope, config=config, prog=prog,
        )
        from app.services.w4_advanced import run_w4_advanced
        w4_urls = uniq + pages_scanned + [e["url"] for e in active_endpoints if _is_in_scope(e["url"], base_url, scope)]
        w4_stats = {}
        try:
            w4_stats = run_w4_advanced(
                client, base_url, w4_urls, forms, resp.text or "",
                issues, seen_issues, scope, prog=prog,
            )
        except Exception as e:
            prog(98, f"W4 phase error (scan continued): {str(e)[:180]}")
        w6_stats = {}
        if config.get("w6_enabled", True):
            from app.services.w6_advanced_classes import run_w6_advanced
            w6_urls = uniq + pages_scanned + [e["url"] for e in active_endpoints if _is_in_scope(e["url"], base_url, scope)]
            try:
                w6_stats = run_w6_advanced(
                    client, base_url, w6_urls, responses_seen, resp,
                    html_samples, issues, seen_issues, scope,
                    progress_cb=lambda _p, m: prog(96, m),
                )
            except Exception as e:
                prog(98, f"W6 phase error (scan continued): {str(e)[:180]}")
        auth_stats = {}
        auth_contexts = config.get("_auth_contexts") or []
        if auth_contexts:
            import hashlib
            from app.services.auth_crawl import run_auth_phase
            auth_stats = run_auth_phase(
                base_url,
                config,
                auth_contexts,
                {
                    "index_body_hash": hashlib.sha256(resp.content or b"").hexdigest()[:16],
                    "index_html": resp.text or "",
                    "pages": pages_scanned,
                },
                issues,
                seen_issues,
                progress_cb=lambda _p, m: prog(96, m),
            )
            discovered_endpoints.extend(auth_stats.get("endpoints") or [])
        prog(99, "Finalizing web scan results")

    sev_order = {"critical":0,"high":1,"medium":2,"low":3,"info":4}
    issues.sort(key=lambda x: (sev_order.get((x.get('severity') or 'info').lower(), 9), -(float(x.get('cvss') or 0))))
    summary = f"Scanned {len(pages_scanned)} page(s), discovered {len(discovered_endpoints)} endpoint(s)/forms. Found {len(issues)} issue(s)."
    return {"issues": issues, "pages": pages_scanned[:100], "endpoints": discovered_endpoints[:200], "summary": summary, "w3_stats": w3_stats, "w4_stats": w4_stats, "w6_stats": w6_stats, "auth_phase_stats": auth_stats}
