"""Phase 4: authenticated crawl, role matrix and authenticated safe checks.

All network requests use the pinned target transport, same-origin/scope checks
and strict request budgets. Only GET probes are issued here (plus the single
bounded login POST handled by auth_profiles.perform_login).
"""
import hashlib
import re
from typing import Any, Callable, Dict, List, Optional
from urllib.parse import urlparse

import httpx

from app.services.auth_profiles import redact_secrets
from app.services.html_parse import extract_forms, extract_links, extract_script_sources
from app.services.scope import ScopeError, is_url_in_scope, same_origin

_LOGOUT_PATH = re.compile(r"(?i)/(logout|signout|sign-out|logoff|auth/logout|account/logout)(?:/|\?|$)")
_LOGIN_PATH = re.compile(r"(?i)(login|signin|sign-in)")
_ADMIN_PATH = re.compile(r"(?i)(admin|administrator|internal|staff|moderator|manage|dashboard|account|profile|order|invoice|user|api)")
_TOKEN_VALUE = re.compile(
    r"(?i)(\b(?:csrf[_-]?token|_csrf|nonce|authenticity_token)\b[^=:]{0,40}[=:]\s*[\"']?)[^\"'\s&,;<>]+"
)


class _Budget:
    def __init__(self, limit: int = 180):
        self.limit = limit
        self.used = 0

    def allowed(self) -> bool:
        return self.used < self.limit

    def take(self):
        self.used += 1


def _role_rank(role: str) -> int:
    r = (role or "").lower()
    if any(k in r for k in ("admin", "root", "super", "owner")):
        return 0
    if any(k in r for k in ("moderator", "editor", "staff", "manager", "support")):
        return 1
    if any(k in r for k in ("user", "member", "customer", "standard", "basic", "tester")):
        return 2
    if any(k in r for k in ("guest", "anon", "public", "trial")):
        return 3
    return 2


def _body_hash(body: bytes | str) -> str:
    data = body.encode("utf-8", errors="ignore") if isinstance(body, str) else (body or b"")
    return hashlib.sha256(data).hexdigest()[:16]


def _normalized_hash(body: bytes | str) -> str:
    text = body.decode("utf-8", errors="ignore") if isinstance(body, bytes) else (body or "")
    text = _TOKEN_VALUE.sub(r"\1[REDACTED]", text)
    return _body_hash(text)


def _client_for(ctx: Dict[str, Any], base_url: str, pinned_ip: str) -> httpx.Client:
    from app.services.pinned_http import PinnedHTTPTransport

    headers = {"User-Agent": "BugHunterPro/0.1 (authorized testing)"}
    headers.update(ctx.get("headers") or {})
    return httpx.Client(
        transport=PinnedHTTPTransport(base_url, pinned_ip),
        follow_redirects=False,
        timeout=10,
        headers=headers,
        cookies=ctx.get("cookies") or None,
    )


def _is_logout(url: str) -> bool:
    try:
        return bool(_LOGOUT_PATH.search(urlparse(url).path or ""))
    except Exception:
        return False


def _safe_get(
    client: httpx.Client, url: str, base_url: str, scope: dict, budget: _Budget,
    stats: Dict[str, int],
) -> Optional[httpx.Response]:
    from app.services.scanner_web import _get_scoped

    if not budget.allowed() or not is_url_in_scope(url, base_url, scope) or _is_logout(url):
        return None
    budget.take()
    try:
        return _get_scoped(client, url, base_url, scope, timeout=8)
    except ScopeError:
        stats["blocked"] += 1
        return None
    except httpx.HTTPError:
        stats["errors"] += 1
        return None


def _signature(resp: httpx.Response, index_hash: str) -> Dict[str, Any]:
    body = resp.content or b""
    content_type = (resp.headers.get("content-type") or "").lower()
    loc = resp.headers.get("location", "")
    head = (body[:300].decode("utf-8", errors="ignore") if isinstance(body, bytes) else body[:300]).lower()
    is_html = "text/html" in content_type or "<html" in head
    return {
        "status": resp.status_code,
        "length": len(body),
        "hash": _body_hash(body),
        "normalized_hash": _normalized_hash(body),
        "content_type": content_type.split(";", 1)[0],
        "login_redirect": bool(loc and _LOGIN_PATH.search(loc)),
        "spa_fallback": bool(is_html and index_hash and _body_hash(body) == index_hash),
    }


def _add_candidate_issue(issues: List[Dict[str, Any]], seen: set, issue: Dict[str, Any]):
    from app.services.scanner_web import _add

    _add(issues, seen, issue)


def _evaluate_matrix(
    candidates: List[str],
    participants: List[Dict[str, Any]],  # [{"key","label","role","client"}]
    base_url: str,
    scope: dict,
    index_hash: str,
    auth_only_urls: set,
    budget: _Budget,
    stats: Dict[str, int],
    issues: List[Dict[str, Any]],
    seen: set,
    secrets: List[str],
) -> List[Dict[str, Any]]:
    matrix: List[Dict[str, Any]] = []
    for url in candidates:
        if not budget.allowed() or len(matrix) >= 40:
            break
        row = {"url": url, "roles": {}}
        for p in participants:
            resp = _safe_get(p["client"], url, base_url, scope, budget, stats)
            row["roles"][p["key"]] = (
                _signature(resp, index_hash) if resp else {"status": 0, "error": True}
            )
        stats["evaluated"] += 1
        entries = [(p, row["roles"][p["key"]]) for p in participants if not row["roles"][p["key"]].get("error")]
        if len(entries) < 2:
            continue
        if all(sig.get("spa_fallback") for _, sig in entries):
            stats["spa_suppressed"] += 1
            continue

        # 1) Privilege / function-level authorization mismatch (lower role succeeds where higher role is denied)
        # Lower _role_rank == higher privilege; anonymous is ranked lowest.
        ordered = sorted(entries, key=lambda pair: (_role_rank(pair[0]["role"]), pair[0]["key"] == "anonymous"))
        high_denied = next(
            ((p, s) for p, s in ordered if s["status"] in (401, 403) and not s.get("spa_fallback")),
            None,
        )
        low_allowed = None
        if high_denied:
            low_allowed = next(
                ((p, s) for p, s in reversed(ordered)
                 if _role_rank(p["role"]) > _role_rank(high_denied[0]["role"])
                 and 200 <= s["status"] < 300
                 and not s.get("spa_fallback")),
                None,
            )
        if low_allowed and high_denied:
            is_privileged = bool(_ADMIN_PATH.search(urlparse(url).path or "")) or high_denied[0]["role"] in ("admin", "administrator")
            sev = "high" if is_privileged else "medium"
            stats["role_differences"] += 1
            _add_candidate_issue(issues, seen, {
                "title": "Role-based access control mismatch (privilege escalation / BFLA candidate)",
                "category": "Broken Access Control",
                "owasp_category": "A01:2021 Broken Access Control / API5:2023 Broken Function Level Authorization",
                "severity": sev, "cvss": 7.5 if sev == "high" else 5.3,
                "affected_url": url, "method": "GET", "parameter": "",
                "payload": "",
                "evidence": redact_secrets(
                    f"Role '{low_allowed[0]['label']}' received HTTP {low_allowed[1]['status']} "
                    f"({low_allowed[1]['length']} bytes) while higher-privilege role '{high_denied[0]['label']}' "
                    f"received HTTP {high_denied[1]['status']} for GET {url}. Non-SPA responses.",
                    secrets,
                ),
                "request_evidence": f"GET {url[:250]} as role '{low_allowed[0]['label']}' and '{high_denied[0]['label']}'",
                "response_evidence": f"HTTP {low_allowed[1]['status']} vs HTTP {high_denied[1]['status']}",
                "impact": "A lower-privileged principal may reach functionality or data intended for a higher-privileged role.",
                "remediation": "Enforce server-side function- and role-level authorization on every endpoint and deny by default.",
                "reproduction": f"GET {url} with each role's authorized session and compare status codes and returned data.",
                "confidence": "low",
            })

        # 2) Auth-only discovered endpoint reachable anonymously
        anon = next((s for p, s in entries if p["key"] == "anonymous"), None)
        authed_ok = next(
            ((p, s) for p, s in entries if p["key"] != "anonymous" and 200 <= s["status"] < 300 and not s.get("spa_fallback")),
            None,
        )
        if anon and authed_ok and 200 <= anon["status"] < 300 and not anon.get("spa_fallback") and url in auth_only_urls:
            stats["role_differences"] += 1
            _add_candidate_issue(issues, seen, {
                "title": "Authenticated-discovered endpoint accessible without authentication",
                "category": "Broken Access Control",
                "owasp_category": "A01:2021 Broken Access Control / API2:2023 Broken Authentication",
                "severity": "medium", "cvss": 5.3,
                "affected_url": url, "method": "GET", "parameter": "", "payload": "",
                "evidence": redact_secrets(
                    f"Endpoint discovered during authenticated crawl as role '{authed_ok[0]['label']}' "
                    f"also returned HTTP {anon['status']} ({anon['length']} bytes) anonymously.",
                    secrets,
                ),
                "request_evidence": f"GET {url[:250]} (anonymous and authenticated session)",
                "response_evidence": f"anonymous HTTP {anon['status']}, authenticated HTTP {authed_ok[1]['status']}",
                "impact": "Protected functionality or data may be exposed to unauthenticated users.",
                "remediation": "Require authentication by default for endpoints not explicitly classified as public.",
                "reproduction": f"GET {url} with and without credentials in an authorized test environment.",
                "confidence": "low",
            })

        # 3) Role-dependent content on the same resource (possible horizontal privilege / IDOR differential)
        ok_entries = [
            (p, s) for p, s in entries
            if 200 <= s["status"] < 300 and not s.get("spa_fallback")
        ]
        hashes = {s["normalized_hash"] for _, s in ok_entries}
        if len(hashes) > 1 and len(ok_entries) >= 2 and stats["role_differences"] < 12:
            labels = ", ".join(f"{p['label']}={s['length']}B" for p, s in ok_entries[:4])
            stats["role_differences"] += 1
            _add_candidate_issue(issues, seen, {
                "title": "Role-dependent response differential on same resource (IDOR/authz candidate)",
                "category": "Broken Access Control",
                "owasp_category": "A01:2021 Broken Access Control / API1:2023 Broken Object Level Authorization",
                "severity": "medium", "cvss": 5.0,
                "affected_url": url, "method": "GET", "parameter": "", "payload": "",
                "evidence": redact_secrets(
                    f"GET {url} returned {len(hashes)} distinct normalized response bodies across roles ({labels}); "
                    "anti-CSRF tokens/nonces were normalized out before comparison.",
                    secrets,
                ),
                "request_evidence": f"GET {url[:250]} with each authorized role session",
                "response_evidence": f"Distinct normalized body hashes: {', '.join(sorted(hashes)[:4])}",
                "impact": "Different principals may receive different object data for the same resource, indicating missing object-level authorization.",
                "remediation": "Authorize every object access against the authenticated principal and return consistent 404/403 for unauthorized objects.",
                "reproduction": f"Compare GET {url} responses across the listed role accounts in an authorized environment.",
                "confidence": "low",
            })
        matrix.append(row)
    return matrix


def run_auth_phase(
    base_url: str,
    config: dict,
    auth_contexts: List[Dict[str, Any]],
    anon: Dict[str, Any],
    issues: List[Dict[str, Any]],
    seen: set,
    progress_cb: Optional[Callable[[int, str], None]] = None,
) -> Dict[str, Any]:
    stats: Dict[str, Any] = {
        "enabled": True,
        "profiles": [],
        "requests": 0,
        "blocked": 0,
        "errors": 0,
        "authenticated_pages": 0,
        "authenticated_endpoints": 0,
        "endpoints": [],
        "evaluated": 0,
        "role_matrix_evaluated": 0,
        "role_differences": 0,
        "spa_suppressed": 0,
        "session_status": [],
        "matrix": [],
    }
    if not auth_contexts:
        stats["enabled"] = False
        return stats

    pinned_ip = config.get("pinned_ip")
    if not pinned_ip:
        raise ScopeError("Validated target IP pin is missing")
    scope = config.get("scope") or {}
    max_pages = max(1, min(int(config.get("auth_max_pages", 20)), 60))
    max_matrix_urls = max(1, min(int(config.get("role_matrix_max_urls", 20)), 40))
    enable_matrix = bool(config.get("role_matrix", True))
    budget = _Budget(limit=260)
    all_secrets: List[str] = []
    for ctx in auth_contexts:
        all_secrets.extend(ctx.get("secrets") or [])

    index_hash = anon.get("index_body_hash") or ""
    anon_pages = list(anon.get("pages") or [])
    anon_page_set = set(anon_pages)
    contexts = sorted(auth_contexts, key=lambda c: (_role_rank(c.get("role")), c.get("profile_id", 0)))
    participants: List[Dict[str, Any]] = []
    role_pages: Dict[str, List[str]] = {}
    primary_client: Optional[httpx.Client] = None
    primary_ctx: Optional[Dict[str, Any]] = None
    auth_only_urls: set = set()

    def prog(pct: int, msg: str = ""):
        if progress_cb:
            try:
                progress_cb(pct, msg)
            except Exception:
                pass

    prog(90, f"Phase 4: initializing {len(contexts)} auth profile(s) for authenticated crawl")
    for ctx in contexts:
        label = f"{ctx['name']} ({ctx['role']})"
        stats["profiles"].append({"name": ctx["name"], "role": ctx["role"], "mode": ctx["mode"]})
        client = _client_for(ctx, base_url, pinned_ip)
        try:
            resp = _safe_get(client, base_url, base_url, scope, budget, stats)
            if resp is None:
                stats["session_status"].append({"role": ctx["role"], "name": ctx["name"], "ok": False, "reason": "baseline request blocked or failed"})
                prog(91, redact_secrets(f"Auth role '{label}': baseline request blocked/failed; skipping.", all_secrets))
                client.close()
                continue
            sig = _signature(resp, index_hash)
            login_redirect = sig["login_redirect"] or resp.status_code in (401, 403)
            session_ok = not login_redirect and (
                bool(ctx.get("session_confirmed")) or bool(ctx.get("cookie_names")) or bool(ctx.get("header_names"))
            )
            stats["session_status"].append({
                "role": ctx["role"], "name": ctx["name"], "ok": session_ok,
                "http_status": sig["status"], "login_redirect": sig["login_redirect"],
                "session_cookie_names": ctx.get("session_cookie_names") or [],
            })
            if not session_ok:
                prog(91, redact_secrets(
                    f"Auth role '{label}': session not confirmed (HTTP {sig['status']}"
                    + (", login redirect" if sig["login_redirect"] else "") + "); skipping authenticated crawl.",
                    all_secrets,
                ))
                client.close()
                continue

            if primary_client is None:
                primary_client = client
                primary_ctx = ctx
            participants.append({"key": ctx["name"], "label": label, "role": ctx["role"], "client": client})

            # Authenticated crawl: start from baseline + discovered anonymous links + login URL.
            queue = [base_url] + [u for u in anon_pages if is_url_in_scope(u, base_url, scope)][:10]
            if ctx.get("login_url") and is_url_in_scope(ctx["login_url"], base_url, scope):
                queue.append(ctx["login_url"])
            visited = set()
            crawled: List[str] = []
            while queue and len(crawled) < max_pages and budget.allowed():
                url = queue.pop(0).split("#")[0]
                if url in visited or not is_url_in_scope(url, base_url, scope) or _is_logout(url):
                    continue
                visited.add(url)
                r = _safe_get(client, url, base_url, scope, budget, stats)
                if r is None:
                    continue
                final_url = str(r.url)
                if not is_url_in_scope(final_url, base_url, scope):
                    stats["blocked"] += 1
                    continue
                crawled.append(final_url)
                from app.services.scanner_web import scan_headers, scan_html_passive
                scan_headers(final_url, r, issues, seen)
                body = r.text or ""
                scan_html_passive(final_url, body, issues, seen)
                for link in extract_links(body, final_url, limit=max_pages)[:max_pages]:
                    if is_url_in_scope(link, base_url, scope) and not _is_logout(link):
                        _record_auth_endpoint(stats, link, "GET", f"auth_crawl:{ctx['role']}")
                        if link not in visited:
                            queue.append(link)
                for ep in extract_js_endpoints_local(body, final_url):
                    if is_url_in_scope(ep, base_url, scope):
                        _record_auth_endpoint(stats, ep, "GET", f"auth_script:{ctx['role']}")
                for form in extract_forms(body, final_url)[:10]:
                    action = form.get("action") or final_url
                    if is_url_in_scope(action, base_url, scope):
                        _record_auth_endpoint(stats, action, (form.get("method") or "GET").upper(), f"auth_form:{ctx['role']}")
            role_pages[ctx["role"]] = crawled
            stats["authenticated_pages"] += len(crawled)
            for u in crawled:
                if u not in anon_page_set:
                    auth_only_urls.add(u)
            prog(92, f"Phase 4: role '{ctx['role']}' crawled {len(crawled)} authenticated page(s)")
        except ScopeError as exc:
            stats["session_status"].append({"role": ctx["role"], "name": ctx["name"], "ok": False, "reason": str(exc)[:200]})
            prog(92, redact_secrets(f"Auth role '{label}' blocked by scope policy: {exc}", all_secrets))
            client.close()

    stats["requests"] = budget.used
    stats["authenticated_endpoints"] = len(stats["endpoints"])

    # Build candidate set for role comparison.
    candidates: List[str] = []
    seen_cand = set()
    pool = list(auth_only_urls) + anon_pages + [u for pages in role_pages.values() for u in pages]
    for u in pool:
        u = u.split("#")[0]
        if u in seen_cand or not is_url_in_scope(u, base_url, scope) or _is_logout(u):
            continue
        seen_cand.add(u)
        score = 0
        if _ADMIN_PATH.search(urlparse(u).path or ""):
            score += 3
        if "?" in u:
            score += 2
        if u in auth_only_urls:
            score += 2
        if u == base_url:
            score -= 5
        candidates.append((score, u))
    candidates = [u for _, u in sorted(candidates, key=lambda x: (-x[0], x[1]))[:max_matrix_urls]]

    if enable_matrix and participants and candidates:
        from app.services.pinned_http import PinnedHTTPTransport

        anon_client = httpx.Client(
            transport=PinnedHTTPTransport(base_url, pinned_ip),
            follow_redirects=False, timeout=10,
            headers={"User-Agent": "BugHunterPro/0.1 (authorized testing)"},
        )
        all_participants = [{"key": "anonymous", "label": "anonymous", "role": "anonymous", "client": anon_client}] + participants
        try:
            prog(94, f"Phase 4: comparing {len(candidates)} endpoint(s) across {len(all_participants)} role(s)")
            stats["matrix"] = _evaluate_matrix(
                candidates, all_participants, base_url, scope, index_hash,
                auth_only_urls, budget, stats, issues, seen, all_secrets,
            )
        finally:
            anon_client.close()
            for p in participants:
                if p["client"] is not primary_client:
                    p["client"].close()
            participants = []
    else:
        for p in participants:
            if p["client"] is not primary_client:
                p["client"].close()
        participants = []

    # Authenticated safe injection / authorization probes on the primary role session.
    if primary_client is not None and primary_ctx is not None:
        from app.services.scanner_web import test_open_redirect, test_reflected_xss, test_sqli_error
        from app.services.w3_access_control import run_w3_access_control

        auth_urls = [u for pages in role_pages.values() for u in pages if is_url_in_scope(u, base_url, scope)]
        uniq_urls = list(dict.fromkeys(auth_urls))
        param_urls = [u for u in uniq_urls if "?" in u][:5]
        for u in param_urls:
            test_open_redirect(primary_client, u, issues, seen)
            test_reflected_xss(primary_client, u, issues, seen)
            test_sqli_error(primary_client, u, issues, seen)
        stats["authenticated_deep_urls"] = len(param_urls)

        try:
            w3_cfg = dict(config)
            w3_cfg["auth"] = {
                "headers": dict(primary_ctx.get("headers") or {}),
                "cookies": dict(primary_ctx.get("cookies") or {}),
            }
            w3_stats = run_w3_access_control(
                primary_client, base_url, uniq_urls[:15], [], anon.get("index_html") or "",
                issues, seen, scope, config=w3_cfg, prog=None,
            )
            stats["w3_authenticated_requests"] = w3_stats.get("requests", 0)
        except Exception as exc:
            stats["w3_authenticated_error"] = redact_secrets(str(exc)[:180], all_secrets)
        finally:
            primary_client.close()

    stats["requests"] = budget.used
    stats["authenticated_endpoints"] = len(stats["endpoints"])
    stats["role_matrix_evaluated"] = stats["evaluated"]
    prog(96, (
        f"Auth phase complete: {len(contexts)} profile(s), {stats['authenticated_pages']} authenticated page(s), "
        f"{stats['role_matrix_evaluated']} role-matrix URL(s), {stats['role_differences']} differential candidate(s), "
        f"{stats['spa_suppressed']} SPA fallback(s) suppressed, {stats['requests']} safe probe(s)"
    ))
    return stats


def extract_js_endpoints_local(html: str, base_url: str, limit: int = 10) -> List[str]:
    from urllib.parse import urljoin

    out: List[str] = []
    for src in extract_script_sources(html, base_url, limit=limit):
        if "?" in src:
            out.append(src)
    for match in re.finditer(r"""["'](/[a-zA-Z0-9_./?&=%:-]+)["']""", html or ""):
        candidate = urljoin(base_url, match.group(1))
        if "?" in candidate and same_origin(base_url, candidate):
            out.append(candidate)
        if len(out) >= limit:
            break
    return list(dict.fromkeys(out))[:limit]


def _record_auth_endpoint(stats: Dict[str, Any], url: str, method: str, source: str):
    stats["endpoints"].append({"url": url, "method": method, "source": source, "has_params": "?" in url, "notes": ""})
