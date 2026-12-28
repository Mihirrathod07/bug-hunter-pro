"""Phase 4 authentication profile handling.

Credentials are used only in memory for bounded, authorized login requests.
Raw secret values are never returned by the API, written to logs, or persisted
in findings/reports.
"""
import json
import re
from typing import Any, Dict, Iterable, List, Optional
from urllib.parse import urljoin, urlparse

import httpx

from app.services.scope import ScopeError, normalize_url, same_origin

_HEADER_NAME = re.compile(r"^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$")
_ROLE_NAME = re.compile(r"^[a-zA-Z0-9_.-]{1,40}$")
_CSRF_DEFAULT_NAMES = ("csrf_token", "_csrf", "_csrf_token", "csrf", "authenticity_token")
_SESSION_COOKIE_HINT = re.compile(
    r"(?i)(session|sid|token|auth|jwt|login|connect\.sid|phpsessid|jsessionid|asp\.net|xsrftoken)"
)


def validate_auth_profile_payload(payload: Dict[str, Any], partial: bool = False) -> Dict[str, Any]:
    """Validate and normalize a create/update payload into DB column values."""
    if not isinstance(payload, dict):
        raise ScopeError("Auth profile payload must be an object")
    out: Dict[str, Any] = {}

    if "name" in payload or not partial:
        name = str(payload.get("name") or "").strip()
        if len(name) < 2 or len(name) > 120:
            raise ScopeError("Auth profile name must be 2-120 characters")
        out["name"] = name

    if "role" in payload or not partial:
        role = str(payload.get("role") or "user").strip().lower()
        if not _ROLE_NAME.match(role):
            raise ScopeError("Role may contain only letters, digits, '_', '-' and '.' (max 40)")
        out["role"] = role

    if "mode" in payload or not partial:
        mode = str(payload.get("mode") or "manual").strip().lower()
        if mode not in ("manual", "form_login"):
            raise ScopeError("Auth profile mode must be 'manual' or 'form_login'")
        out["mode"] = mode

    if "login_url" in payload or not partial:
        raw = str(payload.get("login_url") or "").strip()
        if raw:
            raw = normalize_url(raw)
            p = urlparse(raw)
            if p.username is not None or p.password is not None:
                raise ScopeError("Login URL must not contain embedded credentials")
        out["login_url"] = raw

    for raw_key, col in (
        ("username_field", "username_field"),
        ("password_field", "password_field"),
        ("csrf_field", "csrf_field"),
    ):
        if raw_key in payload or not partial:
            value = str(payload.get(raw_key) or "").strip()
            if len(value) > 120:
                raise ScopeError(f"{raw_key} is too long")
            out[col] = value

    if "username" in payload or not partial:
        out["username"] = str(payload.get("username") or "")[:200]

    if "password" in payload or not partial:
        out["password_secret"] = str(payload.get("password") or "")[:2000]

    if "bearer_token" in payload or not partial:
        out["bearer_token"] = str(payload.get("bearer_token") or "")[:4000]

    for raw_key, col in (("headers", "headers_json"), ("cookies", "cookies_json")):
        if raw_key in payload or not partial:
            mapping = payload.get(raw_key) or {}
            if not isinstance(mapping, dict):
                raise ScopeError(f"{raw_key} must be an object")
            clean = _validate_kv(mapping, raw_key)
            out[col] = json.dumps(clean)

    if "notes" in payload or not partial:
        out["notes"] = str(payload.get("notes") or "")[:1000]

    if out.get("mode") == "form_login":
        if not out.get("login_url", ""):
            raise ScopeError("Form-login profiles require a login_url on the target origin")
        if not out.get("username_field") or not out.get("password_field"):
            raise ScopeError("Form-login profiles require username_field and password_field")
    return out


def _validate_kv(mapping: Dict[str, Any], label: str) -> Dict[str, str]:
    clean: Dict[str, str] = {}
    for k, v in mapping.items():
        key = str(k).strip()
        val = str(v)
        if not _HEADER_NAME.match(key):
            raise ScopeError(f"Invalid {label} name: {key[:60]}")
        if "\r" in val or "\n" in val:
            raise ScopeError(f"Invalid newline in {label} value for {key[:60]}")
        if len(val) > 4000:
            raise ScopeError(f"{label} value for {key[:60]} is too long")
        clean[key] = val
    return clean


def _load_kv(raw: Optional[str]) -> Dict[str, str]:
    try:
        data = json.loads(raw or "{}")
        return {str(k): str(v) for k, v in data.items()} if isinstance(data, dict) else {}
    except Exception:
        return {}


def profile_to_out(profile) -> Dict[str, Any]:
    """Sanitized representation: never expose secret values."""
    return {
        "id": profile.id,
        "project_id": profile.project_id,
        "name": profile.name,
        "role": profile.role,
        "mode": profile.mode,
        "login_url": profile.login_url or "",
        "username_field": profile.username_field or "",
        "password_field": profile.password_field or "",
        "username": profile.username or "",
        "csrf_field": profile.csrf_field or "",
        "has_password": bool(profile.password_secret),
        "has_bearer_token": bool(profile.bearer_token),
        "header_names": sorted(_load_kv(profile.headers_json).keys()),
        "cookie_names": sorted(_load_kv(profile.cookies_json).keys()),
        "notes": profile.notes or "",
        "created_at": profile.created_at,
        "updated_at": profile.updated_at,
    }


def redact_secrets(text: str, secrets: Iterable[Optional[str]] = ()) -> str:
    """Remove known credentials and generic Authorization/Set-Cookie values from text."""
    result = str(text or "")
    for secret in secrets:
        if secret and len(str(secret)) >= 4:
            result = result.replace(str(secret), "[REDACTED]")
    result = re.sub(
        r"(?i)(authorization\s*[:=]\s*(?:bearer\s+)?)[^\s;,]+",
        r"\1[REDACTED]",
        result,
    )
    result = re.sub(
        r"(?i)(set-cookie\s*[:=]\s*[^=;\s]+=)[^;\s]+",
        r"\1[REDACTED]",
        result,
    )
    return result


def _set_cookies_from_response(resp: httpx.Response, target: Dict[str, str]) -> List[str]:
    names: List[str] = []
    for header in resp.headers.get_list("set-cookie"):
        pair = header.split(";", 1)[0]
        name, sep, value = pair.partition("=")
        name = name.strip()
        if name and sep:
            target[name] = value.strip()
            names.append(name)
    return names


def _extract_csrf(html: str, field: str) -> str:
    if not field:
        return ""
    match = re.search(
        r"\b" + re.escape(field) + r"""\b[^=:]{0,40}[=:]\s*(?:"([^"]*)"|'([^']*)'|([^\s&;<>]+))""",
        html,
        re.IGNORECASE,
    )
    return (match.group(1) or match.group(2) or match.group(3) or "") if match else ""


def _extract_default_csrf(html: str) -> tuple[str, str]:
    for name in _CSRF_DEFAULT_NAMES:
        token = _extract_csrf(html, name)
        if token:
            return name, token
    return "", ""


def _extract_submit(html: str) -> tuple[str, str]:
    """Find a named submit button (e.g. DVWA's Login=Login) required by the form."""
    for tag in re.findall(r"<input\b[^>]*>", html or "", re.IGNORECASE):
        if not re.search(r"\btype\s*=\s*['\"]?submit\b", tag, re.IGNORECASE):
            continue
        name = re.search(r"\bname\s*=\s*(?:\"([^\"]*)\"|'([^']*)'|([^\s>]+))", tag, re.IGNORECASE)
        if not name:
            continue
        field = name.group(1) or name.group(2) or name.group(3) or ""
        if not field:
            continue
        value = re.search(r"\bvalue\s*=\s*(?:\"([^\"]*)\"|'([^']*)'|([^\s>]+))", tag, re.IGNORECASE)
        return field, (value.group(1) or value.group(2) or value.group(3) or "") if value else ""
    return "", ""


def perform_login(
    profile,
    base_url: str,
    pinned_ip: str,
    scope: Optional[dict] = None,
) -> Dict[str, Any]:
    """Perform a single bounded, same-origin login POST for a form_login profile."""
    from app.services.pinned_http import PinnedHTTPTransport
    from app.services.scope import is_url_in_scope

    login_url = normalize_url(profile.login_url or "")
    if not same_origin(base_url, login_url):
        raise ScopeError("Auth profile login_url must be on the exact target origin")
    if scope and not is_url_in_scope(login_url, base_url, scope):
        raise ScopeError("Auth profile login_url is outside the configured scan scope")

    headers = {"User-Agent": "BugHunterPro/0.1 (authorized testing)"}
    headers.update(_load_kv(profile.headers_json))
    secrets = [profile.password_secret, profile.bearer_token]
    cookies: Dict[str, str] = _load_kv(profile.cookies_json)
    if profile.bearer_token:
        headers.setdefault("Authorization", f"Bearer {profile.bearer_token}")

    login_cookie_names: List[str] = []
    csrf_field = profile.csrf_field or ""
    csrf_token = ""
    submit_field, submit_value = "", ""
    with httpx.Client(
        transport=PinnedHTTPTransport(base_url, pinned_ip),
        follow_redirects=False,
        timeout=10,
        headers=headers,
        cookies=cookies or None,
    ) as client:
        # Fetch login form to obtain an anti-CSRF token if one is rendered.
        try:
            pre = client.get(login_url, timeout=10, follow_redirects=False)
            if pre.status_code in (301, 302, 303, 307, 308):
                location = pre.headers.get("location", "")
                if location and not same_origin(login_url, urljoin(login_url, location)):
                    raise ScopeError("Login page redirected outside the pinned target origin")
            csrf_field, csrf_token = _extract_default_csrf(pre.text or "")
            if profile.csrf_field:
                csrf_field = profile.csrf_field
                csrf_token = _extract_csrf(pre.text or "", profile.csrf_field)
            submit_field, submit_value = _extract_submit(pre.text or "")
            # httpx.Client's jar already stores Set-Cookie from the form GET, so the
            # session-bound CSRF token and POST share the same session cookie.
            login_cookie_names.extend(_set_cookies_from_response(pre, cookies))
        except ScopeError:
            raise
        except httpx.HTTPError:
            pass  # Login POST is still attempted without CSRF if the form GET is unavailable

        data = {}
        if profile.username_field:
            data[profile.username_field] = profile.username or ""
        if profile.password_field:
            data[profile.password_field] = profile.password_secret or ""
        if csrf_field and csrf_token:
            data[csrf_field] = csrf_token
        if submit_field and submit_field not in data:
            data[submit_field] = submit_value
        if not data:
            raise ScopeError("Form-login profile has no credentials to submit")

        try:
            resp = client.post(login_url, data=data, timeout=10, follow_redirects=False)
        except httpx.HTTPError as exc:
            raise ScopeError(redact_secrets(f"Login request failed: {exc}", secrets)) from exc

        location = resp.headers.get("location", "")
        if resp.status_code in (301, 302, 303, 307, 308) and location:
            if not same_origin(login_url, urljoin(login_url, location)):
                # Never follow or send credentials to a foreign origin.
                raise ScopeError("Login response redirected outside the pinned target origin")

        issued = _set_cookies_from_response(resp, cookies)
        login_cookie_names.extend(issued)
        session_cookies = [n for n in issued if _SESSION_COOKIE_HINT.search(n)]
        session_confirmed = bool(session_cookies)
        # Also treat a redirect away from the login page without error as a candidate
        # session when no obvious session cookie name was issued.
        if not session_confirmed and resp.status_code in (200, 301, 302, 303):
            low = (resp.text or "")[:2000].lower()
            if resp.status_code in (301, 302, 303) and "login" not in location.lower():
                session_confirmed = True
            elif resp.status_code == 200 and issued and "invalid" not in low and "incorrect" not in low:
                session_confirmed = True

    return {
        "headers": headers,
        "cookies": cookies,
        "secrets": [s for s in secrets if s],
        "cookie_names": sorted(set(cookies.keys())),
        "header_names": sorted(headers.keys()),
        "login_status": resp.status_code,
        "session_cookie_names": sorted(set(login_cookie_names)),
        "session_confirmed": session_confirmed,
        "csrf_used": bool(csrf_field and csrf_token),
        "login_url": login_url,
    }


def build_auth_context(
    profile,
    base_url: str,
    pinned_ip: str,
    scope: Optional[dict] = None,
) -> Dict[str, Any]:
    """Resolve a stored AuthProfile into a runtime request context (secrets in memory only)."""
    mode = (profile.mode or "manual").lower()
    secrets: List[str] = [s for s in (profile.password_secret, profile.bearer_token) if s]
    headers = _load_kv(profile.headers_json)
    cookies = _load_kv(profile.cookies_json)
    if profile.bearer_token:
        headers.setdefault("Authorization", f"Bearer {profile.bearer_token}")
        secrets.append(f"Bearer {profile.bearer_token}")
    login_cookie_names: List[str] = []
    login_status: Optional[int] = None
    csrf_used = False
    login_url = ""

    if mode == "form_login":
        login = perform_login(profile, base_url, pinned_ip, scope=scope)
        headers = login["headers"]
        cookies = login["cookies"]
        secrets = login["secrets"]
        login_cookie_names = login["session_cookie_names"]
        login_status = login["login_status"]
        csrf_used = login["csrf_used"]
        login_url = login["login_url"]
        session_confirmed = login["session_confirmed"]
    else:
        session_confirmed = bool(headers or cookies)

    return {
        "profile_id": profile.id,
        "name": profile.name,
        "role": (profile.role or "user").lower(),
        "mode": mode,
        "headers": headers,
        "cookies": cookies,
        "secrets": secrets,
        "cookie_names": sorted(set(cookies.keys())),
        "header_names": sorted(set(headers.keys())),
        "session_cookie_names": login_cookie_names,
        "login_status": login_status,
        "login_url": login_url,
        "csrf_used": csrf_used,
        "session_confirmed": session_confirmed,
    }


def verify_auth_profile(profile, base_url: str, pinned_ip: str) -> Dict[str, Any]:
    """Bounded login + baseline GET verification; returns sanitized status only."""
    from app.services.pinned_http import PinnedHTTPTransport
    from app.services.scanner_web import _get_scoped

    ctx = build_auth_context(profile, base_url, pinned_ip)
    headers = {"User-Agent": "BugHunterPro/0.1 (authorized testing)"}
    headers.update(ctx["headers"])
    with httpx.Client(
        transport=PinnedHTTPTransport(base_url, pinned_ip),
        follow_redirects=False,
        timeout=10,
        headers=headers,
        cookies=ctx["cookies"] or None,
    ) as client:
        try:
            resp = _get_scoped(client, base_url, base_url, {}, timeout=10)
            status = resp.status_code
            length = len(resp.content or b"")
            location = resp.headers.get("location", "")
        except ScopeError as exc:
            raise
        except httpx.HTTPError as exc:
            raise ScopeError(redact_secrets(f"Verification request failed: {exc}", ctx["secrets"])) from exc

    login_redirect = bool(location and re.search(r"(?i)(login|signin|sign-in|auth)", location))
    verified = ctx["session_confirmed"] and status < 400 and not login_redirect
    return {
        "profile_id": profile.id,
        "role": ctx["role"],
        "mode": ctx["mode"],
        "verified": verified,
        "http_status": status,
        "response_bytes": length,
        "login_redirect": login_redirect,
        "login_status": ctx["login_status"],
        "csrf_used": ctx["csrf_used"],
        "session_cookie_names": ctx["session_cookie_names"],
        "header_names": ctx["header_names"],
        "cookie_names": ctx["cookie_names"],
        "note": "Credentials and cookie values are never returned or logged; cookie names only.",
    }
