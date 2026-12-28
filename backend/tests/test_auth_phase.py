import unittest
from types import SimpleNamespace
from unittest.mock import patch

import httpx

from app.models.schemas import AuthProfileCreate
from app.services.auth_profiles import (
    profile_to_out,
    redact_secrets,
    validate_auth_profile_payload,
)
from app.services.auth_crawl import _evaluate_matrix, _role_rank, _normalized_hash
from app.services.scan_policy import _validate_auth_config


def _profile(**kwargs):
    data = {
        "id": 7,
        "project_id": 1,
        "name": "Admin",
        "role": "admin",
        "mode": "manual",
        "login_url": "",
        "username_field": "",
        "password_field": "",
        "username": "",
        "password_secret": "SuperSecret123!",
        "csrf_field": "",
        "headers_json": '{"Authorization": "Bearer tok_super_secret_999"}',
        "cookies_json": '{"session": "cookie_value_secret_777"}',
        "bearer_token": "tok_super_secret_999",
        "notes": "",
        "created_at": "2026-01-01T00:00:00",
        "updated_at": "2026-01-01T00:00:00",
    }
    data.update(kwargs)
    return SimpleNamespace(**data)


class AuthProfileValidationTests(unittest.TestCase):
    def test_rejects_invalid_mode_role_and_header_injection(self):
        with self.assertRaisesRegex(Exception, "mode"):
            validate_auth_profile_payload({"name": "valid profile", "mode": "brute"})
        with self.assertRaisesRegex(Exception, "Role"):
            validate_auth_profile_payload({"name": "valid profile", "role": "admin;rm -rf"})
        with self.assertRaisesRegex(Exception, "newline"):
            validate_auth_profile_payload({"name": "valid profile", "headers": {"X-Test": "a\r\nX-Evil: 1"}})

    def test_form_login_requires_url_and_field_names(self):
        with self.assertRaisesRegex(Exception, "login_url"):
            validate_auth_profile_payload({"name": "valid profile", "mode": "form_login"})
        with self.assertRaisesRegex(Exception, "username_field"):
            validate_auth_profile_payload({
                "name": "valid profile", "mode": "form_login", "login_url": "http://127.0.0.1:3000/login",
            })

    def test_scan_policy_limits_auth_profiles(self):
        cfg = {"auth_profile_ids": [1, 2, 3, 4, 5]}
        with self.assertRaisesRegex(Exception, "at most 4"):
            _validate_auth_config(cfg)
        cfg = {"auth_profile_ids": [1, 1]}
        with self.assertRaisesRegex(Exception, "duplicates"):
            _validate_auth_config(cfg)
        cfg = {"auth_profile_id": 3}
        _validate_auth_config(cfg)
        self.assertEqual(cfg["auth_profile_ids"], [3])


class SecretRedactionTests(unittest.TestCase):
    def test_sanitized_profile_hides_all_secret_values(self):
        out = profile_to_out(_profile())
        blob = str(out)
        for secret in ("SuperSecret123!", "tok_super_secret_999", "cookie_value_secret_777"):
            self.assertNotIn(secret, blob)
        self.assertTrue(out["has_password"])
        self.assertTrue(out["has_bearer_token"])
        self.assertEqual(out["cookie_names"], ["session"])

    def test_redact_secrets_scrubs_generic_headers_and_values(self):
        text = "Authorization: Bearer abc123 XYZ; Set-Cookie: session=deadbeef; Path=/ SuperSecret123!"
        clean = redact_secrets(text, ["SuperSecret123!", "abc123 XYZ"])
        for secret in ("SuperSecret123!", "abc123 XYZ", "deadbeef"):
            self.assertNotIn(secret, clean)
        self.assertIn("[REDACTED]", clean)


class FormLoginTests(unittest.TestCase):
    def test_login_rejects_foreign_origin(self):
        from app.services.auth_profiles import perform_login

        profile = _profile(
            mode="form_login", login_url="https://evil.example/login",
            username_field="email", password_field="password",
        )
        with self.assertRaisesRegex(Exception, "exact target origin"):
            perform_login(profile, "http://127.0.0.1:3000", "127.0.0.1")

    def test_login_extracts_csrf_and_returns_cookie_names_only(self):
        from app.services.auth_profiles import perform_login

        def handler(request: httpx.Request) -> httpx.Response:
            if request.method == "GET":
                return httpx.Response(200, text='<form><input name="_csrf" value="csrf-abc"></form>')
            self.assertEqual(request.method, "POST")
            from urllib.parse import unquote_plus
            body = unquote_plus(request.content.decode())
            self.assertIn("SuperSecret123!", body)
            self.assertIn("csrf-abc", body)
            return httpx.Response(
                302,
                headers={"Location": "/dashboard", "Set-Cookie": "session=secret_cookie_value; HttpOnly"},
            )

        profile = _profile(
            mode="form_login", login_url="http://127.0.0.1:3000/login",
            username_field="email", password_field="password", username="admin@lab.test",
            headers_json="{}", cookies_json="{}", bearer_token="",
        )
        with patch("app.services.pinned_http.PinnedHTTPTransport", side_effect=lambda *_a, **_kw: httpx.MockTransport(handler)):
            ctx = perform_login(profile, "http://127.0.0.1:3000", "127.0.0.1")
        self.assertEqual(ctx["login_status"], 302)
        self.assertTrue(ctx["session_confirmed"])
        self.assertTrue(ctx["csrf_used"])
        self.assertEqual(ctx["cookies"]["session"], "secret_cookie_value")
        self.assertNotIn("secret_cookie_value", str(ctx["session_cookie_names"]))
        # Only the in-memory 'secrets' list holds credentials for redaction;
        # all log/report-facing fields must stay secret-free.
        public_ctx = {k: v for k, v in ctx.items() if k != "secrets"}
        self.assertNotIn("SuperSecret123!", str(public_ctx))

    def test_pre_get_session_cookie_is_sent_with_csrf_post(self):
        """DVWA-style forms set PHPSESSID on GET login and validate CSRF against it on POST."""
        from app.services.auth_profiles import perform_login

        seen = {}

        def handler(request: httpx.Request) -> httpx.Response:
            if request.method == "GET":
                return httpx.Response(
                    200,
                    text="<form><input type='hidden' name='user_token' value='csrf-xyz'>"
                         "<input type='submit' value='Login' name='Login'></form>",
                    headers={"Set-Cookie": "PHPSESSID=session_from_get; path=/"},
                )
            seen["cookie"] = request.headers.get("cookie", "")
            from urllib.parse import unquote_plus
            body = unquote_plus(request.content.decode())
            seen["csrf"] = "csrf-xyz" in body
            seen["submit"] = "Login=Login" in body
            self.assertIn("PHPSESSID=session_from_get", seen["cookie"])
            return httpx.Response(
                302,
                headers={"Location": "/index.php"},
            )

        profile = _profile(
            mode="form_login", login_url="http://127.0.0.1:8080/login.php",
            username_field="username", password_field="password", csrf_field="user_token",
            username="admin", headers_json="{}", cookies_json="{}", bearer_token="",
        )
        with patch("app.services.pinned_http.PinnedHTTPTransport", side_effect=lambda *_a, **_kw: httpx.MockTransport(handler)):
            ctx = perform_login(profile, "http://127.0.0.1:8080", "127.0.0.1")
        self.assertTrue(seen["csrf"])
        self.assertTrue(seen["submit"])
        self.assertEqual(ctx["login_status"], 302)
        self.assertTrue(ctx["session_confirmed"])
        self.assertEqual(ctx["cookies"]["PHPSESSID"], "session_from_get")


class RoleMatrixTests(unittest.TestCase):
    def test_role_ranks_prioritize_admin_over_user_and_anonymous(self):
        self.assertLess(_role_rank("admin"), _role_rank("user"))
        self.assertLess(_role_rank("user"), _role_rank("guest"))

    def test_normalized_hash_ignores_csrf_token_churn(self):
        a = '<input name="csrf_token" value="aaa"/>hello'
        b = '<input name="csrf_token" value="bbb"/>hello'
        self.assertEqual(_normalized_hash(a), _normalized_hash(b))

    def test_matrix_flags_lower_role_access_and_suppresses_spa_fallback(self):
        class FakeClient:
            def __init__(self, role):
                self.role = role

            def get(self, url, **kwargs):
                if url.endswith("/spa"):
                    return httpx.Response(200, text="<html>SPA_INDEX</html>")
                if self.role == "admin":
                    return httpx.Response(403, text="denied")
                return httpx.Response(200, text=f"data for {self.role}")

        participants = [
            {"key": "anonymous", "label": "anonymous", "role": "anonymous", "client": FakeClient("anonymous")},
            {"key": "user", "label": "User (user)", "role": "user", "client": FakeClient("user")},
            {"key": "admin", "label": "Admin (admin)", "role": "admin", "client": FakeClient("admin")},
        ]
        issues, seen = [], set()
        stats = {"evaluated": 0, "role_differences": 0, "spa_suppressed": 0, "blocked": 0, "errors": 0}
        matrix = _evaluate_matrix(
            ["http://127.0.0.1:3000/admin/orders", "http://127.0.0.1:3000/spa"],
            participants, "http://127.0.0.1:3000", {},
            _normalized_hash("<html>SPA_INDEX</html>"), set(),
            type("B", (), {"allowed": lambda self: True, "used": 0, "take": lambda self: None})(),
            stats, issues, seen, ["SuperSecret123!"],
        )
        self.assertEqual(len(matrix), 1)  # SPA fallback row is suppressed, not reported
        self.assertEqual(stats["spa_suppressed"], 1)
        self.assertTrue(any("Role-based access control mismatch" in i["title"] for i in issues))
        self.assertTrue(all("SuperSecret123!" not in str(i) for i in issues))


if __name__ == "__main__":
    unittest.main()
