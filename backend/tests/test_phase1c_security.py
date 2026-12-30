import unittest
from unittest.mock import patch

from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.config import settings
from app.core.database import Base, get_db
from app.main import app
from app.api.routes import auth as auth_routes


class Phase1CSecurityTests(unittest.TestCase):
    def setUp(self):
        with auth_routes._LOGIN_ATTEMPTS_LOCK:
            auth_routes._LOGIN_ATTEMPTS.clear()
        self.engine = create_engine(
            "sqlite://",
            connect_args={"check_same_thread": False},
            poolclass=StaticPool,
        )
        Base.metadata.create_all(bind=self.engine)
        self.Session = sessionmaker(autocommit=False, autoflush=False, bind=self.engine)
        self.db = self.Session()

        self.secret_patch = patch.object(
            settings, "jwt_secret_key",
            "phase1c-test-secret-with-more-than-32-bytes-for-isolated-tests",
        )
        self.secret_patch.start()
        self.attempts_patch = patch.object(settings, "login_max_failed_attempts", 5)
        self.attempts_patch.start()
        self.lockout_patch = patch.object(settings, "login_lockout_minutes", 15)
        self.lockout_patch.start()

        self.previous_overrides = app.dependency_overrides.copy()

        def override_get_db():
            try:
                yield self.db
            finally:
                pass

        app.dependency_overrides[get_db] = override_get_db
        # Deliberately avoid context-manager startup; production DB is untouched.
        self.client = TestClient(app)

    def tearDown(self):
        self.client.close()
        app.dependency_overrides.clear()
        app.dependency_overrides.update(self.previous_overrides)
        self.db.rollback()
        self.db.close()
        Base.metadata.drop_all(bind=self.engine)
        self.engine.dispose()
        self.lockout_patch.stop()
        self.attempts_patch.stop()
        self.secret_patch.stop()

    def _register(self):
        response = self.client.post(
            "/api/v1/auth/register",
            json={
                "email": "phase1c@example.invalid",
                "username": "phase1c_user",
                "full_name": "Phase 1C Test",
                "password": "Strong-Test-Password-123!",
            },
        )
        self.assertEqual(response.status_code, 201, response.text)
        return response

    def test_register_and_login_succeeds(self):
        self._register()
        response = self.client.post(
            "/api/v1/auth/login",
            json={"email": "phase1c@example.invalid", "password": "Strong-Test-Password-123!"},
        )
        self.assertEqual(response.status_code, 200, response.text)
        self.assertEqual(response.json()["token_type"], "bearer")
        self.assertTrue(response.json()["access_token"])

    def test_failed_logins_lock_account(self):
        self._register()
        for _ in range(5):
            response = self.client.post(
                "/api/v1/auth/login",
                json={"email": "phase1c@example.invalid", "password": "Wrong-Password-123!"},
            )
            self.assertEqual(response.status_code, 401, response.text)

        response = self.client.post(
            "/api/v1/auth/login",
            json={"email": "phase1c@example.invalid", "password": "Strong-Test-Password-123!"},
        )
        self.assertEqual(response.status_code, 401, response.text)

    def test_auth_responses_have_no_store_header(self):
        response = self.client.post(
            "/api/v1/auth/login",
            json={"email": "missing@example.invalid", "password": "not-the-password"},
        )
        self.assertEqual(response.status_code, 401)
        self.assertEqual(response.headers.get("cache-control"), "no-store")

    def test_security_headers_are_present(self):
        response = self.client.get("/health")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.headers.get("x-content-type-options"), "nosniff")
        self.assertEqual(response.headers.get("x-frame-options"), "DENY")
        self.assertEqual(
            response.headers.get("referrer-policy"),
            "strict-origin-when-cross-origin",
        )
        self.assertIn("permissions-policy", response.headers)



    def test_login_ip_rate_limit(self):
        self._register()
        for _ in range(settings.login_ip_max_attempts):
            response = self.client.post(
                "/api/v1/auth/login",
                json={"email": "missing-rate-limit@example.invalid", "password": "Wrong-Password-123!"},
            )
            self.assertEqual(response.status_code, 401, response.text)

        limited = self.client.post(
            "/api/v1/auth/login",
            json={"email": "missing-rate-limit@example.invalid", "password": "Wrong-Password-123!"},
        )
        self.assertEqual(limited.status_code, 429, limited.text)
        self.assertGreaterEqual(int(limited.headers.get("retry-after", "0")), 1)

    def test_unknown_user_uses_dummy_password_hash(self):
        with patch.object(auth_routes, "verify_password", wraps=auth_routes.verify_password) as verifier:
            response = self.client.post(
                "/api/v1/auth/login",
                json={"email": "not-present@example.invalid", "password": "Wrong-Password-123!"},
            )
        self.assertEqual(response.status_code, 401)
        verifier.assert_called_once()
if __name__ == "__main__":
    unittest.main()
