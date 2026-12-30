"""HTTP-level integration tests for Phase 1B authentication and RBAC.

Uses a private in-memory SQLite database and real JWT verification. The app's
startup hook is deliberately not entered, so the configured project database
is never initialized or modified by these tests.
"""
import unittest
from unittest.mock import patch

from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.pool import StaticPool
from sqlalchemy.orm import sessionmaker

from app.config import settings
from app.core.database import Base, get_db
from app.core.security import create_access_token
from app.main import app
from app.models.all_models import Project, User


class RbacHttpIntegrationTests(unittest.TestCase):
    def setUp(self):
        # A fresh in-memory database per test prevents order-dependent results.
        self.engine = create_engine(
            "sqlite://",
            connect_args={"check_same_thread": False},
            poolclass=StaticPool,
        )
        Base.metadata.create_all(bind=self.engine)
        TestSession = sessionmaker(
            autocommit=False,
            autoflush=False,
            bind=self.engine,
        )
        self.db = TestSession()
        self._secret_patch = patch.object(
            settings,
            "jwt_secret_key",
            "phase1b-http-integration-test-secret-not-for-production",
        )
        self._secret_patch.start()

        def override_get_db():
            try:
                yield self.db
            finally:
                pass

        self._previous_overrides = app.dependency_overrides.copy()
        app.dependency_overrides[get_db] = override_get_db

        # Do not use TestClient as a context manager: that would run the
        # application's startup hook, which initializes the real DB engine.
        self.client = TestClient(app)

    def tearDown(self):
        self.client.close()
        app.dependency_overrides.clear()
        app.dependency_overrides.update(self._previous_overrides)
        self.db.rollback()
        self.db.close()
        Base.metadata.drop_all(bind=self.engine)
        self.engine.dispose()
        self._secret_patch.stop()

    def _make_user(self, role):
        user = User(
            email=f"rbac-{role}@example.invalid",
            username=f"rbac_{role}",
            full_name=f"RBAC {role}",
            global_role=role,
            status="active",
            password_hash="not-used-by-these-token-auth-tests",
        )
        self.db.add(user)
        self.db.commit()
        self.db.refresh(user)
        token, _expires = create_access_token(user)
        return token

    def test_protected_dashboard_without_token_returns_401(self):
        response = self.client.get("/api/v1/dashboard/stats")
        self.assertEqual(response.status_code, 401, response.text)

    def test_viewer_cannot_create_project_returns_403(self):
        token = self._make_user("viewer")
        response = self.client.post(
            "/api/v1/projects/",
            headers={"Authorization": f"Bearer {token}"},
            json={
                "name": "Viewer must not create this",
                "client_name": "RBAC test",
                "description": "HTTP authorization test",
            },
        )
        self.assertEqual(response.status_code, 403, response.text)
        self.assertEqual(self.db.query(Project).count(), 0)

    def test_permitted_user_can_access_protected_dashboard(self):
        token = self._make_user("user")
        response = self.client.get(
            "/api/v1/dashboard/stats",
            headers={"Authorization": f"Bearer {token}"},
        )
        self.assertEqual(response.status_code, 200, response.text)
        body = response.json()
        self.assertIn("total_projects", body)
        self.assertIn("total_scans", body)

    def test_permitted_user_can_create_project(self):
        token = self._make_user("user")
        response = self.client.post(
            "/api/v1/projects/",
            headers={"Authorization": f"Bearer {token}"},
            json={
                "name": "RBAC permitted user project",
                "client_name": "RBAC integration",
                "description": "Created in isolated in-memory test DB",
            },
        )
        self.assertEqual(response.status_code, 200, response.text)
        self.assertEqual(response.json()["name"], "RBAC permitted user project")


if __name__ == "__main__":
    unittest.main()
