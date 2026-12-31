import unittest
from pathlib import Path
import tempfile
from datetime import datetime, timedelta
from unittest.mock import patch
from concurrent.futures import ThreadPoolExecutor
from threading import Barrier

from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.config import settings
from app.core.database import Base, get_db
from app.core.security import decode_access_token
from app.main import app
from app.api.routes import auth as auth_routes
from app.models.all_models import AuthSession, RefreshToken, User
from app.core.time import utcnow_naive


class Phase1DAuthSessionTests(unittest.TestCase):
    def setUp(self):
        with auth_routes._LOGIN_ATTEMPTS_LOCK:
            auth_routes._LOGIN_ATTEMPTS.clear()

        self.engine = create_engine(
            "sqlite://",
            connect_args={"check_same_thread": False},
            poolclass=StaticPool,
        )
        Base.metadata.create_all(bind=self.engine)
        self.Session = sessionmaker(
            autocommit=False,
            autoflush=False,
            bind=self.engine,
        )
        self.db = self.Session()

        self.secret_patch = patch.object(
            settings,
            "jwt_secret_key",
            "phase1d-session-tests-secret-with-more-than-32-bytes",
        )
        self.secret_patch.start()

        self.previous_overrides = app.dependency_overrides.copy()

        def override_get_db():
            try:
                yield self.db
            finally:
                pass

        app.dependency_overrides[get_db] = override_get_db
        self.client = TestClient(app)

        self.email = "phase1d@example.invalid"
        self.password = "Strong-Phase1D-Password-123!"

        register = self.client.post(
            "/api/v1/auth/register",
            json={
                "email": self.email,
                "username": "phase1d_user",
                "full_name": "Phase 1D Test",
                "password": self.password,
            },
        )
        self.assertEqual(register.status_code, 201, register.text)

    def tearDown(self):
        self.client.close()
        app.dependency_overrides.clear()
        app.dependency_overrides.update(self.previous_overrides)
        self.db.rollback()
        self.db.close()
        Base.metadata.drop_all(bind=self.engine)
        self.engine.dispose()
        self.secret_patch.stop()

    def _login(self):
        response = self.client.post(
            "/api/v1/auth/login",
            json={"email": self.email, "password": self.password},
        )
        self.assertEqual(response.status_code, 200, response.text)
        return response.json()

    def _me(self, access_token):
        return self.client.get(
            "/api/v1/users/me",
            headers={"Authorization": f"Bearer {access_token}"},
        )

    def test_multiple_login_sessions_are_independent(self):
        first = self._login()
        second = self._login()

        self.assertNotEqual(first["refresh_token"], second["refresh_token"])

        sessions = self.db.query(AuthSession).order_by(
            AuthSession.created_at
        ).all()
        self.assertEqual(len(sessions), 2)

        first_refresh = self.db.query(RefreshToken).filter(
            RefreshToken.token_hash == auth_routes._refresh_hash(
                first["refresh_token"]
            )
        ).one()

        second_refresh = self.db.query(RefreshToken).filter(
            RefreshToken.token_hash == auth_routes._refresh_hash(
                second["refresh_token"]
            )
        ).one()

        first_rotation = self.client.post(
            "/api/v1/auth/refresh",
            json={"refresh_token": first["refresh_token"]},
        )
        self.assertEqual(first_rotation.status_code, 200)

        self.db.refresh(first_refresh)
        self.db.refresh(second_refresh)

        self.assertTrue(first_refresh.revoked)
        self.assertFalse(second_refresh.revoked)
        self.assertEqual(self._me(second["access_token"]).status_code, 200)

        replay = self.client.post(
            "/api/v1/auth/refresh",
            json={"refresh_token": first["refresh_token"]},
        )
        self.assertEqual(replay.status_code, 401)

        self.db.refresh(second_refresh)
        self.assertFalse(second_refresh.revoked)
        self.assertEqual(self._me(second["access_token"]).status_code, 200)

    def test_invalid_refresh_payloads_are_rejected(self):
        missing = self.client.post("/api/v1/auth/refresh", json={})
        short = self.client.post(
            "/api/v1/auth/refresh",
            json={"refresh_token": "short"},
        )
        unknown = self.client.post(
            "/api/v1/auth/refresh",
            json={"refresh_token": "x" * 64},
        )

        self.assertEqual(missing.status_code, 422)
        self.assertEqual(short.status_code, 422)
        self.assertEqual(unknown.status_code, 401)
        self.assertEqual(self.db.query(RefreshToken).count(), 0)
        self.assertEqual(self.db.query(AuthSession).count(), 0)

    def test_access_jwt_contains_required_session_claims(self):
        tokens = self._login()
        claims = decode_access_token(tokens["access_token"])

        self.assertEqual(claims["type"], "access")
        self.assertEqual(claims["sub"], str(self.db.query(User).one().id))
        self.assertTrue(claims["jti"])
        self.assertIn("iat", claims)
        self.assertIn("exp", claims)
        self.assertIn("role", claims)
        self.assertEqual(claims["role"], "user")

    def test_expired_session_revokes_orphaned_refresh_token(self):
        tokens = self._login()

        session = self.db.query(AuthSession).one()
        refresh = self.db.query(RefreshToken).one()

        # Keep the refresh credential active, but make its session unusable.
        # The refresh route must detect the missing active session and revoke
        # both records rather than leaving an orphaned credential.
        session.expires_at = utcnow_naive() - timedelta(minutes=1)
        self.db.commit()

        self.assertFalse(refresh.revoked)
        self.assertFalse(session.revoked)

        response = self.client.post(
            "/api/v1/auth/refresh",
            json={"refresh_token": tokens["refresh_token"]},
        )
        self.assertEqual(response.status_code, 401)

        self.db.refresh(refresh)
        self.db.refresh(session)

        self.assertTrue(refresh.revoked)
        self.assertTrue(session.revoked)

    def test_login_creates_session_and_refresh_token(self):
        tokens = self._login()

        self.assertTrue(tokens["access_token"])
        self.assertTrue(tokens["refresh_token"])
        self.assertGreater(tokens["expires_in"], 0)
        self.assertGreater(tokens["refresh_expires_in"], 0)

        session = self.db.query(AuthSession).one()
        refresh = self.db.query(RefreshToken).one()

        self.assertEqual(session.user_id, refresh.user_id)
        self.assertEqual(session.refresh_token_hash, refresh.token_hash)
        self.assertFalse(session.revoked)
        self.assertFalse(refresh.revoked)
        self.assertEqual(self._me(tokens["access_token"]).status_code, 200)

    def test_refresh_rotates_tokens_and_invalidates_old_access(self):
        original = self._login()

        rotated_response = self.client.post(
            "/api/v1/auth/refresh",
            json={"refresh_token": original["refresh_token"]},
        )
        self.assertEqual(rotated_response.status_code, 200, rotated_response.text)
        rotated = rotated_response.json()

        self.assertNotEqual(original["access_token"], rotated["access_token"])
        self.assertNotEqual(original["refresh_token"], rotated["refresh_token"])

        self.assertEqual(self._me(original["access_token"]).status_code, 401)
        self.assertEqual(self._me(rotated["access_token"]).status_code, 200)

        rows = self.db.query(RefreshToken).order_by(RefreshToken.id).all()
        self.assertEqual(len(rows), 2)
        self.assertTrue(rows[0].revoked)
        self.assertFalse(rows[1].revoked)

        session = self.db.query(AuthSession).one()
        active_refresh = self.db.query(RefreshToken).filter(
            RefreshToken.revoked.is_(False)
        ).one()
        claims = decode_access_token(rotated["access_token"])

        self.assertEqual(session.refresh_token_hash, active_refresh.token_hash)
        self.assertEqual(session.jti, claims["jti"])
        self.assertFalse(active_refresh.revoked)

    def test_reuse_of_rotated_refresh_token_revokes_token_family(self):
        original = self._login()

        first_rotation = self.client.post(
            "/api/v1/auth/refresh",
            json={"refresh_token": original["refresh_token"]},
        )
        self.assertEqual(first_rotation.status_code, 200, first_rotation.text)
        current = first_rotation.json()

        replay = self.client.post(
            "/api/v1/auth/refresh",
            json={"refresh_token": original["refresh_token"]},
        )
        self.assertEqual(replay.status_code, 401)

        session = self.db.query(AuthSession).one()
        self.assertTrue(session.revoked)

        family = self.db.query(RefreshToken).all()
        self.assertEqual(len(family), 2)
        self.assertTrue(all(item.revoked for item in family))

        self.assertEqual(self._me(current["access_token"]).status_code, 401)

        latest_refresh = self.client.post(
            "/api/v1/auth/refresh",
            json={"refresh_token": current["refresh_token"]},
        )
        self.assertEqual(latest_refresh.status_code, 401)

    def test_logout_revokes_session_and_refresh_token(self):
        tokens = self._login()

        response = self.client.post(
            "/api/v1/auth/logout",
            headers={"Authorization": f"Bearer {tokens['access_token']}"},
        )
        self.assertEqual(response.status_code, 200, response.text)

        session = self.db.query(AuthSession).one()
        refresh = self.db.query(RefreshToken).one()
        self.assertTrue(session.revoked)
        self.assertTrue(refresh.revoked)

        self.assertEqual(self._me(tokens["access_token"]).status_code, 401)

        refresh_response = self.client.post(
            "/api/v1/auth/refresh",
            json={"refresh_token": tokens["refresh_token"]},
        )
        self.assertEqual(refresh_response.status_code, 401)

    def test_concurrent_refresh_rotation_allows_only_one_winner(self):
        # Use a separate file-backed SQLite database and independent
        # request sessions. The production bughunter.db is never used.
        with tempfile.TemporaryDirectory(prefix="phase1d-concurrency-") as temp_dir:
            database_path = Path(temp_dir) / "parallel-refresh.db"
            test_engine = create_engine(
                f"sqlite:///{database_path.as_posix()}",
                connect_args={"check_same_thread": False, "timeout": 30},
                future=True,
            )

            try:
                with test_engine.connect() as connection:
                    connection.exec_driver_sql("PRAGMA journal_mode=WAL")
                    connection.exec_driver_sql("PRAGMA busy_timeout=30000")

                Base.metadata.create_all(bind=test_engine)

                TestSession = sessionmaker(
                    autocommit=False,
                    autoflush=False,
                    bind=test_engine,
                    future=True,
                )

                previous_overrides = app.dependency_overrides.copy()

                def override_test_db():
                    db = TestSession()
                    try:
                        yield db
                    finally:
                        db.close()

                app.dependency_overrides[get_db] = override_test_db

                try:
                    with auth_routes._LOGIN_ATTEMPTS_LOCK:
                        auth_routes._LOGIN_ATTEMPTS.clear()

                    setup_client = TestClient(app)
                    try:
                        register = setup_client.post(
                            "/api/v1/auth/register",
                            json={
                                "email": "parallel-phase1d@example.invalid",
                                "username": "parallel_phase1d_user",
                                "full_name": "Parallel Phase 1D Test",
                                "password": "Strong-Parallel-Phase1D-123!",
                            },
                        )
                        self.assertEqual(register.status_code, 201, register.text)

                        login = setup_client.post(
                            "/api/v1/auth/login",
                            json={
                                "email": "parallel-phase1d@example.invalid",
                                "password": "Strong-Parallel-Phase1D-123!",
                            },
                        )
                        self.assertEqual(login.status_code, 200, login.text)
                        refresh_token = login.json()["refresh_token"]
                    finally:
                        setup_client.close()

                    start_barrier = Barrier(2)

                    def submit_refresh():
                        client = TestClient(app)
                        try:
                            start_barrier.wait(timeout=15)
                            return client.post(
                                "/api/v1/auth/refresh",
                                json={"refresh_token": refresh_token},
                            )
                        finally:
                            client.close()

                    with ThreadPoolExecutor(max_workers=2) as executor:
                        futures = [
                            executor.submit(submit_refresh),
                            executor.submit(submit_refresh),
                        ]
                        responses = [future.result(timeout=45) for future in futures]

                    statuses = sorted(response.status_code for response in responses)
                    self.assertEqual(
                        statuses,
                        [200, 401],
                        [(response.status_code, response.text) for response in responses],
                    )

                    with TestSession() as verify_db:
                        family = verify_db.query(RefreshToken).all()
                        sessions = verify_db.query(AuthSession).all()

                        self.assertEqual(len(family), 2)
                        self.assertEqual(len(sessions), 1)

                        active_refreshes = [
                            item for item in family if not item.revoked
                        ]
                        self.assertLessEqual(len(active_refreshes), 1)

                        session = sessions[0]
                        if active_refreshes:
                            # The losing request observed the stale token and
                            # failed its conditional update. One credential
                            # remains active and is linked to the session.
                            self.assertFalse(session.revoked)
                            self.assertEqual(
                                session.refresh_token_hash,
                                active_refreshes[0].token_hash,
                            )
                        else:
                            # The losing request observed the already-rotated
                            # token. Reuse detection revoked the whole family.
                            self.assertTrue(session.revoked)
                            self.assertTrue(all(item.revoked for item in family))
                finally:
                    app.dependency_overrides.clear()
                    app.dependency_overrides.update(previous_overrides)

            finally:
                test_engine.dispose()

    def test_refresh_rotation_is_isolated_between_users(self):
        user_a_tokens = self._login()

        register_b = self.client.post(
            "/api/v1/auth/register",
            json={
                "email": "phase1d-user-b@example.invalid",
                "username": "phase1d_user_b",
                "full_name": "Phase 1D User B",
                "password": "Strong-Phase1D-Password-B-123!",
            },
        )
        self.assertEqual(register_b.status_code, 201, register_b.text)

        user_b_tokens = self.client.post(
            "/api/v1/auth/login",
            json={
                "email": "phase1d-user-b@example.invalid",
                "password": "Strong-Phase1D-Password-B-123!",
            },
        )
        self.assertEqual(user_b_tokens.status_code, 200, user_b_tokens.text)
        user_b_tokens = user_b_tokens.json()

        user_a = self.db.query(User).filter(
            User.email == self.email
        ).one()
        user_b = self.db.query(User).filter(
            User.email == "phase1d-user-b@example.invalid"
        ).one()

        session_b_before = self.db.query(AuthSession).filter(
            AuthSession.user_id == user_b.id
        ).one()
        refresh_b_before = self.db.query(RefreshToken).filter(
            RefreshToken.user_id == user_b.id
        ).one()

        rotate_a = self.client.post(
            "/api/v1/auth/refresh",
            json={"refresh_token": user_a_tokens["refresh_token"]},
        )
        self.assertEqual(rotate_a.status_code, 200, rotate_a.text)

        self.db.refresh(session_b_before)
        self.db.refresh(refresh_b_before)

        self.assertFalse(session_b_before.revoked)
        self.assertFalse(refresh_b_before.revoked)
        self.assertEqual(session_b_before.user_id, user_b.id)
        self.assertEqual(refresh_b_before.user_id, user_b.id)

        self.assertEqual(self._me(user_b_tokens["access_token"]).status_code, 200)
        self.assertEqual(self._me(user_a_tokens["access_token"]).status_code, 401)

        rotate_b = self.client.post(
            "/api/v1/auth/refresh",
            json={"refresh_token": user_b_tokens["refresh_token"]},
        )
        self.assertEqual(rotate_b.status_code, 200, rotate_b.text)

        rotated_b = rotate_b.json()
        self.assertEqual(self._me(rotated_b["access_token"]).status_code, 200)

    def test_deleted_user_cascades_sessions_and_refresh_tokens(self):
        tokens = self._login()

        self.assertEqual(self.db.query(AuthSession).count(), 1)
        self.assertEqual(self.db.query(RefreshToken).count(), 1)

        deleted = self.db.query(User).filter(
            User.email == self.email
        ).delete(synchronize_session=False)
        self.assertEqual(deleted, 1)
        self.db.commit()

        # SQLite FK enforcement must cascade both dependent records.
        self.assertEqual(self.db.query(AuthSession).count(), 0)
        self.assertEqual(self.db.query(RefreshToken).count(), 0)

        response = self.client.post(
            "/api/v1/auth/refresh",
            json={"refresh_token": tokens["refresh_token"]},
        )
        self.assertEqual(response.status_code, 401)
        self.assertEqual(self._me(tokens["access_token"]).status_code, 401)

    def test_inactive_user_refresh_revokes_session_and_token(self):
        tokens = self._login()

        user = self.db.query(User).filter(
            User.email == self.email
        ).one()
        session = self.db.query(AuthSession).one()
        refresh = self.db.query(RefreshToken).one()

        user.status = "disabled"
        self.db.commit()

        response = self.client.post(
            "/api/v1/auth/refresh",
            json={"refresh_token": tokens["refresh_token"]},
        )

        self.assertEqual(response.status_code, 401)

        self.db.refresh(session)
        self.db.refresh(refresh)

        self.assertTrue(session.revoked)
        self.assertTrue(refresh.revoked)
        self.assertEqual(self._me(tokens["access_token"]).status_code, 401)

    def test_revoked_session_rejects_access_token(self):
        tokens = self._login()

        session = self.db.query(AuthSession).one()
        session.revoked = True
        self.db.commit()

        response = self._me(tokens["access_token"])
        self.assertEqual(response.status_code, 401, response.text)


    def test_expired_refresh_token_revokes_its_session(self):
        tokens = self._login()

        session = self.db.query(AuthSession).one()
        refresh = self.db.query(RefreshToken).one()

        expired_at = utcnow_naive() - timedelta(minutes=1)
        refresh.expires_at = expired_at
        session.expires_at = expired_at
        self.db.commit()

        response = self.client.post(
            "/api/v1/auth/refresh",
            json={"refresh_token": tokens["refresh_token"]},
        )

        self.assertEqual(response.status_code, 401)

        self.db.refresh(refresh)
        self.db.refresh(session)

        self.assertTrue(refresh.revoked)
        self.assertTrue(session.revoked)
        self.assertEqual(self._me(tokens["access_token"]).status_code, 401)



if __name__ == "__main__":
    unittest.main()
