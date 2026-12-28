import unittest
import json
from unittest.mock import patch

from fastapi import BackgroundTasks, HTTPException
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from app.api.routes.api_vapt import start_api_scan
from app.api.routes.network_vapt import start_network_scan
from app.api.routes.projects import create_scan
from app.api.routes.web_vapt import start_web_scan
from app.core.database import Base
from app.models.all_models import Project, Scan, Target
from app.models.schemas import ScanCreate


class ScanRouteAuthorizationTests(unittest.TestCase):
    def setUp(self):
        self.engine = create_engine("sqlite:///:memory:")
        Base.metadata.create_all(self.engine)
        self.session = sessionmaker(bind=self.engine)()
        self.project = Project(name="Authorized-scope test")
        self.target = Target(
            project=self.project,
            name="Local test target",
            base_url="http://127.0.0.1:3000",
            allow_out_of_scope=True,
        )
        self.session.add(self.project)
        self.session.commit()

    def tearDown(self):
        self.session.close()
        self.engine.dispose()

    def test_all_scan_entry_points_require_authorization_acknowledgement(self):
        payload = ScanCreate(
            target_id=self.target.id,
            authorization_confirmed=False,
        )
        background = BackgroundTasks()
        entry_points = (
            lambda: create_scan(self.project.id, payload, self.session),
            lambda: start_web_scan(payload, background, self.session),
            lambda: start_api_scan(payload, background, self.session),
            lambda: start_network_scan(payload, background, self.session),
        )

        for start in entry_points:
            with self.subTest(start=start), self.assertRaises(HTTPException) as raised:
                start()
            self.assertEqual(raised.exception.status_code, 400)

        self.assertEqual(self.session.query(Scan).count(), 0)

    def test_network_route_requires_explicit_ports_before_queueing(self):
        payload = ScanCreate(
            target_id=self.target.id,
            scan_type="network",
            authorization_confirmed=True,
        )
        with self.assertRaises(HTTPException) as raised:
            create_scan(self.project.id, payload, self.session)

        self.assertEqual(raised.exception.status_code, 400)
        self.assertIn("explicit list of TCP ports", raised.exception.detail)
        self.assertEqual(self.session.query(Scan).count(), 0)

    def test_network_route_persists_pinned_ip_without_starting_external_work(self):
        payload = ScanCreate(
            target_id=self.target.id,
            scan_type="network",
            authorization_confirmed=True,
            config={"network": {"ports": [3000]}},
        )
        with (
            patch("app.services.scan_policy.validate_target_url", return_value=self.target.base_url),
            patch(
                "app.services.scan_policy.resolve_target_ipv4",
                return_value=(self.target.base_url, "127.0.0.1"),
            ),
            patch("app.api.routes.projects.threading.Thread") as thread,
        ):
            result = create_scan(self.project.id, payload, self.session)

        thread.return_value.start.assert_called_once()
        stored = self.session.get(Scan, result.id)
        config = json.loads(stored.config_json)
        self.assertEqual(config["network"]["pinned_ip"], "127.0.0.1")
        self.assertTrue(config["authorization_confirmed"])


if __name__ == "__main__":
    unittest.main()
