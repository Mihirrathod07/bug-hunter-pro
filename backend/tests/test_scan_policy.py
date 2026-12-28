import unittest
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import httpcore
import httpx

from app.services.scan_policy import validate_scan_request
from app.services.scope import ScopeError, is_url_in_scope, resolve_target_ipv4
from app.services.scanner_api import run_api_scan
from app.services.scanner_network import run_network_scan
from app.services.pinned_http import PinnedSyncBackend
from app.services.scanner_web import run_web_scan
from app.services.w3_access_control import _Budget, _check_auth_enforcement


class ScanPolicyTests(unittest.TestCase):
    def setUp(self):
        self.target = SimpleNamespace(
            base_url="https://target.test/",
            allow_out_of_scope=False,
        )

    def test_requires_explicit_authorization_before_target_resolution(self):
        with patch("app.services.scan_policy.validate_target_url") as validate:
            with self.assertRaisesRegex(ScopeError, "authorization confirmation"):
                validate_scan_request(self.target, "web", {}, False)
        validate.assert_not_called()

    def test_rejects_malformed_scope_paths_before_target_resolution(self):
        with patch("app.services.scan_policy.validate_target_url") as validate:
            with self.assertRaisesRegex(ScopeError, "Invalid scope path"):
                validate_scan_request(
                    self.target,
                    "web",
                    {"scope": {"include_paths": ["/api/../admin"]}},
                    True,
                )
        validate.assert_not_called()

    def test_validates_target_using_private_lab_setting(self):
        with patch(
            "app.services.scan_policy.validate_target_url",
            return_value=self.target.base_url,
        ) as validate, patch(
            "app.services.scan_policy.resolve_target_address",
            return_value=(self.target.base_url, "203.0.113.10"),
        ) as resolve:
            result = validate_scan_request(
                self.target,
                "api",
                {"scope": {"include_paths": ["/api"]}},
                True,
            )
        self.assertEqual(result, self.target.base_url)
        validate.assert_called_once_with(
            self.target.base_url,
            allow_private=False,
        )
        resolve.assert_called_once_with(
            self.target.base_url,
            allow_private=False,
        )

    def test_network_scan_requires_explicit_bounded_port_list(self):
        invalid_configs = (
            {},
            {"network": {"ports": []}},
            {"network": {"ports": [80] * 11}},
            {"network": {"ports": [80, 80]}},
            {"network": {"ports": [True]}},
            {"network": {"ports": [65536]}},
        )
        for config in invalid_configs:
            with self.subTest(config=config), patch(
                "app.services.scan_policy.validate_target_url",
                return_value=self.target.base_url,
            ):
                with self.assertRaises(ScopeError):
                    validate_scan_request(self.target, "network", config, True)

    def test_network_scan_pins_ip_and_rejects_dns_change(self):
        config = {"network": {"ports": [3000]}}
        with (
            patch("app.services.scan_policy.validate_target_url", return_value=self.target.base_url),
            patch("app.services.scan_policy.resolve_target_ipv4", return_value=(self.target.base_url, "127.0.0.1")),
        ):
            validate_scan_request(
                SimpleNamespace(base_url=self.target.base_url, allow_out_of_scope=True),
                "network",
                config,
                True,
            )
        self.assertEqual(config["network"]["pinned_ip"], "127.0.0.1")

        with (
            patch("app.services.scan_policy.validate_target_url", return_value=self.target.base_url),
            patch("app.services.scan_policy.resolve_target_ipv4", return_value=(self.target.base_url, "127.0.0.2")),
            self.assertRaisesRegex(ScopeError, "DNS resolution changed"),
        ):
            validate_scan_request(
                SimpleNamespace(base_url=self.target.base_url, allow_out_of_scope=True),
                "network",
                config,
                True,
            )

    def test_web_and_api_scans_pin_ip_and_reject_dns_changes(self):
        for scan_type in ("web", "api"):
            config = {}
            with (
                self.subTest(scan_type=scan_type),
                patch("app.services.scan_policy.validate_target_url", return_value=self.target.base_url),
                patch(
                    "app.services.scan_policy.resolve_target_address",
                    return_value=(self.target.base_url, "203.0.113.10"),
                ),
            ):
                validate_scan_request(self.target, scan_type, config, True)
            self.assertEqual(config["pinned_ip"], "203.0.113.10")

            with (
                patch("app.services.scan_policy.validate_target_url", return_value=self.target.base_url),
                patch(
                    "app.services.scan_policy.resolve_target_address",
                    return_value=(self.target.base_url, "203.0.113.11"),
                ),
                self.assertRaisesRegex(ScopeError, "DNS resolution changed"),
            ):
                validate_scan_request(self.target, scan_type, config, True)

    def test_dns_resolution_blocks_non_public_addresses_unless_target_allows_private(self):
        public_result = [(2, 1, 6, "", ("8.8.8.8", 0))]
        private_result = [(2, 1, 6, "", ("127.0.0.1", 0))]
        with patch("app.services.scope.socket.getaddrinfo", return_value=public_result):
            self.assertEqual(
                resolve_target_ipv4("https://target.test")[1],
                "8.8.8.8",
            )
        with patch("app.services.scope.socket.getaddrinfo", return_value=private_result):
            with self.assertRaisesRegex(ScopeError, "outside the permitted network scope"):
                resolve_target_ipv4("https://target.test")
            self.assertEqual(
                resolve_target_ipv4("https://target.test", allow_private=True)[1],
                "127.0.0.1",
            )

    def test_network_engine_uses_only_the_pinned_address_and_selected_ports(self):
        with patch("app.services.scanner_network.scan_tcp_ports", return_value=[]) as scan_ports:
            result = run_network_scan(
                "http://target.test/",
                ports=[3000],
                pinned_ip="127.0.0.1",
            )
        scan_ports.assert_called_once_with("127.0.0.1", [3000])
        self.assertEqual(result["ip"], "127.0.0.1")
        self.assertEqual(result["ports_scanned"], [3000])
        self.assertIn("selected TCP ports: [3000]", result["issues"][0]["evidence"])

    def test_http_backend_connects_to_pinned_ip_and_refuses_other_hosts(self):
        backend = PinnedSyncBackend("Target.Test.", "203.0.113.10", 443)
        with patch("httpcore.SyncBackend.connect_tcp", autospec=True) as connect:
            backend.connect_tcp("target.test", 443)
        self.assertEqual(connect.call_args.args[1], "203.0.113.10")

        with self.assertRaisesRegex(httpcore.ConnectError, "pinned target origin"):
            backend.connect_tcp("outside.test", 443)
        with self.assertRaisesRegex(httpcore.ConnectError, "pinned target origin"):
            backend.connect_tcp("target.test", 8443)

    def test_web_scanner_uses_the_validated_ip_transport(self):
        client = MagicMock()
        client.__enter__.return_value = client
        with (
            patch("app.services.scanner_web.httpx.Client", return_value=client) as client_factory,
            patch(
                "app.services.scanner_web._get_scoped",
                side_effect=httpx.ConnectError("offline"),
            ),
        ):
            run_web_scan(
                self.target.base_url,
                {"pinned_ip": "203.0.113.10"},
            )

        transport = client_factory.call_args.kwargs["transport"]
        self.assertEqual(transport._pool._network_backend._pinned_ip, "203.0.113.10")

    def test_w3_unauthenticated_client_is_pinned_and_respects_path_scope(self):
        base_url = "https://target.test/root"
        candidate_url = "https://target.test/api/admin"
        scope = {"include_paths": ["/api"]}
        auth_client = MagicMock()
        auth_client.get.return_value = httpx.Response(
            403,
            request=httpx.Request("GET", candidate_url),
        )
        unauth_client = MagicMock()
        unauth_client.__enter__.return_value = unauth_client
        unauth_client.get.return_value = httpx.Response(
            403,
            request=httpx.Request("GET", candidate_url),
        )

        with patch(
            "app.services.w3_access_control.httpx.Client",
            return_value=unauth_client,
        ) as client_factory:
            _check_auth_enforcement(
                auth_client,
                base_url,
                scope,
                [candidate_url],
                "",
                [],
                set(),
                {"headers": {"Authorization": "Bearer test-token"}},
                "203.0.113.10",
                _Budget(),
                None,
            )

        transport = client_factory.call_args.kwargs["transport"]
        self.assertEqual(transport._pool._network_backend._pinned_ip, "203.0.113.10")
        requested_urls = [call.args[0] for call in unauth_client.get.call_args_list]
        self.assertNotIn(base_url, requested_urls)

    def test_scope_paths_obey_origin_include_and_exclude_rules(self):
        scope = {"include_paths": ["/api"], "exclude_paths": ["/api/admin"]}
        self.assertTrue(is_url_in_scope("https://target.test/api/users", self.target.base_url, scope))
        self.assertFalse(is_url_in_scope("https://target.test/api/admin", self.target.base_url, scope))
        self.assertFalse(is_url_in_scope("https://outside.test/api/users", self.target.base_url, scope))

    def test_api_checks_do_not_follow_redirects_or_probe_out_of_scope_paths(self):
        response = MagicMock()
        response.status_code = 302
        response.url = httpx.URL("https://target.test/api")
        response.text = ""
        response.headers = {}
        client = MagicMock()
        client.__enter__.return_value = client
        client.get.return_value = response
        client.options.return_value = response

        scope = {"include_paths": ["/api"], "exclude_paths": ["/api/admin"]}
        with patch("app.services.api_deep.httpx.Client", return_value=client) as client_factory:
            run_api_scan(
                self.target.base_url,
                {"pinned_ip": "203.0.113.10", "scope": scope},
            )

        self.assertFalse(client_factory.call_args.kwargs["follow_redirects"])
        transport = client_factory.call_args.kwargs["transport"]
        self.assertEqual(transport._pool._network_backend._pinned_ip, "203.0.113.10")
        requested = [call.args[0] for call in client.get.call_args_list]
        self.assertGreater(len(requested), 0)
        for url in requested:
            self.assertTrue(is_url_in_scope(url, self.target.base_url, scope), url)
        for call in client.options.call_args_list:
            self.assertTrue(is_url_in_scope(call.args[0], self.target.base_url, scope), call.args[0])
        self.assertNotIn("https://target.test/api/admin", requested)


if __name__ == "__main__":
    unittest.main()
