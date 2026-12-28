import unittest
from types import SimpleNamespace
from unittest.mock import patch

from app.services.scan_policy import _validate_scope_paths, validate_scan_request
from app.services.scope import ScopeError, normalize_url, resolve_target_ipv4, validate_target_url


class BadRequestFixTests(unittest.TestCase):
    def test_loopback_host_without_scheme_defaults_to_http(self):
        self.assertEqual(normalize_url("127.0.0.1:3000"), "http://127.0.0.1:3000")
        self.assertEqual(normalize_url("localhost:8080/app"), "http://localhost:8080/app")
        self.assertEqual(normalize_url("example.com"), "https://example.com")
        with self.assertRaises(ScopeError):
            normalize_url("ftp://example.com")
        with self.assertRaises(ScopeError):
            normalize_url("http://user:pass@example.com")

    def test_private_target_error_gives_actionable_guidance(self):
        with self.assertRaisesRegex(ScopeError, "Allow private/local targets"):
            validate_target_url("http://127.0.0.1:3000", allow_private=False)
        self.assertEqual(
            validate_target_url("http://127.0.0.1:3000", allow_private=True),
            "http://127.0.0.1:3000",
        )

    def test_ipv4_resolution_honors_global_private_opt_in(self):
        public = [(2, 1, 6, "", ("8.8.8.8", 0))]
        private = [(2, 1, 6, "", ("127.0.0.1", 0))]
        with patch("app.services.scope.socket.getaddrinfo", return_value=private), \
             patch("app.config.settings.allow_private_targets", False):
            with self.assertRaises(ScopeError):
                resolve_target_ipv4("http://127.0.0.1:3000", allow_private=False)
        with patch("app.services.scope.socket.getaddrinfo", return_value=private), \
             patch("app.config.settings.allow_private_targets", True):
            self.assertEqual(resolve_target_ipv4("http://127.0.0.1:3000", allow_private=False)[1], "127.0.0.1")
        with patch("app.services.scope.socket.getaddrinfo", return_value=public):
            self.assertEqual(resolve_target_ipv4("https://example.com", allow_private=False)[1], "8.8.8.8")

    def test_scope_path_shorthand_is_normalized_safely(self):
        cfg = {"scope": {"include_paths": ["/api/*", "/rest/"]}}
        _validate_scope_paths(cfg)
        self.assertEqual(cfg["scope"]["include_paths"], ["/api", "/rest"])
        for bad in ("/api/../admin", "/api?q=1", "/api#frag", "//evil", "api/relative", "https://target.test/admin"):
            with self.subTest(path=bad), self.assertRaisesRegex(ScopeError, "Invalid scope path"):
                _validate_scope_paths({"scope": {"include_paths": [bad]}})

    def test_round_robin_dns_keeps_valid_pinned_ip_and_rejects_real_change(self):
        target = SimpleNamespace(base_url="https://target.test/", allow_out_of_scope=False)
        cfg = {"pinned_ip": "203.0.113.11"}
        with (
            patch("app.services.scan_policy.validate_target_url", return_value=target.base_url),
            patch("app.services.scan_policy.resolve_target_address", return_value=(target.base_url, "203.0.113.10")),
            patch("app.services.scan_policy.resolve_allowed_addresses", return_value=["203.0.113.10", "203.0.113.11"]),
        ):
            validate_scan_request(target, "web", cfg, True)
        self.assertEqual(cfg["pinned_ip"], "203.0.113.11")

        cfg = {"pinned_ip": "198.51.100.99"}
        with (
            patch("app.services.scan_policy.validate_target_url", return_value=target.base_url),
            patch("app.services.scan_policy.resolve_target_address", return_value=(target.base_url, "203.0.113.10")),
            patch("app.services.scan_policy.resolve_allowed_addresses", return_value=["203.0.113.10", "203.0.113.11"]),
            self.assertRaisesRegex(ScopeError, "DNS resolution changed"),
        ):
            validate_scan_request(target, "web", cfg, True)


if __name__ == "__main__":
    unittest.main()
