import unittest

import httpx

from app.services.scope import ScopeError
from app.services.scanner_web import (
    _get_scoped,
    _is_in_scope,
    _active_endpoints,
    _script_asset_endpoints,
    test_open_redirect,
)


class ScopedRedirectTests(unittest.TestCase):
    def test_follows_redirect_within_included_path(self):
        requests = []

        def handler(request):
            requests.append(str(request.url))
            if request.url.path == "/app/start":
                return httpx.Response(302, headers={"Location": "/app/home"}, request=request)
            return httpx.Response(200, text="ok", request=request)

        scope = {"include_paths": ["/app"], "exclude_paths": []}
        with httpx.Client(transport=httpx.MockTransport(handler), follow_redirects=False) as client:
            response = _get_scoped(client, "https://target.test/app/start", "https://target.test", scope)

        self.assertEqual(response.status_code, 200)
        self.assertEqual(requests, [
            "https://target.test/app/start",
            "https://target.test/app/home",
        ])

    def test_blocks_cross_origin_redirect_before_following(self):
        requests = []

        def handler(request):
            requests.append(str(request.url))
            return httpx.Response(
                302,
                headers={"Location": "https://outside.test/landing"},
                request=request,
            )

        with httpx.Client(transport=httpx.MockTransport(handler), follow_redirects=False) as client:
            with self.assertRaisesRegex(ScopeError, "outside the configured scope"):
                _get_scoped(
                    client,
                    "https://target.test/",
                    "https://target.test/",
                    {"include_paths": ["/"], "exclude_paths": []},
                )

        self.assertEqual(requests, ["https://target.test/"])

    def test_blocks_redirect_into_excluded_path(self):
        requests = []

        def handler(request):
            requests.append(str(request.url))
            return httpx.Response(302, headers={"Location": "/admin/settings"}, request=request)

        scope = {"include_paths": ["/"], "exclude_paths": ["/admin"]}
        with httpx.Client(transport=httpx.MockTransport(handler), follow_redirects=False) as client:
            with self.assertRaisesRegex(ScopeError, "outside the configured scope"):
                _get_scoped(client, "https://target.test/", "https://target.test/", scope)

        self.assertEqual(requests, ["https://target.test/"])

    def test_path_rules_use_segment_boundaries_and_reject_userinfo(self):
        scope = {"include_paths": ["/api"], "exclude_paths": ["/api/admin"]}

        self.assertTrue(_is_in_scope("https://target.test/api/users", "https://target.test/", scope))
        self.assertFalse(_is_in_scope("https://target.test/apix", "https://target.test/", scope))
        self.assertFalse(_is_in_scope("https://target.test/api/admin/settings", "https://target.test/", scope))
        self.assertFalse(_is_in_scope("https://user:pass@target.test/api/users", "https://target.test/", scope))

    def test_open_redirect_requires_actual_external_location_origin(self):
        def find_redirect(location):
            def handler(request):
                return httpx.Response(
                    302,
                    headers={"Location": location},
                    request=request,
                )

            issues = []
            with httpx.Client(
                transport=httpx.MockTransport(handler),
                follow_redirects=False,
            ) as client:
                test_open_redirect(
                    client,
                    "https://target.test/?next=/home",
                    issues,
                    set(),
                )
            return issues

        external = find_redirect("https://evil.example.test/landing")
        self.assertEqual(len(external), 1)

        embedded_marker = find_redirect(
            "https://target.test/landing?next=https://evil.example.test/"
        )
        suffix_host = find_redirect("https://evil.example.test.attacker.test/landing")
        self.assertEqual(embedded_marker, [])
        self.assertEqual(suffix_host, [])

    def test_script_asset_inventory_obeys_path_scope_without_fetching_assets(self):
        endpoints = _script_asset_endpoints(
            '<script src="/app/main.js"></script>'
            '<script src="/admin/hidden.js"></script>',
            "https://target.test/",
            "https://target.test/",
            {"include_paths": ["/app"]},
        )

        self.assertEqual(len(endpoints), 1)
        self.assertEqual(endpoints[0]["url"], "https://target.test/app/main.js")
        self.assertIn("not fetched", endpoints[0]["notes"])

    def test_script_assets_are_excluded_from_active_probe_candidates(self):
        endpoints = [
            {"url": "https://target.test/app/main.js", "source": "script"},
            {"url": "https://target.test/app/page", "source": "crawl"},
        ]

        self.assertEqual(_active_endpoints(endpoints), [endpoints[1]])


if __name__ == "__main__":
    unittest.main()
