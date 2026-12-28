import unittest
from unittest.mock import patch
from urllib.parse import unquote

import httpx

from app.services import w6_advanced_classes as w6
from app.services.scan_policy import _validate_auth_config


BASE = "http://127.0.0.1:3000"
SCOPE = {"include_paths": [], "exclude_paths": []}


def _client(handler):
    with patch("app.services.pinned_http.PinnedHTTPTransport", side_effect=lambda *_a, **_kw: httpx.MockTransport(handler)):
        return httpx.Client(transport=httpx.MockTransport(handler), follow_redirects=False)


class W6SafetyTests(unittest.TestCase):
    def test_safe_get_blocks_out_of_scope_url(self):
        called = []

        def handler(request):
            called.append(str(request.url))
            return httpx.Response(200, text="ok")

        budget, stats = w6._Budget(), {"requests": 0, "blocked": 0, "errors": 0}
        with _client(handler) as client:
            resp = w6._safe_get(client, "https://evil.example/secret", BASE, SCOPE, budget, stats)
        self.assertIsNone(resp)
        self.assertEqual(called, [])
        self.assertEqual(stats["requests"], 0)

    def test_safe_get_blocks_out_of_scope_redirect(self):
        called = []

        def handler(request):
            called.append(str(request.url))
            return httpx.Response(302, headers={"Location": "https://evil.example/steal"})

        budget, stats = w6._Budget(), {"requests": 0, "blocked": 0, "errors": 0}
        with _client(handler) as client:
            resp = w6._safe_get(client, BASE + "/go", BASE, SCOPE, budget, stats)
        self.assertIsNone(resp)
        self.assertEqual(len(called), 1)
        self.assertEqual(stats["blocked"], 1)

    def test_budget_is_enforced(self):
        budget = w6._Budget(limit=2)
        self.assertTrue(budget.allowed())
        budget.take()
        budget.take()
        self.assertFalse(budget.allowed())

    def test_w6_enabled_config_must_be_boolean(self):
        cfg = {"w6_enabled": False}
        _validate_auth_config(cfg)
        self.assertFalse(cfg["w6_enabled"])
        with self.assertRaisesRegex(Exception, "w6_enabled"):
            _validate_auth_config({"w6_enabled": "no"})


class W6DetectorTests(unittest.TestCase):
    def test_with_query_preserves_existing_parameters(self):
        url = w6._with_query(BASE + "/search?q=cat&page=2", {"q": "dog"})
        self.assertIn("q=dog", url)
        self.assertIn("page=2", url)

    def test_host_header_reflection_detected(self):
        def handler(request):
            if request.headers.get("host") == w6.PROBE_HOST:
                return httpx.Response(200, text=f'<a href="http://{w6.PROBE_HOST}/reset?token=x">reset</a>')
            return httpx.Response(200, text="<html><body>normal</body></html>")

        issues, seen, stats = [], set(), {"requests": 0, "blocked": 0, "errors": 0}
        with _client(handler) as client:
            hits = w6._check_host_header(
                client, BASE, SCOPE, w6._Budget(), stats, None, issues, seen, "",
            )
        self.assertEqual(hits, 1)
        self.assertIn("Host-header poisoning indicator", issues[0]["title"])
        self.assertNotIn("secret", str(issues))

    def test_cacheable_cookie_response_flagged(self):
        resp = httpx.Response(
            200,
            headers={
                "Cache-Control": "public, max-age=3600",
                "Set-Cookie": "sid=SUPER_SECRET_VALUE; Path=/",
            },
            text="<html>hello</html>",
        )
        issues, seen = [], set()
        stats = {"requests": 0, "blocked": 0, "errors": 0}
        hits = w6._check_cache(None, BASE, SCOPE, w6._Budget(limit=0), stats, resp, [resp], issues, seen, "")
        self.assertEqual(hits, 1)
        self.assertNotIn("SUPER_SECRET_VALUE", str(issues))

    def test_proto_pollution_canary_ignores_plain_url_echo(self):
        def handler(request):
            return httpx.Response(200, text=f'<html><a href="{request.url}">link</a></html>')

        issues, seen, stats = [], set(), {"requests": 0, "blocked": 0, "errors": 0}
        url = BASE + "/search?q=cat"
        with _client(handler) as client:
            hits = w6._check_prototype_pollution(client, BASE, SCOPE, w6._Budget(), stats, [url], issues, seen)
        self.assertEqual(hits, 0)

    def test_proto_pollution_detects_parsed_reflection(self):
        def handler(request):
            if "__proto__" in unquote(str(request.url)):
                return httpx.Response(200, json={"__proto__": {w6.CANARY_KEY: w6.CANARY_VALUE}})
            return httpx.Response(200, text="ok")

        issues, seen, stats = [], set(), {"requests": 0, "blocked": 0, "errors": 0}
        with _client(handler) as client:
            hits = w6._check_prototype_pollution(
                client, BASE, SCOPE, w6._Budget(), stats, [BASE + "/search?q=cat"], issues, seen,
            )
        self.assertEqual(hits, 1)
        self.assertIn("Prototype pollution", issues[0]["title"])

    def test_csv_formula_injection_detected(self):
        def handler(request):
            if "BH_PROBE_SAFE" in unquote(str(request.url)):
                return httpx.Response(200, text="name,comment\nalice,=BH_PROBE_SAFE\n", headers={"Content-Type": "text/csv"})
            return httpx.Response(200, text="name,comment\nalice,safe\n")

        issues, seen, stats = [], set(), {"requests": 0, "blocked": 0, "errors": 0}
        with _client(handler) as client:
            hits = w6._check_csv_formula(
                client, BASE, SCOPE, w6._Budget(), stats, [BASE + "/export?name=alice"], issues, seen,
            )
        self.assertEqual(hits, 1)
        self.assertIn("CSV formula injection", issues[0]["title"])

    def test_ssi_date_echo_expansion_detected(self):
        expanded = "Generated: Tue, 24 Mar 2026 12:00:00 GMT"
        def handler(request):
            if "DATE_GMT" in str(request.url):
                return httpx.Response(200, text=expanded)
            return httpx.Response(200, text="Generated: unknown")

        issues, seen, stats = [], set(), {"requests": 0, "blocked": 0, "errors": 0}
        with _client(handler) as client:
            hits = w6._check_ssi_esi(
                client, BASE, SCOPE, w6._Budget(), stats,
                [BASE + "/view?id=1"], "Generated: unknown", issues, seen,
            )
        self.assertEqual(hits, 1)
        self.assertIn("SSI directive expansion", issues[0]["title"])

    def test_jsonp_callback_and_script_json_detected(self):
        script = httpx.Response(
            200,
            headers={"Content-Type": "application/javascript"},
            text='window.userData = {"email":"a@b.test","password":"SECRET_PW"};',
        )
        def handler(request):
            return httpx.Response(200, text="BHProSafeCb123({\"ok\":true});", headers={"Content-Type": "application/javascript"})

        issues, seen, stats = [], set(), {"requests": 0, "blocked": 0, "errors": 0}
        with _client(handler) as client:
            hits = w6._check_jsonp_xssi(
                client, BASE, SCOPE, w6._Budget(), stats,
                [BASE + "/api/data?callback=legacyCb"], [script], issues, seen,
            )
        self.assertEqual(hits, 2)
        self.assertNotIn("SECRET_PW", str(issues))
        self.assertTrue(any("JSONP" in i["title"] for i in issues))
        self.assertTrue(any("XSSI" in i["title"] for i in issues))

    def test_graphql_introspection_lite_detected(self):
        def handler(request):
            return httpx.Response(200, json={"data": {"__schema": {"queryType": {"name": "Query"}}}})

        issues, seen, stats = [], set(), {"requests": 0, "blocked": 0, "errors": 0}
        with _client(handler) as client:
            hits = w6._check_graphql(client, BASE, SCOPE, w6._Budget(), stats, issues, seen)
        self.assertEqual(hits, 1)
        self.assertIn("GraphQL", issues[0]["title"])

    def test_oauth_state_and_redirect_uri_detected(self):
        issues, seen = [], set()
        urls = [
            BASE + "/authorize?response_type=code&client_id=lab",
            BASE + "/oauth/authorize?response_type=code&state=abc&redirect_uri=https://*.example/cb",
        ]
        hits = w6._check_oauth_passive(urls, BASE, SCOPE, issues, seen)
        self.assertEqual(hits, 2)
        self.assertTrue(any("state" in i["title"] for i in issues))
        self.assertTrue(any("redirect_uri" in i["title"] for i in issues))


if __name__ == "__main__":
    unittest.main()
