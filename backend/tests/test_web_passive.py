import unittest

import httpx

from app.services.scanner_web import scan_headers, scan_html_passive


class WebPassiveChecksTests(unittest.TestCase):
    def _csp_issues(self, policy):
        issues = []
        scan_headers(
            "https://target.test/",
            httpx.Response(
                200,
                headers={"Content-Security-Policy": policy},
            ),
            issues,
            set(),
        )
        return [
            issue for issue in issues
            if issue["title"] == "Weak Content-Security-Policy script restrictions"
        ]

    def _header_issues(self, headers, url="https://target.test/"):
        issues = []
        scan_headers(
            url,
            httpx.Response(200, headers=headers),
            issues,
            set(),
        )
        return issues

    def test_reports_weak_script_policy_without_payload_requests(self):
        issues = self._csp_issues(
            "default-src 'self'; script-src 'self' 'unsafe-inline' 'unsafe-eval' https:"
        )

        self.assertEqual(len(issues), 1)
        self.assertEqual(issues[0]["severity"], "medium")
        self.assertIn("'unsafe-eval'", issues[0]["evidence"])
        self.assertIn("https:", issues[0]["evidence"])

    def test_does_not_flag_nonce_based_policy_or_unsafe_inline_override(self):
        issues = self._csp_issues(
            "default-src 'self'; script-src 'self' 'unsafe-inline' 'nonce-abc123' 'strict-dynamic'"
        )

        self.assertEqual(issues, [])

    def test_reports_csp_without_any_script_source_directive(self):
        issues = self._csp_issues("img-src 'self'; object-src 'none'")

        self.assertEqual(len(issues), 1)
        self.assertIn("no script-src/default-src restriction", issues[0]["evidence"])

    def test_skips_ambiguous_multiple_csp_policies(self):
        issues = self._csp_issues(
            "default-src 'self'; script-src 'unsafe-eval', default-src 'none'"
        )

        self.assertEqual(issues, [])

    def test_cookie_flags_are_parsed_as_attributes_not_value_substrings(self):
        issues = self._header_issues({
            "Set-Cookie": "session=secure-value-httponly-samesite; Path=/"
        })

        titles = {issue["title"] for issue in issues}
        self.assertIn("Cookie missing Secure flag: session", titles)
        self.assertIn("Cookie missing HttpOnly flag: session", titles)
        self.assertIn("Cookie missing SameSite attribute: session", titles)
        self.assertNotIn("secure-value-httponly-samesite", " ".join(
            issue["evidence"] for issue in issues
        ))

    def test_cookie_secure_flag_is_not_hidden_by_cookie_value(self):
        issues = self._header_issues({
            "Set-Cookie": "session=secure-value; HttpOnly; SameSite=Lax"
        })

        titles = {issue["title"] for issue in issues}
        self.assertIn("Cookie missing Secure flag: session", titles)
        self.assertNotIn("Cookie missing HttpOnly flag: session", titles)
        self.assertNotIn("Cookie missing SameSite attribute: session", titles)

    def test_samesite_none_cookie_requires_secure_even_on_http_page(self):
        issues = self._header_issues(
            {"Set-Cookie": "session=opaque; SameSite=None; HttpOnly"},
            url="http://target.test/",
        )

        self.assertTrue(any(
            issue["title"] == "Cookie SameSite=None is missing Secure flag: session"
            for issue in issues
        ))

    def test_hsts_short_lifetime_is_flagged_but_long_lifetime_is_not(self):
        short = self._header_issues({
            "Strict-Transport-Security": "max-age=600; includeSubDomains"
        })
        long = self._header_issues({
            "Strict-Transport-Security": "max-age=31536000"
        })

        self.assertTrue(any(issue["title"] == "Short or invalid HSTS max-age" for issue in short))
        self.assertFalse(any(issue["title"] == "Short or invalid HSTS max-age" for issue in long))

    def test_password_form_using_get_is_flagged_passively(self):
        issues = []
        scan_html_passive(
            "https://target.test/login",
            '<form method=get action=/login><input type=password name=secret></form>',
            issues,
            set(),
        )
        get_findings = [issue for issue in issues if issue["title"] == "Password form submits with GET"]

        post_issues = []
        scan_html_passive(
            "https://target.test/login",
            '<form method=post action=/login><input type=password name=secret></form>',
            post_issues,
            set(),
        )
        post_findings = [
            issue for issue in post_issues
            if issue["title"] == "Password form submits with GET"
        ]

        self.assertEqual(len(get_findings), 1)
        self.assertEqual(post_findings, [])

    def test_https_form_submitting_to_http_is_flagged_without_requests(self):
        issues = []
        scan_html_passive(
            "https://target.test/login",
            '<form method=post action="http://target.test/login">'
            '<input type=password name=secret></form>',
            issues,
            set(),
        )
        finding = next(
            issue for issue in issues
            if issue["title"] == "HTTPS form submits to HTTP"
        )

        self.assertEqual(finding["severity"], "medium")
        self.assertIn("only to HTTPS", finding["remediation"])


if __name__ == "__main__":
    unittest.main()
