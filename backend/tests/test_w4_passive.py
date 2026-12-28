import unittest
from unittest.mock import MagicMock

from app.services.w4_advanced import run_w4_advanced


class W4SafeProbeTests(unittest.TestCase):
    def test_upload_review_is_passive_and_csrf_probe_uses_benign_body_only(self):
        client = MagicMock()
        client.post.return_value = MagicMock(status_code=200, text="accepted")
        issues = []
        forms = [
            {
                "action": "https://target.test/upload",
                "method": "post",
                "inputs": [{"name": "file", "type": "file"}],
            },
            {
                "action": "https://target.test/comment",
                "method": "post",
                "inputs": [{"name": "comment", "type": "text"}],
            },
        ]

        stats = run_w4_advanced(
            client,
            "https://target.test/",
            [],
            forms,
            "",
            issues,
            set(),
            {},
        )

        self.assertEqual(client.post.call_count, 4)
        for call in client.post.call_args_list:
            self.assertEqual(call.kwargs["data"], {"__bughunter_csrf_probe": "1"})
            self.assertNotIn("comment", str(call.kwargs["data"]))
            self.assertNotIn("file", str(call.kwargs["data"]))
            self.assertTrue(call.kwargs["follow_redirects"] is False)
        origins = [call.kwargs["headers"].get("Origin") for call in client.post.call_args_list]
        self.assertIn("https://bughunter.invalid", origins)
        self.assertEqual(stats["upload_probes"], 0)
        self.assertEqual(stats["upload_findings"], 1)
        self.assertEqual(stats["csrf_probes"], 4)
        self.assertEqual(stats["csrf_bypass"], 2)
        self.assertTrue(any("cross-origin state-changing POST" in i["title"] for i in issues))


if __name__ == "__main__":
    unittest.main()
