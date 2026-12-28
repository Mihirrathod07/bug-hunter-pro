import unittest

from app.services.html_parse import extract_script_sources


class ScriptSourceParsingTests(unittest.TestCase):
    def test_extracts_unique_same_origin_scripts_and_ignores_external_sources(self):
        html = """
        <script src="/assets/app.js"></script>
        <script src="../vendor.js#bundle"></script>
        <script src="/assets/app.js"></script>
        <script src="https://outside.test/track.js"></script>
        <script src="//user:pass@target.test/private.js"></script>
        <script src="data:text/javascript,alert(1)"></script>
        """

        self.assertEqual(
            extract_script_sources(html, "https://target.test/app/page"),
            [
                "https://target.test/assets/app.js",
                "https://target.test/vendor.js",
            ],
        )

    def test_respects_script_asset_limit(self):
        html = '<script src="/one.js"></script><script src="/two.js"></script>'

        self.assertEqual(
            extract_script_sources(html, "https://target.test/", limit=1),
            ["https://target.test/one.js"],
        )

        self.assertEqual(
            extract_script_sources(html, "https://target.test/", limit=0),
            [],
        )


if __name__ == "__main__":
    unittest.main()
