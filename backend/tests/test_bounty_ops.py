import json
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from app.models.all_models import Finding, PolicySnapshot, ReportItem
from app.services.bounty_ops import (
    check_policy_for_url,
    enforce_scan_policy,
    evaluate_quality_gate,
    redact_secrets,
    validate_policy_payload,
)
from app.services.scope import ScopeError


class BountyOpsTests(unittest.TestCase):
    def test_policy_payload_normalizes_and_validates(self):
        out = validate_policy_payload({
            "name": "Program A",
            "allowed_hosts": ["Example.com", "*.Lab.Example.com"],
            "in_scope_paths": ["/api/*", "/"],
            "out_of_scope_paths": ["/admin/*"],
            "program_url": "https://example.com/policy",
            "automated_scanning_allowed": True,
            "max_requests_per_minute": 60,
        })
        self.assertEqual(out["name"], "Program A")
        self.assertIn("example.com", out["allowed_hosts_json"])
        self.assertIn("*.lab.example.com", out["allowed_hosts_json"])
        self.assertEqual(json.loads(out["in_scope_paths_json"]), ["/api", "/"])
        self.assertEqual(json.loads(out["out_of_scope_paths_json"]), ["/admin"])

        with self.assertRaisesRegex(ScopeError, "allowed_hosts"):
            validate_policy_payload({"name": "Bad", "allowed_hosts": ["https://example.com"]})
        with self.assertRaisesRegex(ScopeError, "at least one allowed_hosts"):
            validate_policy_payload({"name": "Bad", "allowed_hosts": []})

    def test_policy_url_check_enforces_host_path_and_auto_flag(self):
        policy = PolicySnapshot(
            id=1, project_id=1, name="P", version=1,
            allowed_hosts_json=json.dumps(["*.example.com"]),
            in_scope_paths_json=json.dumps(["/api"]),
            out_of_scope_paths_json=json.dumps(["/api/admin"]),
            automated_scanning_allowed=False,
            max_requests_per_minute=10,
        )
        blocked = check_policy_for_url(policy, "https://api.example.com/api/admin/users")
        self.assertFalse(blocked["allowed"])
        joined = " ".join(blocked["violations"])
        self.assertIn("disallows automated scanning", joined)
        self.assertIn("out_of_scope_paths", joined)

        wrong_host = check_policy_for_url(policy, "https://other.test/api/users")
        self.assertFalse(wrong_host["allowed"])

        ok_policy = PolicySnapshot(
            id=2, project_id=1, name="P2", version=1,
            allowed_hosts_json=json.dumps(["api.example.com"]),
            in_scope_paths_json=json.dumps(["/api"]),
            out_of_scope_paths_json=json.dumps(["/api/admin"]),
            automated_scanning_allowed=True,
            max_requests_per_minute=0,
        )
        ok = check_policy_for_url(ok_policy, "https://api.example.com/api/users?id=1")
        self.assertTrue(ok["allowed"])
        self.assertEqual(ok["violations"], [])

    def test_redact_secrets_masks_common_tokens(self):
        text = "Authorization: Bearer abcdefghijklmnop Cookie: session=secret123 api_key=XYZXYZXYZ"
        redacted, kinds = redact_secrets(text)
        self.assertNotIn("abcdefghijklmnop", redacted)
        self.assertNotIn("secret123", redacted)
        self.assertNotIn("XYZXYZXYZ", redacted)
        self.assertIn("[REDACTED]", redacted)
        self.assertTrue(any("Bearer" in k or "Cookie" in k or "Credential" in k for k in kinds))

    def test_quality_gate_blocks_unconfirmed_and_missing_fields(self):
        finding = Finding(
            id=1, scan_id=1, title="Reflected XSS", category="xss", severity="high", cvss=7.0,
            status="open", affected_url="https://api.example.com/q", evidence="payload reflected",
            request_evidence="GET /q", response_evidence="", impact="short", remediation="short",
            reproduction="GET /q?q=<x>", confidence="low",
        )
        item = ReportItem(finding_id=1, project_id=1, classification="candidate")
        gate = evaluate_quality_gate(finding, item, None)
        self.assertFalse(gate["pass"])
        joined = " ".join(gate["blocking"])
        self.assertIn("must be 'confirmed'", joined)
        self.assertIn("impact", joined.lower())
        self.assertIn("remediation", joined.lower())
        self.assertIn("Report summary", joined)
        self.assertTrue(any("policy snapshot" in w.lower() for w in gate["warnings"]))

        finding.status = "confirmed"
        finding.impact = "Attacker can execute script in victim browser session."
        finding.remediation = "Encode output contextually and apply CSP."
        item.report_title = "Reflected XSS on q parameter"
        item.report_summary = "A reflected XSS was confirmed on /q. Repro: send payload and observe execution. Impact: session compromise."
        gate2 = evaluate_quality_gate(finding, item, None)
        self.assertTrue(gate2["pass"])

    def test_quality_gate_blocks_leaked_secret(self):
        finding = Finding(
            id=2, scan_id=1, title="Info leak", severity="medium", cvss=5.0, status="confirmed",
            affected_url="https://api.example.com/", evidence="Authorization: Bearer SECRETSECRETSECRET",
            impact="Sensitive token exposure can allow account takeover.",
            remediation="Rotate token and remove it from responses.",
            reproduction="GET /", confidence="medium",
        )
        item = ReportItem(finding_id=2, project_id=1, report_title="Token leak", report_summary="A bearer token was exposed in response and can be replayed. Confirmed manually.")
        gate = evaluate_quality_gate(finding, item, None)
        self.assertFalse(gate["pass"])
        self.assertTrue(any("Raw secret material" in b for b in gate["blocking"]))

    def test_enforce_scan_policy_requires_same_project(self):
        class FakeDB:
            def get(self, model, pid):
                return PolicySnapshot(id=pid, project_id=99, name="Other", version=1,
                                      allowed_hosts_json='["127.0.0.1"]', in_scope_paths_json='[]',
                                      out_of_scope_paths_json='[]', automated_scanning_allowed=True,
                                      max_requests_per_minute=0)
        with self.assertRaisesRegex(ScopeError, "same project"):
            enforce_scan_policy(FakeDB(), "http://127.0.0.1:3000", {"policy_snapshot_id": 5}, project_id=1)


if __name__ == "__main__":
    unittest.main()
