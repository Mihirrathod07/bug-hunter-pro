"""Smoke test — certificate intelligence vertical slice.

No network required. Tests:
  1. crtsh adapter parsing (mocked JSON)
  2. certificate module (mocked adapter)
  3. scope filtering logic
"""
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "backend"))

# ── 1. crtsh adapter parsing ──
FAKE_CRTSH_RESPONSE = [
    {
        "issuer_name": "CN=R3,O=Let's Encrypt,C=US",
        "common_name": "example.com",
        "name_value": "example.com\nwww.example.com\nadmin.example.com",
        "not_before": "2024-01-01T00:00:00",
        "not_after": "2024-04-01T00:00:00",
        "serial_number": "01ABC",
        "fingerprint_sha256": "abcdef123456",
    },
    {
        "issuer_name": "CN=R3,O=Let's Encrypt,C=US",
        "common_name": "example.com",
        "name_value": "*.example.com\napi.example.com",
        "not_before": "2024-02-01T00:00:00",
        "not_after": "2024-05-01T00:00:00",
        "serial_number": "02DEF",
        "fingerprint_sha256": "fedcba654321",
    },
]

from app.integrations.crtsh.adapter import CrtshAdapter

adapter = CrtshAdapter()
items = adapter._parse_response(FAKE_CRTSH_RESPONSE)

assert len(items) == 4, f"expected 4 items, got {len(items)}"
hostnames = {i["hostname"] for i in items}
assert "example.com" in hostnames
assert "www.example.com" in hostnames
assert "admin.example.com" in hostnames
assert "api.example.com" in hostnames
# wildcard should be skipped
assert "*.example.com" not in hostnames
print(f"[OK] crtsh adapter parsing — {len(items)} items, wildcards skipped")

# ── 2. certificate module with mocked adapter ──
from app.scanners.recon.certificate import run_certificate_module
from app.integrations.base import ToolResult


class MockAdapter:
    name = "crtsh"
    def run(self, target, config, *, timeout_sec=60):
        return ToolResult(
            tool="crtsh", tool_version="api", success=True,
            items=adapter._parse_response(FAKE_CRTSH_RESPONSE),
            duration_ms=123,
        )


def scope_check(host: str) -> bool:
    return host.endswith(".example.com") or host == "example.com"


result = run_certificate_module(
    target="example.com",
    config={"sources": ["crtsh"]},
    adapter=MockAdapter(),
    scope_validator=scope_check,
)

assert result["total"] == 4
assert result["in_scope"] == 4
assert result["out_scope"] == 0
assert result["errors"] == []
print(f"[OK] certificate module — total={result['total']}, in_scope={result['in_scope']}")

# ── 3. scope filter rejects out-of-scope hostnames ──
def strict_scope(host: str) -> bool:
    return host.startswith("api.")


result2 = run_certificate_module(
    target="example.com",
    config={"sources": ["crtsh"]},
    adapter=MockAdapter(),
    scope_validator=strict_scope,
)
assert result2["in_scope"] == 1  # only api.example.com
assert result2["out_scope"] == 3
print(f"[OK] scope filter — in_scope={result2['in_scope']}, out_scope={result2['out_scope']}")

print()
print("=" * 60)
print("  ALL TESTS PASSED")
print("=" * 60)