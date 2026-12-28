"""Smoke test — HTTP probing slice. No network required."""
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "backend"))

# ── 1. httpx adapter parsing ──
FAKE_HTTPX_LINES = [
    '{"url":"https://api.example.com","final_url":"https://api.example.com/","host":"api.example.com","scheme":"https","port":"443","status_code":200,"title":"API","content_type":"application/json","content_length":512,"webserver":"nginx","header":{"server":"nginx","content-type":"application/json"},"tech":["nginx","Express"],"tls":{"subject_cn":"api.example.com","issuer_dn":"CN=R3","fingerprint_sha256":"abc123"}}',
    '{"url":"https://admin.example.com","host":"admin.example.com","scheme":"https","port":"443","status_code":403,"title":"Forbidden","webserver":"cloudflare","header":{"server":"cloudflare"},"tech":["Cloudflare"]}',
    '{"url":"https://dev.example.com","host":"dev.example.com","scheme":"https","port":"443","status_code":302,"title":"","webserver":"Apache","header":{"server":"Apache"},"tech":["Apache"]}',
]

from app.integrations.httpx.adapter import HttpxAdapter

adapter = HttpxAdapter()
items = adapter._parse_output("\n".join(FAKE_HTTPX_LINES))
assert len(items) == 3, f"expected 3, got {len(items)}"
assert items[0]["status_code"] == 200
assert items[0]["tech"] == ["nginx", "Express"]
assert items[0]["headers"]["server"] == "nginx"
assert items[1]["status_code"] == 403
assert items[2]["title"] == ""
print(f"[OK] httpx adapter parsing — {len(items)} items")

# ── 2. http probe module with mocked adapter ──
from app.scanners.recon.http_probe import run_http_probe_module
from app.integrations.base import ToolResult


class MockHttpx:
    name = "httpx"
    def version(self): return "mock"
    def run(self, target, config, *, timeout_sec=300):
        # target is newline-separated URLs
        urls = [u for u in target.splitlines() if u.strip()]
        # simulate: return a 200 for each
        items = []
        for u in urls:
            items.append({
                "url": u, "final_url": u, "host": u.split("//")[1].split("/")[0],
                "scheme": "https", "port": "443", "status_code": 200,
                "title": f"T {u}", "content_type": "text/html",
                "content_length": 100, "server": "nginx",
                "headers": {"server": "nginx"}, "tech": ["nginx"],
                "tls": {}, "source": "httpx",
            })
        return ToolResult(tool="httpx", tool_version="mock",
                          success=True, items=items, duration_ms=50)


def scope_check(host: str) -> bool:
    return host.endswith(".example.com") or host == "example.com"


urls = [
    "https://api.example.com",
    "https://admin.example.com",
    "https://dev.example.com",
    "https://out.evil.com",     # should be rejected
    "https://other.com",         # should be rejected
]

result = run_http_probe_module(
    urls, config={"status_codes": True},
    adapter=MockHttpx(),
    scope_validator=scope_check,
)

assert result["total"] == 5
assert result["in_scope"] == 3, f"expected 3 in_scope, got {result['in_scope']}"
assert result["out_scope"] == 2, f"expected 2 out_scope, got {result['out_scope']}"
assert len(result["items"]) == 3
assert all(it["scope_decision"] == "allowed" for it in result["items"])
print(f"[OK] http probe module — total=5, in_scope=3, out_scope=2")

# ── 3. skip reasons ──
skips = {s["reason"] for s in result["skipped"]}
assert "out_of_scope" in skips
print(f"[OK] skip reasons captured — {skips}")

# ── 4. invalid URL handling ──
result2 = run_http_probe_module(
    ["", "not a url at all", "https://ok.example.com"],
    adapter=MockHttpx(),
    scope_validator=scope_check,
)
assert result2["in_scope"] == 1, f"expected 1, got {result2['in_scope']}"
assert result2["invalid"] >= 1
print(f"[OK] invalid URL handling — invalid={result2['invalid']}, in_scope={result2['in_scope']}")

# ── 5. empty input ──
result3 = run_http_probe_module([], adapter=MockHttpx(), scope_validator=scope_check)
assert result3["total"] == 0
assert result3["items"] == []
print(f"[OK] empty input handled")

print()
print("=" * 60)
print("  ALL HTTP SLICE TESTS PASSED")
print("=" * 60)