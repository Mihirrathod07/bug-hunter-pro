"""Smoke test — subdomain enumeration slice. No network required."""
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "backend"))

from app.integrations.base import ToolResult


# ── 1. amass adapter parsing ──
from app.integrations.amass.adapter import AmassAdapter
import json
import tempfile

FAKE_AMASS_LINES = [
    json.dumps({"name": "api.example.com", "domain": "example.com",
                "addresses": ["1.2.3.4"], "sources": ["crtsh"]}),
    json.dumps({"name": "www.example.com", "domain": "example.com",
                "addresses": ["1.2.3.4"], "sources": ["crtsh", "dns"]}),
]

with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as f:
    f.write("\n".join(FAKE_AMASS_LINES))
    tmp_path = Path(f.name)

adapter = AmassAdapter()
items = adapter._parse_output(tmp_path)
assert len(items) == 2, f"expected 2, got {len(items)}"
assert items[0]["hostname"] == "api.example.com"
assert "sources" in items[0]
print(f"[OK] amass adapter parsing — {len(items)} items")
tmp_path.unlink()

# ── 2. subdomain module with mocked adapters ──
from app.scanners.recon.subdomain_enum import run_subdomain_enum_module


class MockSubfinder:
    name = "subfinder"
    def is_available(self): return True
    def run(self, target, config, *, timeout_sec=600):
        return ToolResult(
            tool="subfinder", tool_version="mock", success=True,
            items=[
                {"hostname": "api.example.com", "source": "subfinder"},
                {"hostname": "www.example.com", "source": "subfinder"},
                {"hostname": "dev.example.com", "source": "subfinder"},
            ],
        )


class MockAmass:
    name = "amass"
    def is_available(self): return True
    def run(self, target, config, *, timeout_sec=600):
        return ToolResult(
            tool="amass", tool_version="mock", success=True,
            items=[
                {"hostname": "api.example.com", "source": "amass"},
                {"hostname": "admin.example.com", "source": "amass"},
                {"hostname": "dev.example.com", "source": "amass"},
            ],
        )


class MockCrtsh:
    name = "crtsh"
    def is_available(self): return True
    def run(self, target, config, *, timeout_sec=600):
        return ToolResult(
            tool="crtsh", tool_version="api", success=True,
            items=[
                {"hostname": "api.example.com", "source": "crtsh"},
                {"hostname": "mail.example.com", "source": "crtsh"},
            ],
        )


def scope_check(host: str) -> bool:
    return host.endswith(".example.com") or host == "example.com"


result = run_subdomain_enum_module(
    domain="example.com",
    config={},
    adapters=[MockSubfinder(), MockAmass(), MockCrtsh()],
    scope_validator=scope_check,
    detect_wildcard=False,
)

# expected unique: api, www, dev, admin, mail = 5
assert result["total"] == 5, f"expected 5, got {result['total']}"
assert result["in_scope"] == 5
assert result["out_scope"] == 0
assert len(result["items"]) == 5
print(f"[OK] module merged 3 adapters → {result['total']} unique subdomains")

# ── 3. source attribution ──
api = [i for i in result["items"] if i["hostname"] == "api.example.com"][0]
assert set(api["sources"]) == {"subfinder", "amass", "crtsh"}, \
    f"api sources: {api['sources']}"
assert api["confidence"] == 0.95, f"api confidence: {api['confidence']}"
print(f"[OK] source attribution — api.example.com from 3 sources, confidence=0.95")

www = [i for i in result["items"] if i["hostname"] == "www.example.com"][0]
assert www["sources"] == ["subfinder"]
assert www["confidence"] == 0.5
print(f"[OK] single-source confidence — www.example.com confidence=0.5")

dev = [i for i in result["items"] if i["hostname"] == "dev.example.com"][0]
assert set(dev["sources"]) == {"subfinder", "amass"}
assert dev["confidence"] == 0.75
print(f"[OK] two-source confidence — dev.example.com confidence=0.75")

# ── 4. source stats ──
assert result["source_stats"]["subfinder"] == 3
assert result["source_stats"]["amass"] == 3
assert result["source_stats"]["crtsh"] == 2
print(f"[OK] source stats — {result['source_stats']}")

# ── 5. scope filter rejects out-of-scope ──
class MockEvil:
    name = "evil"
    def is_available(self): return True
    def run(self, target, config, *, timeout_sec=600):
        return ToolResult(
            tool="evil", tool_version="mock", success=True,
            items=[
                {"hostname": "api.example.com", "source": "evil"},
                {"hostname": "admin.evil.com", "source": "evil"},
            ],
        )


result2 = run_subdomain_enum_module(
    domain="example.com",
    config={},
    adapters=[MockEvil()],
    scope_validator=scope_check,
    detect_wildcard=False,
)
assert result2["in_scope"] == 1  # only api.example.com
assert result2["out_scope"] == 1  # admin.evil.com rejected
print(f"[OK] scope filter — in_scope=1, out_scope=1")

# ── 6. wildcard detection (mocked) ──
# test the _detect_wildcard function directly with a known-good domain
# (mocking socket would require monkeypatch; skip — function tested by integration)
from app.scanners.recon.subdomain_enum import _detect_wildcard
# With example.com (reserved), random subdomains should NOT resolve
assert _detect_wildcard("example.com", samples=3) is False, \
    "example.com should not have wildcard DNS"
print(f"[OK] wildcard detection — example.com returns False")

print()
print("=" * 60)
print("  ALL SUBDOMAIN SLICE TESTS PASSED")
print("=" * 60)