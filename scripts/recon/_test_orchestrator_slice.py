"""Smoke test — full recon orchestrator. No network required."""
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "backend"))

from app.integrations.base import ToolResult


# ── mock DB session ──
class MockQuery:
    def filter_by(self, **kw): return self
    def filter(self, *a): return self
    def order_by(self, *a): return self
    def limit(self, n): return self
    def first(self): return None
    def all(self): return []


class MockSession:
    def __init__(self):
        self.added = []
        self.commits = 0
    def add(self, obj):
        self.added.append(obj)
    def commit(self):
        self.commits += 1
    def query(self, model):
        return MockQuery()


# ── mock adapters ──
class MockSubfinder:
    name = "subfinder"
    def is_available(self): return True
    def version(self): return "mock"
    def run(self, target, config, *, timeout_sec=600):
        return ToolResult(
            tool="subfinder", tool_version="mock", success=True,
            items=[
                {"hostname": "api.example.com"},
                {"hostname": "www.example.com"},
                {"hostname": "dev.example.com"},
            ],
        )


class MockCrtsh:
    name = "crtsh"
    def is_available(self): return True
    def version(self): return "api"
    def run(self, target, config, *, timeout_sec=60):
        return ToolResult(
            tool="crtsh", tool_version="api", success=True,
            items=[
                {"hostname": "api.example.com", "source": "crtsh",
                 "issuer": "CN=Test", "subject": "example.com",
                 "not_before": None, "not_after": None,
                 "fingerprint_sha256": "abc123"},
                {"hostname": "admin.example.com", "source": "crtsh",
                 "issuer": "CN=Test", "subject": "example.com",
                 "not_before": None, "not_after": None,
                 "fingerprint_sha256": "def456"},
            ],
        )


class MockDNS:
    name = "dnspython"
    def is_available(self): return True
    def version(self): return "mock"
    def run(self, hostname, config, *, timeout_sec=30):
        return ToolResult(
            tool="dnspython", tool_version="mock", success=True,
            items=[{
                "hostname": hostname,
                "resolved": True,
                "ips": ["1.2.3.4"],
                "records": {"A": ["1.2.3.4"]},
                "is_nxdomain": False,
                "query_time_ms": 42,
                "resolver": "mock",
                "source": "dnspython",
            }],
            duration_ms=42,
        )


class MockHttpx:
    name = "httpx"
    def is_available(self): return True
    def version(self): return "mock"
    def run(self, target, config, *, timeout_sec=300):
        urls = [u for u in target.splitlines() if u.strip()]
        items = []
        for u in urls:
            host = u.split("//")[1].split("/")[0] if "//" in u else u
            items.append({
                "url": u, "final_url": u, "host": host,
                "scheme": "https", "port": "443", "status_code": 200,
                "title": f"T {host}", "content_type": "text/html",
                "content_length": 100, "server": "nginx",
                "headers": {"server": "nginx"}, "tech": ["nginx"],
                "tls": {}, "source": "httpx",
            })
        return ToolResult(tool="httpx", tool_version="mock",
                          success=True, items=items, duration_ms=50)


# ── run orchestrator ──
from app.services.scanner_recon import run_full_recon

db = MockSession()

adapters = {
    "subdomain": [MockSubfinder()],
    "certificate": MockCrtsh(),
    "dns": MockDNS(),
    "http": MockHttpx(),
}

result = run_full_recon(
    project_id="proj-123",
    domain="example.com",
    db=db,
    adapters=adapters,
    config={"stages": ["subdomain", "certificate", "dns", "http"], "timeout_sec": 30},
)

print("[*] stage results:")
for stage, info in result["stages"].items():
    print(f"    {stage}: {info}")
print()

# ── assertions ──
assert "subdomain" in result["stages"]
assert result["stages"]["subdomain"]["total"] == 3
assert result["stages"]["subdomain"]["in_scope"] == 3
print("[OK] subdomain stage — 3 subdomains found")

assert "certificate" in result["stages"]
assert result["stages"]["certificate"]["total"] == 2
print("[OK] certificate stage — 2 certs found")

# merged: subfinder (api, www, dev) + crtsh (api, admin) = 4 unique
assert "dns" in result["stages"]
assert result["stages"]["dns"]["total"] == 4, \
    f"expected 4 (merged), got {result['stages']['dns']['total']}"
print("[OK] dns stage — 4 unique subdomains after merge")

assert result["stages"]["dns"]["resolved"] == 4
assert result["stages"]["dns"]["unresolved"] == 0
print("[OK] dns — 4 resolved, 0 unresolved")

assert "http" in result["stages"]
assert result["stages"]["http"]["alive"] == 4
print("[OK] http stage — 4 alive services")

assert result["totals"]["subdomains_discovered"] == 3
assert result["totals"]["certificates_persisted"] == 2
assert result["totals"]["dns_records_persisted"] == 4
assert result["totals"]["http_services_persisted"] == 4
print(f"[OK] totals — {result['totals']}")

assert result["errors"] == [], f"unexpected errors: {result['errors']}"
print("[OK] no errors")

assert result["duration_ms"] >= 0
print(f"[OK] duration — {result['duration_ms']}ms")

# ── test failure isolation: dns fails, others survive ──
class FailingDNS:
    name = "dnspython"
    def is_available(self): return True
    def version(self): return "mock"
    def run(self, hostname, config, *, timeout_sec=30):
        raise RuntimeError("simulated DNS failure")


db2 = MockSession()
result2 = run_full_recon(
    project_id="proj-456",
    domain="example.com",
    db=db2,
    adapters={
        "subdomain": [MockSubfinder()],
        "certificate": MockCrtsh(),
        "dns": FailingDNS(),
        "http": MockHttpx(),
    },
    config={"stages": ["subdomain", "certificate", "dns", "http"], "timeout_sec": 30},
)

# subdomain + certificate should succeed
assert "total" in result2["stages"]["subdomain"]
assert result2["stages"]["subdomain"]["total"] == 3
assert "total" in result2["stages"]["certificate"]
assert result2["stages"]["certificate"]["total"] == 2
# dns module caught per-host exceptions — returned normal dict with 0 resolved
assert result2["stages"]["dns"]["resolved"] == 0, \
    f"expected 0 resolved, got {result2['stages']['dns']['resolved']}"
assert result2["stages"]["dns"]["unresolved"] == 4, \
    f"expected 4 unresolved, got {result2['stages']['dns']['unresolved']}"
assert len(result2["stages"]["dns"]["errors"]) > 0, \
    "expected per-host errors in dns stage"
# http should be skipped (no resolved hostnames)
assert "skipped" in result2["stages"]["http"], \
    f"expected http skipped, got {result2['stages']['http']}"
print("[OK] failure isolation — dns failed (0 resolved, 4 errors), subdomain+cert survived, http skipped")

print()
print("=" * 60)
print("  ORCHESTRATOR SMOKE TEST PASSED")
print("=" * 60)
