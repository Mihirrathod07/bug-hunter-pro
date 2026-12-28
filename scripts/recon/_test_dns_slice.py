"""Smoke test — DNS intelligence slice. No network required."""
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "backend"))

from app.integrations.base import ToolResult


# ── 1. module with mocked adapter — basic resolution ──
class MockDNS:
    name = "dnspython"
    def is_available(self): return True
    def version(self): return "mock"
    def run(self, hostname, config, *, timeout_sec=30):
        # simulate different record sets
        if hostname.startswith("api."):
            return ToolResult(
                tool="dnspython", tool_version="mock", success=True,
                items=[{
                    "hostname": hostname,
                    "resolved": True,
                    "ips": ["1.2.3.4", "2001:db8::1"],
                    "records": {
                        "A": ["1.2.3.4"],
                        "AAAA": ["2001:db8::1"],
                        "CNAME": ["api.cdn.example.com"],
                    },
                    "is_nxdomain": False,
                    "query_time_ms": 42,
                    "resolver": "system",
                    "source": "dnspython",
                }],
                duration_ms=42,
            )
        if hostname.startswith("www."):
            return ToolResult(
                tool="dnspython", tool_version="mock", success=True,
                items=[{
                    "hostname": hostname,
                    "resolved": True,
                    "ips": ["5.6.7.8"],
                    "records": {
                        "A": ["5.6.7.8"],
                        "CNAME": ["example.com"],
                        "MX": ["10 mail.example.com"],
                        "NS": ["ns1.example.com", "ns2.example.com"],
                        "TXT": ["v=spf1 include:_spf.example.com ~all"],
                    },
                    "is_nxdomain": False,
                    "query_time_ms": 55,
                    "resolver": "system",
                    "source": "dnspython",
                }],
                duration_ms=55,
            )
        # unresolvable
        return ToolResult(
            tool="dnspython", tool_version="mock", success=True,
            items=[], duration_ms=30,
            error="NXDOMAIN",
        )


from app.scanners.recon.dns_intel import run_dns_intel_module


def scope_check(host: str) -> bool:
    return host.endswith(".example.com") or host == "example.com"


result = run_dns_intel_module(
    hostnames=["api.example.com", "www.example.com", "dead.example.com"],
    config={},
    adapter=MockDNS(),
    scope_validator=scope_check,
    workers=3,
)

assert result["total"] == 3
assert result["in_scope"] == 3
assert result["out_scope"] == 0
assert result["resolved"] == 2, f"expected 2 resolved, got {result['resolved']}"
assert result["unresolved"] == 1
assert len(result["items"]) == 3
print(f"[OK] basic resolution — 3 hostnames, 2 resolved, 1 unresolved")

# ── 2. multiple record types captured ──
www = [i for i in result["items"] if i["hostname"] == "www.example.com"][0]
assert www["records"]["A"] == ["5.6.7.8"]
assert www["records"]["CNAME"] == ["example.com"]
assert www["records"]["MX"] == ["10 mail.example.com"]
assert len(www["records"]["NS"]) == 2
assert "v=spf1" in www["records"]["TXT"][0]
print(f"[OK] record types — A, CNAME, MX, NS, TXT all captured")

api = [i for i in result["items"] if i["hostname"] == "api.example.com"][0]
assert api["ips"] == ["1.2.3.4", "2001:db8::1"]
assert api["records"]["AAAA"] == ["2001:db8::1"]
print(f"[OK] IPv4 + IPv6 captured — {api['ips']}")

# ── 3. scope filter ──
result2 = run_dns_intel_module(
    hostnames=["api.example.com", "admin.evil.com"],
    config={},
    adapter=MockDNS(),
    scope_validator=scope_check,
    workers=2,
)
assert result2["in_scope"] == 1
assert result2["out_scope"] == 1
print(f"[OK] scope filter — in_scope=1, out_scope=1")

# ── 4. adapter not available ──
class UnavailableDNS:
    name = "dnspython"
    def is_available(self): return False
    def version(self): return "not-installed"
    def run(self, hostname, config, *, timeout_sec=30):
        return ToolResult(
            tool="dnspython", tool_version="not-installed",
            success=False, error="dnspython not installed",
        )


result3 = run_dns_intel_module(
    hostnames=["api.example.com"],
    config={},
    adapter=UnavailableDNS(),
    scope_validator=scope_check,
)
assert result3["resolved"] == 0
assert len(result3["errors"]) >= 1
assert "not available" in result3["errors"][0].lower()
print(f"[OK] unavailable adapter handled — error: {result3['errors'][0]}")

# ── 5. empty input ──
result4 = run_dns_intel_module([], adapter=MockDNS(), scope_validator=scope_check)
assert result4["total"] == 0
assert result4["items"] == []
print(f"[OK] empty input handled")

# ── 6. all out-of-scope ──
result5 = run_dns_intel_module(
    hostnames=["evil.com", "other.org"],
    config={},
    adapter=MockDNS(),
    scope_validator=scope_check,
)
assert result5["in_scope"] == 0
assert result5["out_scope"] == 2
assert result5["items"] == []
print(f"[OK] all out-of-scope — out_scope=2, no items")

# ── 7. concurrency — 3 hosts, 3 workers ──
result6 = run_dns_intel_module(
    hostnames=[
        "api.example.com", "www.example.com",
        "dead.example.com", "foo.example.com",
        "bar.example.com",
    ],
    config={},
    adapter=MockDNS(),
    scope_validator=scope_check,
    workers=5,
)
assert result6["in_scope"] == 5
assert len(result6["items"]) == 5
print(f"[OK] concurrency — 5 hosts resolved in parallel")

# ── 8. results sorted by hostname ──
hostnames_out = [i["hostname"] for i in result6["items"]]
assert hostnames_out == sorted(hostnames_out), f"not sorted: {hostnames_out}"
print(f"[OK] results sorted — {hostnames_out}")

print()
print("=" * 60)
print("  ALL DNS SLICE TESTS PASSED")
print("=" * 60)
