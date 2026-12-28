"""Smoke test — URL/endpoint discovery slice. No network required."""
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "backend"))

from app.integrations.base import ToolResult


# ── 1. gau adapter parsing ──
from app.integrations.gau.adapter import GauAdapter

FAKE_GAU = "\n".join([
    '{"url":"https://api.example.com/v1/users","source":"wayback"}',
    '{"url":"https://api.example.com/v1/orders?id=1","source":"commoncrawl"}',
    "https://admin.example.com/login?next=/dashboard",
    '{"url":"https://api.example.com/v1/users","source":"urlscan"}',  # dup
    "not a url",
    "",
])

adapter = GauAdapter()
items = adapter._parse_output(FAKE_GAU)
assert len(items) == 3, f"expected 3, got {len(items)}: {items}"
urls = {i["url"] for i in items}
assert "https://api.example.com/v1/users" in urls
assert "https://api.example.com/v1/orders?id=1" in urls
assert "https://admin.example.com/login?next=/dashboard" in urls
print(f"[OK] gau adapter parsing — {len(items)} unique URLs (JSON + plain)")

# ── 2. katana adapter parsing ──
from app.integrations.katana.adapter import KatanaAdapter

FAKE_KATANA = "\n".join([
    '{"url":"https://api.example.com/v1/users","method":"GET","status_code":200}',
    '{"url":"https://api.example.com/v1/users","method":"POST","status_code":201}',
    '{"url":"https://api.example.com/v1/admin","method":"GET","status_code":403}',
    "invalid json line",
])

adapter2 = KatanaAdapter()
items2 = adapter2._parse_output(FAKE_KATANA)
assert len(items2) == 2, f"expected 2 unique, got {len(items2)}"
urls2 = {i["url"] for i in items2}
assert "https://api.example.com/v1/users" in urls2
assert "https://api.example.com/v1/admin" in urls2
print(f"[OK] katana adapter parsing — {len(items2)} unique URLs")

# ── 3. module — both sources merged ──
from app.scanners.recon.url_discovery import run_url_discovery_module


class MockGau:
    name = "gau"
    def is_available(self): return True
    def version(self): return "mock"
    def run(self, target, config, *, timeout_sec=300):
        return ToolResult(
            tool="gau", tool_version="mock", success=True,
            items=[
                {"url": "https://api.example.com/v1/users", "source": "wayback"},
                {"url": "https://api.example.com/v1/orders?id=1", "source": "commoncrawl"},
                {"url": "https://admin.example.com/login", "source": "urlscan"},
            ],
        )


class MockKatana:
    name = "katana"
    def is_available(self): return True
    def version(self): return "mock"
    def run(self, target, config, *, timeout_sec=300):
        # katana emits its own set — overlap with gau on "v1/users"
        return ToolResult(
            tool="katana", tool_version="mock", success=True,
            items=[
                {"url": "https://api.example.com/v1/users", "method": "GET"},
                {"url": "https://api.example.com/v1/admin", "method": "GET"},
                {"url": "https://www.example.com/about", "method": "GET"},
            ],
        )


def scope_check(host: str) -> bool:
    return host.endswith(".example.com") or host == "example.com"


result = run_url_discovery_module(
    domain="example.com",
    hostnames=["api.example.com", "www.example.com", "admin.example.com"],
    config={},
    adapters={"gau": MockGau(), "katana": MockKatana()},
    scope_validator=scope_check,
)

# gau(3) + katana(3) with overlap on api/v1/users = 5 unique
assert result["total"] == 5, f"expected 5, got {result['total']}: {[i['url'] for i in result['items']]}"
assert result["in_scope"] == 5
assert result["out_scope"] == 0
print(f"[OK] module merged gau + katana → {result['total']} unique URLs")

# source attribution on overlap
users = [i for i in result["items"] if i["url"] == "https://api.example.com/v1/users"][0]
assert set(users["sources"]) == {"gau", "katana"}
print(f"[OK] source attribution on overlap — sources={users['sources']}")

# query param extraction
orders = [i for i in result["items"] if "orders" in i["url"]][0]
assert orders["query_params"] == ["id"]
assert orders["path"] == "/v1/orders"
print(f"[OK] query params extracted — {orders['query_params']}, path={orders['path']}")

# ── 4. scope filter rejects out-of-scope ──
class MockGauEvil:
    name = "gau"
    def is_available(self): return True
    def version(self): return "mock"
    def run(self, target, config, *, timeout_sec=300):
        return ToolResult(
            tool="gau", tool_version="mock", success=True,
            items=[
                {"url": "https://api.example.com/ok", "source": "wayback"},
                {"url": "https://evil.com/leak", "source": "wayback"},
            ],
        )


result2 = run_url_discovery_module(
    domain="example.com",
    hostnames=["api.example.com"],
    config={},
    adapters={"gau": MockGauEvil(), "katana": MockKatana()},
    scope_validator=scope_check,
)
# only api.example.com/ok + katana's 3 (all example.com) = 4
assert result2["out_scope"] == 1
assert not any("evil.com" in i["url"] for i in result2["items"])
print(f"[OK] scope filter — out_scope=1, evil.com rejected")

# ── 5. gau unavailable — katana still works ──
class UnavailableGau:
    name = "gau"
    def is_available(self): return False
    def version(self): return "not-installed"
    def run(self, target, config, *, timeout_sec=300):
        return ToolResult(tool="gau", tool_version="not-installed",
                          success=False, error="not available")


result3 = run_url_discovery_module(
    domain="example.com",
    hostnames=["api.example.com"],
    config={},
    adapters={"gau": UnavailableGau(), "katana": MockKatana()},
    scope_validator=scope_check,
)
# only katana results (3) — gau skipped gracefully
assert result3["total"] == 3
assert any("gau" in e.lower() for e in result3["errors"])
print(f"[OK] gau unavailable — katana alone works ({result3['total']} URLs)")

# ── 6. empty hostnames — katana skipped ──
result4 = run_url_discovery_module(
    domain="example.com",
    hostnames=[],
    config={},
    adapters={"gau": MockGau(), "katana": MockKatana()},
    scope_validator=scope_check,
)
# gau still works on domain, katana has no seed
assert result4["total"] == 3  # gau only
assert "katana" not in result4["sources_used"]
print(f"[OK] empty hostnames — gau ran, katana skipped")

# ── 7. orchestrator 5-stage ──
from app.services.scanner_recon import run_full_recon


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
    def add(self, obj): self.added.append(obj)
    def commit(self): self.commits += 1
    def query(self, model): return MockQuery()


class MockSubfinder:
    name = "subfinder"
    def is_available(self): return True
    def version(self): return "mock"
    def run(self, target, config, *, timeout_sec=600):
        return ToolResult(tool="subfinder", tool_version="mock", success=True,
                          items=[{"hostname": "api.example.com"},
                                 {"hostname": "www.example.com"}])


class MockCrtsh:
    name = "crtsh"
    def is_available(self): return True
    def version(self): return "api"
    def run(self, target, config, *, timeout_sec=60):
        return ToolResult(tool="crtsh", tool_version="api", success=True,
                          items=[{"hostname": "admin.example.com", "source": "crtsh",
                                  "issuer": "CN=T", "subject": "example.com",
                                  "not_before": None, "not_after": None,
                                  "fingerprint_sha256": "abc"}])


class MockDNS:
    name = "dnspython"
    def is_available(self): return True
    def version(self): return "mock"
    def run(self, hostname, config, *, timeout_sec=30):
        return ToolResult(tool="dnspython", tool_version="mock", success=True,
                          items=[{"hostname": hostname, "resolved": True,
                                  "ips": ["1.2.3.4"], "records": {"A": ["1.2.3.4"]},
                                  "is_nxdomain": False, "query_time_ms": 40,
                                  "resolver": "mock", "source": "dnspython"}],
                          duration_ms=40)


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
        return ToolResult(tool="httpx", tool_version="mock", success=True,
                          items=items, duration_ms=50)


db = MockSession()

result5 = run_full_recon(
    project_id="proj-123",
    domain="example.com",
    db=db,
    adapters={
        "subdomain": [MockSubfinder()],
        "certificate": MockCrtsh(),
        "dns": MockDNS(),
        "http": MockHttpx(),
        "url": {"gau": MockGau(), "katana": MockKatana()},
    },
    config={"stages": ["subdomain", "certificate", "dns", "http", "url"],
            "timeout_sec": 30},
)

assert "url" in result5["stages"]
assert result5["stages"]["url"]["total"] == 5
assert result5["stages"]["url"]["in_scope"] == 5
assert result5["stages"]["url"]["inserted"] == 5
assert result5["totals"]["urls_persisted"] == 5
print(f"[OK] orchestrator 5-stage — url stage added, 5 URLs persisted")

assert result5["errors"] == [], f"unexpected errors: {result5['errors']}"
print(f"[OK] orchestrator no errors — 5 stages completed")

# ── 8. orchestrator — http+url skipped when 0 hosts resolve ──
class MockDNSUnresolved:
    name = "dnspython"
    def is_available(self): return True
    def version(self): return "mock"
    def run(self, hostname, config, *, timeout_sec=30):
        return ToolResult(
            tool="dnspython", tool_version="mock", success=True,
            items=[],
            duration_ms=30,
            error="NXDOMAIN",
        )


result6 = run_full_recon(
    project_id="proj-456",
    domain="example.com",
    db=MockSession(),
    adapters={
        "subdomain": [MockSubfinder()],
        "certificate": MockCrtsh(),
        "dns": MockDNSUnresolved(),  # all NXDOMAIN → 0 resolved
        "http": MockHttpx(),
        "url": {"gau": MockGau(), "katana": MockKatana()},
    },
    config={"stages": ["subdomain", "certificate", "dns", "http", "url"],
            "timeout_sec": 30},
)
assert result6["stages"]["dns"]["resolved"] == 0, \
    f"expected 0 resolved, got {result6['stages']['dns']['resolved']}"
assert "skipped" in result6["stages"]["http"], \
    f"http not skipped: {result6['stages']['http']}"
assert "skipped" in result6["stages"]["url"], \
    f"url not skipped: {result6['stages']['url']}"
print(f"[OK] orchestrator — http+url skipped when 0 hosts resolve")

print()
print("=" * 60)
print("  URL DISCOVERY SLICE TESTS PASSED")
print("=" * 60)
