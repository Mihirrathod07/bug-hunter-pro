"""Smoke test — recon API slice. No real DB required."""
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "backend"))

# ── 1. schema validation ──
from app.api.schemas.recon_schemas import (
    SubdomainOut, DnsRecordOut, HttpServiceOut, CertificateOut,
    ToolExecutionOut, ReconRunRequest, ReconRunResponse,
)

sub = SubdomainOut(
    id="s1", subdomain="api.example.com", domain="example.com",
    sources=["subfinder"], confidence=0.95, in_scope=True,
    resolved=True, ips=["1.2.3.4"], is_wildcard=False,
)
assert sub.subdomain == "api.example.com"
assert sub.confidence == 0.95
assert sub.ips == ["1.2.3.4"]
print("[OK] SubdomainOut schema")

dns = DnsRecordOut(
    id="d1", hostname="api.example.com", record_type="A",
    value="1.2.3.4", resolver="1.1.1.1", in_scope=True,
)
assert dns.record_type == "A"
print("[OK] DnsRecordOut schema")

http = HttpServiceOut(
    id="h1", url="https://api.example.com", host="api.example.com",
    status_code=200, title="API", server="nginx", tech=["nginx"],
    in_scope=True,
)
assert http.status_code == 200
print("[OK] HttpServiceOut schema")

cert = CertificateOut(
    id="c1", hostname="example.com", issuer="CN=LE",
    subject="example.com", fingerprint_sha256="abc123",
    source="crtsh", in_scope=True,
)
assert cert.fingerprint_sha256 == "abc123"
print("[OK] CertificateOut schema")

exec_ = ToolExecutionOut(
    id="e1", module="subdomain_enum", tool_name="subfinder",
    success=True, result_count=3, duration_ms=120,
)
assert exec_.success is True
print("[OK] ToolExecutionOut schema")

req = ReconRunRequest(domain="example.com")
assert req.stages == ["subdomain", "certificate", "dns", "http"]
assert req.config == {}
print("[OK] ReconRunRequest defaults")

# ── 2. router has expected paths ──
from app.api.routes.recon_orchestrator import router

paths = [getattr(r, "path", "") for r in router.routes]
expected = [
    "/recon/v2/projects/{project_id}/run",
    "/recon/v2/projects/{project_id}/subdomains",
    "/recon/v2/projects/{project_id}/dns",
    "/recon/v2/projects/{project_id}/http",
    "/recon/v2/projects/{project_id}/certificates",
    "/recon/v2/projects/{project_id}/executions",
]
for p in expected:
    assert p in paths, f"missing: {p}"
print(f"[OK] router has {len(expected)} endpoints")

# ── 3. HTTP flow with TestClient (mocked deps) ──
from fastapi import FastAPI
from fastapi.testclient import TestClient

from app.api.routes import recon_orchestrator as routes


class FakeSubdomainService:
    def __init__(self, db): pass
    def list_by_project(self, project_id, **kw):
        return [{
            "id": "s1", "subdomain": "api.example.com", "domain": "example.com",
            "sources": ["subfinder"], "confidence": 0.95, "in_scope": True,
            "resolved": True, "ips": ["1.2.3.4"], "is_wildcard": False,
            "first_seen": None, "last_seen": None,
        }]


class FakeDnsService:
    def __init__(self, db): pass
    def list_records(self, project_id, **kw):
        return [{
            "id": "d1", "hostname": "api.example.com", "record_type": "A",
            "value": "1.2.3.4", "resolver": "1.1.1.1", "in_scope": True,
            "first_seen": None, "last_seen": None,
        }]


routes.ReconSubdomainService = FakeSubdomainService
routes.ReconDnsService = FakeDnsService


def fake_db():
    yield None


app = FastAPI()
app.include_router(router)
app.dependency_overrides[routes.get_db] = fake_db

client = TestClient(app)

# subdomains endpoint
r = client.get("/recon/v2/projects/proj-1/subdomains")
assert r.status_code == 200, f"got {r.status_code}: {r.text}"
data = r.json()
assert len(data) == 1
assert data[0]["subdomain"] == "api.example.com"
print(f"[OK] GET /subdomains -> 200 with {len(data)} items")

# dns endpoint
r = client.get("/recon/v2/projects/proj-1/dns")
assert r.status_code == 200
data = r.json()
assert len(data) == 1
assert data[0]["record_type"] == "A"
print(f"[OK] GET /dns -> 200 with {len(data)} items")

# query filters work
r = client.get("/recon/v2/projects/proj-1/subdomains?min_confidence=0.9&limit=100")
assert r.status_code == 200
print(f"[OK] GET /subdomains with query params -> 200")

# limit validation (le=2000)
r = client.get("/recon/v2/projects/proj-1/subdomains?limit=9999")
assert r.status_code == 422, f"expected 422 (validation), got {r.status_code}"
print(f"[OK] limit validation -> 422 for out-of-range")

print()
print("=" * 60)
print("  RECON API SMOKE TEST PASSED")
print("=" * 60)
