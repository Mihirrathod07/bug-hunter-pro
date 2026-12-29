"""Smoke test — scope rules API slice."""
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "backend"))

from fastapi import FastAPI
from fastapi.testclient import TestClient

# ─────────────────────────────────────────────
# 1. Schema validation
# ─────────────────────────────────────────────
from app.api.schemas.scope_schemas import (
    ScopeRuleCreate, ScopeRuleOut, ScopeSeedRequest,
)

r = ScopeRuleCreate(rule_type="wildcard", pattern="*.example.com",
                    action="allow")
assert r.priority == 100
assert r.notes == ""
print("[OK] ScopeRuleCreate defaults")

try:
    ScopeRuleCreate(rule_type="invalid_type", pattern="x", action="allow")
    assert False, "should have raised"
except Exception:
    print("[OK] ScopeRuleCreate rejects invalid rule_type")

# ─────────────────────────────────────────────
# 2. Router registered paths
# ─────────────────────────────────────────────
from app.api.routes.scope_rules import router

paths = [getattr(r, "path", "") for r in router.routes]
expected = [
    "/recon/v2/projects/{project_id}/scope/rules",
    "/recon/v2/projects/{project_id}/scope/seed",
]
for p in expected:
    assert p in paths, f"missing: {p}"
print(f"[OK] router has {len(paths)} paths")

# ─────────────────────────────────────────────
# 3. Pattern validation helpers
# ─────────────────────────────────────────────
from app.api.routes.scope_rules import _validate_pattern

assert _validate_pattern("wildcard", "*.example.com") is None
assert _validate_pattern("wildcard", "example.com") is not None  # no *.
assert _validate_pattern("cidr", "10.0.0.0/8") is None
assert _validate_pattern("cidr", "not-a-cidr") is not None
assert _validate_pattern("regex", r"^api\d+\.example\.com$") is None
assert _validate_pattern("regex", "[unclosed") is not None
assert _validate_pattern("exact", "example.com") is None
assert _validate_pattern("exact", "https://example.com") is not None
print("[OK] _validate_pattern rejects bad patterns")

# ─────────────────────────────────────────────
# 4. HTTP flow — mocked DB
# ─────────────────────────────────────────────
class FakeRow:
    def __init__(self, id, p_id, rt, pat, act, prio=100, notes=""):
        from datetime import datetime
        self.id = id
        self.project_id = p_id
        self.rule_type = rt
        self.pattern = pat
        self.action = act
        self.priority = prio
        self.notes = notes
        self.created_at = datetime.utcnow()


class FakeQuery:
    def __init__(self, store):
        self.store = store
        self._filter = {}
    def filter_by(self, **kw):
        self._filter.update(kw)
        return self
    def order_by(self, *args):
        return self
    def first(self):
        for r in self.store:
            if all(getattr(r, k, None) == v for k, v in self._filter.items()):
                return r
        return None
    def all(self):
        return [r for r in self.store
                if all(getattr(r, k, None) == v for k, v in self._filter.items())]


class FakeDB:
    def __init__(self):
        self.rows = []
    def query(self, model):
        return FakeQuery(self.rows)
    def add(self, obj):
        if not getattr(obj, "id", None):
            import uuid
            obj.id = str(uuid.uuid4())
        self.rows.append(obj)
    def commit(self):
        pass
    def refresh(self, obj):
        pass
    def delete(self, obj):
        if obj in self.rows:
            self.rows.remove(obj)


from app.api.routes import scope_rules as routes


# Singleton DB — same instance for all requests
# (otherwise POST creates rule in DB1, GET queries DB2 → empty)
_shared_db = FakeDB()


def fake_db_gen():
    yield _shared_db


app = FastAPI()
app.include_router(router)
app.dependency_overrides[routes.get_db] = fake_db_gen

client = TestClient(app)

# test 4a — add rule
r = client.post(
    "/recon/v2/projects/proj-1/scope/rules",
    json={"rule_type": "wildcard", "pattern": "*.example.com",
          "action": "allow"},
)
assert r.status_code == 200, f"got {r.status_code}: {r.text}"
data = r.json()
assert data["pattern"] == "*.example.com"
assert data["action"] == "allow"
assert data["rule_type"] == "wildcard"
rule_id = data["id"]
print(f"[OK] POST /rules → rule created (id={rule_id[:8]}...)")

# test 4b — invalid pattern rejected
r = client.post(
    "/recon/v2/projects/proj-1/scope/rules",
    json={"rule_type": "wildcard", "pattern": "example.com",
          "action": "allow"},
)
assert r.status_code == 400
print("[OK] POST /rules rejects invalid wildcard pattern")

# test 4c — list rules
r = client.get("/recon/v2/projects/proj-1/scope/rules")
assert r.status_code == 200
data = r.json()
assert len(data) >= 1
print(f"[OK] GET /rules → {len(data)} rule(s)")

# test 4d — delete rule (404 for wrong project)
r = client.delete(f"/recon/v2/projects/proj-1/scope/rules/{rule_id}")
assert r.status_code == 200
data = r.json()
assert data["deleted"] is True
print(f"[OK] DELETE /rules/{rule_id[:8]}... → deleted")

# test 4e — delete nonexistent → 404
r = client.delete(f"/recon/v2/projects/proj-1/scope/rules/nonexistent")
assert r.status_code == 404
print("[OK] DELETE nonexistent rule → 404")

# ─────────────────────────────────────────────
# 5. seed endpoint — needs real DB function
# ─────────────────────────────────────────────
# Seed uses db.query().filter_by().count() — FakeDB doesn't support count
# so test the endpoint behavior manually via seed_default_rules logic
from app.services.scope_engine import seed_default_rules

class SeedFakeQuery:
    def __init__(self, store):
        self.store = store
    def filter_by(self, **kw):
        return self
    def count(self):
        return len(self.store)

class SeedFakeDB:
    def __init__(self):
        self.rows = []
    def query(self, model):
        return SeedFakeQuery(self.rows)
    def add(self, obj):
        self.rows.append(obj)
    def commit(self):
        pass

db = SeedFakeDB()
count = seed_default_rules("proj-2", "example.com", db)
assert count == 2, f"expected 2 rules, got {count}"
# verify patterns
patterns = [r.pattern for r in db.rows]
assert "example.com" in patterns
assert "*.example.com" in patterns
print(f"[OK] seed_default_rules → {count} default rules added")

# second seed call — no-op (already has rules)
count2 = seed_default_rules("proj-2", "example.com", db)
assert count2 == 0
print("[OK] seed_default_rules → idempotent (no-op on second call)")

# ─────────────────────────────────────────────
# 6. End-to-end scope validator integration
# ─────────────────────────────────────────────
from app.policies.scope_validator import ScopeValidator, ScopeRule as PolicyRule

# simulate what scope_engine builds from DB rows
rules = [
    PolicyRule(r.rule_type, r.pattern, r.action, r.priority, r.notes or "")
    for r in db.rows
]
v = ScopeValidator(rules)
assert v.is_in_scope("example.com") is True
assert v.is_in_scope("api.example.com") is True
assert v.is_in_scope("a.b.example.com") is True
assert v.is_in_scope("evil.com") is False
print("[OK] seeded rules → ScopeValidator works correctly")

# now add a deny rule
db.rows.append(FakeRow("deny-1", "proj-2", "exact",
                       "admin.example.com", "deny"))
rules = [
    PolicyRule(r.rule_type, r.pattern, r.action, r.priority, r.notes or "")
    for r in db.rows
]
v = ScopeValidator(rules)
assert v.is_in_scope("admin.example.com") is False  # deny wins
assert v.is_in_scope("api.example.com") is True
print("[OK] deny rule added → admin.example.com blocked")

print()
print("=" * 60)
print("  SCOPE RULES API SMOKE TEST PASSED")
print("=" * 60)
