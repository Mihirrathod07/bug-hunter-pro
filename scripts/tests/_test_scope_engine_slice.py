"""Smoke test — scope engine slice. No network required."""
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "backend"))

# ─────────────────────────────────────────────
# 1. ScopeValidator — exact match
# ─────────────────────────────────────────────
from app.policies.scope_validator import ScopeValidator, ScopeRule

v = ScopeValidator([ScopeRule("exact", "example.com", "allow")])
assert v.is_in_scope("example.com") is True
assert v.is_in_scope("api.example.com") is False
assert v.is_in_scope("evil.com") is False
print("[OK] exact match — only root domain allowed")

# ─────────────────────────────────────────────
# 2. ScopeValidator — wildcard
# ─────────────────────────────────────────────
v = ScopeValidator([ScopeRule("wildcard", "*.example.com", "allow")])
assert v.is_in_scope("api.example.com") is True
assert v.is_in_scope("a.b.example.com") is True
assert v.is_in_scope("example.com") is False  # root NOT matched by wildcard
assert v.is_in_scope("evil.com") is False
print("[OK] wildcard — subdomains only, root rejected")

# ─────────────────────────────────────────────
# 3. Deny overrides allow
# ─────────────────────────────────────────────
v = ScopeValidator([
    ScopeRule("wildcard", "*.example.com", "allow"),
    ScopeRule("exact", "admin.example.com", "deny"),
])
assert v.is_in_scope("api.example.com") is True
assert v.is_in_scope("admin.example.com") is False  # deny wins
print("[OK] deny overrides allow — admin.example.com rejected")

# ─────────────────────────────────────────────
# 4. CIDR matching
# ─────────────────────────────────────────────
v = ScopeValidator([ScopeRule("cidr", "10.0.0.0/8", "allow")])
assert v.is_in_scope("10.5.5.5") is True
assert v.is_in_scope("192.168.1.1") is False  # outside range
assert v.is_in_scope("api.example.com") is False  # not an IP
print("[OK] CIDR — only 10.0.0.0/8 allowed")

# ─────────────────────────────────────────────
# 5. Default deny
# ─────────────────────────────────────────────
v = ScopeValidator([])
assert v.is_in_scope("example.com") is False
assert v.is_in_scope("anything.com") is False
print("[OK] default deny — empty rules → reject everything")

# ─────────────────────────────────────────────
# 6. from_domain helper
# ─────────────────────────────────────────────
v = ScopeValidator.from_domain("example.com")
assert v.is_in_scope("example.com") is True
assert v.is_in_scope("api.example.com") is True
assert v.is_in_scope("a.b.example.com") is True
assert v.is_in_scope("evil.com") is False
print("[OK] from_domain — domain + all subdomains allowed")

# ─────────────────────────────────────────────
# 7. Invalid regex doesn't crash
# ─────────────────────────────────────────────
v = ScopeValidator([ScopeRule("regex", "[unclosed", "allow")])
assert v.is_in_scope("example.com") is False  # invalid → no match, default deny
print("[OK] invalid regex handled gracefully")

# ─────────────────────────────────────────────
# 8. Target resolver — IP blocking
# ─────────────────────────────────────────────
from app.policies.target_resolver import is_blocked_ip

blocked_ips = [
    "127.0.0.1",       # loopback
    "10.0.0.1",        # RFC1918
    "172.16.0.1",      # RFC1918
    "192.168.1.1",     # RFC1918
    "169.254.169.254", # AWS metadata
    "::1",             # IPv6 loopback
    "fe80::1",         # IPv6 link-local
]
for ip in blocked_ips:
    assert is_blocked_ip(ip) is not None, f"{ip} should be blocked"

allowed_ips = ["8.8.8.8", "1.1.1.1", "203.0.114.5"]
for ip in allowed_ips:
    assert is_blocked_ip(ip) is None, f"{ip} should be allowed"
print(f"[OK] IP guard — {len(blocked_ips)} blocked, {len(allowed_ips)} allowed")

# ─────────────────────────────────────────────
# 9. Redirect validator
# ─────────────────────────────────────────────
from app.policies.redirect_validator import validate_redirect_chain

v = ScopeValidator.from_domain("example.com")
ok, reason = validate_redirect_chain([
    "https://a.example.com/start",
    "https://b.example.com/next",
    "https://example.com/end",
], v)
assert ok is True
print(f"[OK] redirect — all hops in scope: {reason}")

ok, reason = validate_redirect_chain([
    "https://a.example.com/start",
    "https://evil.com/landing",
], v)
assert ok is False
assert "out of scope" in reason
print(f"[OK] redirect — out-of-scope hop rejected: {reason}")

# ─────────────────────────────────────────────
# 10. Exclusion checker
# ─────────────────────────────────────────────
from app.policies.exclusion_checker import ExclusionChecker

rules = [
    ScopeRule("wildcard", "*.example.com", "allow"),
    ScopeRule("exact", "admin.example.com", "deny"),
    ScopeRule("cidr", "10.0.0.0/8", "deny"),
]
checker = ExclusionChecker(rules)
assert checker.is_excluded("admin.example.com") is True
assert checker.is_excluded("10.5.5.5") is True
assert checker.is_excluded("api.example.com") is False
print("[OK] exclusion checker — deny rules only")

# ─────────────────────────────────────────────
# 11. Authorization check
# ─────────────────────────────────────────────
from app.policies.authorization import check_authorization, assert_authorized, AuthorizationError

class FakeProject:
    def __init__(self, ref="", note=""):
        self.authorization_proof_ref = ref
        self.authorization_proof_note = note

ok, reason = check_authorization(FakeProject("h1://scope-url", "approved"))
assert ok is True
print(f"[OK] authorization — proof accepted: {reason[:50]}")

ok, reason = check_authorization(FakeProject("", ""))
assert ok is False
assert "empty" in reason
print(f"[OK] authorization — empty proof rejected")

try:
    assert_authorized(FakeProject("", ""))
    assert False, "should have raised"
except AuthorizationError as e:
    print(f"[OK] authorization — assert_authorized raised: {e}")

# ─────────────────────────────────────────────
# 12. DB-backed scope_engine — mock DB
# ─────────────────────────────────────────────
from app.services.scope_engine import build_scope_validator

class MockQuery:
    def __init__(self, rows): self.rows = rows
    def filter_by(self, **kw):
        return self
    def all(self): return self.rows

class MockDB:
    def __init__(self, rules):
        self.rules = rules
    def query(self, model):
        return MockQuery(self.rules)

class FakeRule:
    def __init__(self, rt, pat, act, prio=100, notes=""):
        self.rule_type = rt
        self.pattern = pat
        self.action = act
        self.priority = prio
        self.notes = notes

# DB has rules → use them
db = MockDB([
    FakeRule("wildcard", "*.example.com", "allow"),
    FakeRule("exact", "admin.example.com", "deny"),
])
v = build_scope_validator("proj-1", db, default_domain="example.com")
assert v.is_in_scope("api.example.com") is True
assert v.is_in_scope("admin.example.com") is False
print("[OK] DB rules loaded — deny rule active")

# DB empty → fallback to default_domain
db_empty = MockDB([])
v = build_scope_validator("proj-2", db_empty, default_domain="example.com")
assert v.is_in_scope("example.com") is True
assert v.is_in_scope("api.example.com") is True
assert v.is_in_scope("evil.com") is False
print("[OK] DB empty → fallback to domain + subdomains")

# ─────────────────────────────────────────────
# 13. scope_check_function (callable)
# ─────────────────────────────────────────────
from app.services.scope_engine import scope_check_function

db = MockDB([FakeRule("wildcard", "*.example.com", "allow")])
check = scope_check_function("proj-3", db, default_domain=None, check_ips=False)
assert check("api.example.com") is True
assert check("example.com") is False  # wildcard doesn't match root
assert check("evil.com") is False
assert check("") is False
print("[OK] scope_check_function — callable works")

# ─────────────────────────────────────────────
# 14. ScopeRule ORM model defined
# ─────────────────────────────────────────────
from app.models.scope_rule import ScopeRule as ScopeRuleORM
assert ScopeRuleORM.__tablename__ == "scope_rules"
print(f"[OK] ScopeRule ORM — table={ScopeRuleORM.__tablename__}")

print()
print("=" * 60)
print("  SCOPE ENGINE SMOKE TEST PASSED")
print("=" * 60)
