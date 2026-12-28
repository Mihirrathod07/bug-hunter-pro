# Unit Tests (`backend/tests/unit`)

## 1. PURPOSE
This folder contains fast, isolated unit tests for BugHunter Pro backend logic that can be validated without a full HTTP server, real database, or real network. Unit tests provide quick feedback on security-critical pure logic (scope matching, permissions, token handling, normalization) and prevent regressions in core rules.

These tests are especially important for the platform safety invariant: target validation and permission decisions must be deterministic and deny unsafe cases by default.

## 2. WHAT GOES HERE
| Path | What it will contain |
|---|---|
| `test_scope_validator.py` (planned) | Unit tests for `policies/scope_validator.py`: domain/CIDR/URL matching, wildcard rules, exclusion precedence, normalization (scheme/port/trailing slash), IPv4/IPv6 edge cases. |
| `test_rate_limits.py` (planned) | Tests for `policies/rate_limits.py`: window calculations, per-target/workspace limits, burst handling, retry-after values, idempotent job submission behavior. |
| `test_permissions.py` (planned) | Tests for `core/permissions.py`: role-to-permission mapping, deny-by-default, workspace isolation, admin-only actions. |
| `test_security.py` (planned) | Tests for `core/security.py`: password hash/verify, JWT encode/decode, expiry rejection, malformed token rejection, claim validation. |
| `test_finding_normalization.py` (planned) | Tests for `findings/` normalization/dedup: severity mapping, status transitions, fingerprinting, evidence linkage rules. |
| `test_config_and_schemas.py` (planned) | Tests for config parsing/defaults and Pydantic schema validation boundaries. |
| `README.md` | This file; unit-test scope and conventions. |

(Actual test files will be added as modules are implemented; names above indicate expected coverage.)

## 3. CONCEPT/LOGIC
**Input**
- Small, explicit inputs: scope rules, target strings, role/permission pairs, token payloads, finding payloads, rate-limit counters.
- Mocked dependencies (clock, Redis client, DB session) when needed.

**Process**
- Call the function/class under test directly.
- Assert return values and raised typed exceptions (`ScopeViolationError`, `RateLimitExceededError`, `ForbiddenError`, etc.).
- Cover boundary and negative cases (empty rules, malformed targets, expired tokens, unknown roles).

**Output**
- Deterministic pass/fail results.
- Confidence that pure decision logic is safe before integration wiring.

**Validations / security rules**
- Deny-by-default: missing rule, unknown role, or missing claim must fail closed.
- Exclusion rules must override allow rules.
- Out-of-scope targets must never be classified as allowed.
- Expired/invalid JWTs must be rejected.
- Rate-limit exceedance must produce a typed error with no "soft allow".
- No real network, filesystem side effects outside temp fixtures, or external services.

## 4. HOW IT CONNECTS
- Tests target logic in `backend/app/core/` (`security.py`, `permissions.py`, `exceptions.py`), `backend/app/policies/` (`scope_validator.py`, `rate_limits.py`), and domain normalization in `app/findings/`, `app/assets/`, and `app/config.py`.
- Unit tests complement `tests/scope/` (which focuses on scope invariants end-to-end) and `tests/security/` (which focuses on API-level security behavior).
- Failures here should pinpoint logic bugs before `integration/` tests exercise full request/job flows.

## 5. EXAMPLE FLOW
1. Arrange a scope rule set: allow `*.example.com`, deny `admin.example.com`.
2. Call the scope validator with `https://admin.example.com/login`.
3. Assert the result is denied/excluded (or raises `ScopeViolationError`) and includes the matched deny rule reason.
4. Call with `https://app.example.com` and assert it is allowed.
5. Call with `https://evil.com` (no matching allow rule) and assert deny-by-default.
