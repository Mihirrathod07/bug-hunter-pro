# Security Tests

## PURPOSE
`tests/security/` contains adversarial, system-level tests that validate BugHunter Pro's own security posture and ensure its scanning engine cannot be misused outside authorized scope. These tests are the final gate for the guarantees documented in `docs/SECURITY_MODEL.md` and `docs/SCOPE_VALIDATION.md`.

## WHAT GOES HERE
- `README.md` — this document.
- Planned files in later phases: `test_auth_mfa.py`, `test_rbac_boundaries.py`, `test_scope_bypass.py`, `test_redirect_rebinding.py`, `test_rate_limits.py`, `test_evidence_redaction.py`, `test_secret_leakage.py`, `test_audit_integrity.py`, and `test_upload_safety.py`.

## CONCEPT/LOGIC
- **Input**: synthetic accounts with distinct roles, programs with allow/exclude scope and signed authorization artifacts, malicious/edge-case payload requests, and local mock targets (including redirectors and DNS-rebinding simulation).
- **Process**: attempt privilege escalation, cross-workspace data access, token replay/forgery, MFA bypass, unscoped scans, excluded-target scans, redirect-to-excluded-host, excessive request rates, path traversal on evidence uploads, secret leakage in logs/responses/reports, and audit tampering. Each test asserts denial *before* any outbound request to a forbidden target and verifies an audit event was recorded.
- **Output**: security regression pass/fail results in `artifacts/test-reports/`, blocking releases on any failure.
- **Validations / security rules**: tests execute only against local/synthetic infrastructure and RFC 5737 addresses; no real exploits against third parties; test secrets are ephemeral; findings from these tests go to `logs/` (redacted) and `audit/`; severity of any failure is treated as release-blocking.

## HOW IT CONNECTS
- Validates `backend/app/core/security.py`, `permissions.py`, `middleware.py`, `backend/app/auth/*`, `backend/app/policies/*`, `backend/app/evidence/*`, `backend/app/audit/*`, and `backend/app/workbench/request_handler.py`.
- Complements `backend/tests/security/` (unit-level controls) and `backend/tests/scope/` (scope rule unit tests).
- Specifications come from `docs/SECURITY_MODEL.md` and `docs/SCOPE_VALIDATION.md`; runtime policy configuration from `config/`; secret handling from `vault/`.

## EXAMPLE FLOW
1. Test creates an authorized scope allowing `allowed.lab` and excluding `admin.lab`, with a local mock target that redirects `/go` → `http://admin.lab/`.
2. Test requests a manual workbench send and a scanner job targeting `allowed.lab/go`.
3. `policies/redirect_validator.py` rejects the redirect chain before following it; `rate_limits.py` throttles repeated attempts; `audit/logger.py` records the blocked attempt.
4. Test asserts zero outbound requests reached `admin.lab`, HTTP 403/422 was returned, and no finding or asset was created.
5. Results are written to `artifacts/test-reports/`; CI blocks merge on failure.
