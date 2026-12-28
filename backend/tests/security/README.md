# Security Tests (`backend/tests/security`)

## 1. PURPOSE
This folder contains security-focused tests that verify BugHunter Pro's backend resists common abuse cases and enforces its trust boundaries. These tests go beyond happy-path integration checks: they attempt unauthorized access, privilege escalation, token abuse, data leakage, and unsafe input handling.

For a VAPT platform, the security test suite is a product safety requirement. It must prove that the API cannot be used to access other workspaces' data, bypass RBAC, or trigger unsafe scanner behavior.

## 2. WHAT GOES HERE
| Path | What it will contain |
|---|---|
| `test_authentication.py` (planned) | Missing/invalid/expired JWT rejection, refresh-token misuse, logout/revocation behavior, password reset token rules. |
| `test_rbac_and_idor.py` (planned) | Role-based access checks and object-level authorization (IDOR) across workspaces/projects/findings/evidence/reports. |
| `test_input_validation.py` (planned) | Malformed payloads, oversized inputs, path traversal in file names, injection-shaped strings, unsafe redirects/URLs, content-type mismatches. |
| `test_error_and_secret_handling.py` (planned) | Asserts error responses use safe envelopes and do not leak stack traces, SQL, secrets, or internal paths. |
| `test_audit_security_events.py` (planned) | Verifies security-relevant actions (login failures, permission denials, blocked scan attempts, admin changes) emit audit records when required. |
| `test_upload_safety.py` (planned) | Evidence/import upload restrictions: size/type validation, safe storage naming, hash/metadata recording. |
| `README.md` | This file; security-test scope and conventions. |

(Names are indicative; add files as the corresponding modules mature.)

## 3. CONCEPT/LOGIC
**Input**
- Crafted malicious or malformed requests (bad tokens, wrong workspace IDs, overlong fields, traversal filenames, unauthorized role tokens).
- Fixtures for two isolated workspaces/users to test IDOR boundaries.

**Process**
- Send requests through the real API stack (middleware, auth, permissions, handlers).
- Attempt to read/mutate resources across tenant boundaries or without required role.
- Attempt to trigger scans/imports/uploads with unsafe inputs.
- Inspect HTTP responses, DB side effects, queue side effects, and audit records.

**Output**
- Evidence that security controls fail closed.
- Regression tests for discovered vulnerabilities and abuse paths.

**Validations / security rules**
- Unauthenticated requests return 401; unauthorized requests return 403.
- No cross-workspace/project data access by guessing IDs (IDOR protection).
- Expired/tampered JWTs are rejected; refresh tokens cannot be used as access tokens.
- Role escalation is blocked (Viewer cannot run scans or change settings).
- Error bodies contain only safe `code/message/details/request_id`; no stack traces/secrets.
- Uploads reject disallowed types/sizes and never use attacker-controlled paths.
- Security-sensitive denials are logged/audited without leaking secrets.

## 4. HOW IT CONNECTS
- Exercises `app/main.py` middleware/exception handlers.
- Targets `app/core/security.py`, `app/core/permissions.py`, `app/core/exceptions.py`, and `app/core/middleware.py`.
- Covers route guards in `app/api/routes/*`, especially auth, settings, integrations, evidence, and scan routes.
- Verifies `app/audit/` captures security-relevant events.
- Complements `tests/scope/` (target-safety rules) and `tests/integration/` (normal flows).

## 5. EXAMPLE FLOW
1. Create Workspace A/Project A owned by User A, and Workspace B/User B.
2. Authenticate as User B and attempt `GET /api/v1/projects/{project_a_id}/findings`.
3. Assert the API returns 403/404 (no data leak) and the response contains no Project A data.
4. Attempt `POST /api/v1/projects/{project_a_id}/web-vapt/scans` as User B.
5. Assert the request is denied, no job is enqueued, no scan runs, and an audit/security log records the denied attempt with redacted context.
