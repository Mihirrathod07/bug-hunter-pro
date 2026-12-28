# Backend Tests (`backend/tests`)

## 1. PURPOSE
This folder contains the automated test suites for the BugHunter Pro backend. Tests protect the platform's core safety and correctness guarantees: authentication, RBAC, scope enforcement, rate limiting, audit logging, job orchestration, and finding/report workflows.

Because BugHunter Pro is an offensive-security tool, tests must prove not only that features work, but that unsafe actions are blocked (out-of-scope targets, missing authorization proof, unauthorized access, rate-limit bypass attempts).

## 2. WHAT GOES HERE
| Path | What it will contain |
|---|---|
| `unit/` | Fast, isolated tests for pure logic: scope matching, permission evaluation, token helpers, schema validation, finding normalization/dedup, rate-limit calculations. No real network calls; DB/external services mocked or in-memory. |
| `integration/` | API+DB+job-flow tests using FastAPI test client and a test PostgreSQL/Redis (or realistic fixtures). Verifies routes, persistence, migrations, job enqueueing, and end-to-end module wiring. |
| `security/` | Security-focused tests: auth bypass attempts, RBAC enforcement, IDOR/workspace isolation, token expiry/refresh abuse, input validation, error leakage, upload safety, audit-event presence. |
| `scope/` | Dedicated tests for the platform's first-class rule: scope allow/deny matching, exclusions, authorization-proof gating, rate-limit gating, and "no outbound action when unsafe" invariants. |
| `conftest.py` (planned) | Shared pytest fixtures: app factory, test client, DB session/transaction rollback, seeded users/workspaces/projects, JWT helpers, fake queue/worker, and scope-rule fixtures. |
| `README.md` | This file; test-suite orientation and conventions. |

## 3. CONCEPT/LOGIC
**Input**
- Test cases (inputs, fixtures, expected outcomes).
- Application code under `backend/app/`.
- Test configuration (test DB URL, Redis URL, JWT secret, ephemeral storage path).

**Process**
- Pytest discovers tests by folder. Fixtures create an isolated app/database state per test (or per module where safe).
- Unit tests call functions/classes directly. Integration tests call `/api/v1` endpoints via FastAPI's test client.
- Security/scope tests intentionally attempt disallowed actions and assert they are rejected with correct status codes and no side effects (no job enqueued, no scan executed, no data leaked).

**Output**
- Pass/fail signals for CI and local development.
- Regression protection for safety-critical behavior (scope/RBAC/audit).

**Validations / security rules**
- Tests must assert **no side effects** on denied actions (e.g., no DB row created, no queue enqueue, no audit false-positive/missing event as appropriate).
- Use ephemeral/test-only secrets and databases; never point tests at production.
- Mock outbound network/scanner calls; real target scanning is forbidden in tests.
- Verify error envelopes do not leak stack traces, SQL, or secrets.
- Include positive and negative cases for every permissioned endpoint.

## 4. HOW IT CONNECTS
- **`backend/app/main.py`** is the app under test for integration/security suites.
- **`backend/app/core/*`** fixtures override DB/session/auth dependencies.
- **`backend/app/api/routes/*`** are exercised by integration/security tests.
- **`backend/app/policies/*`** are exercised heavily by `scope/` and `unit/`.
- **`backend/app/jobs/*`** enqueue/worker behavior is verified with fake queues or Celery eager/test modes.
- **`backend/migrations/`** should be applied to the test DB in integration CI.
- **Frontend contract**: integration tests help keep `/api/v1` responses compatible with `frontend/src/services/api.ts`.

## 5. EXAMPLE FLOW
1. A fixture creates a workspace, a project with an allow rule (`example.com`) and a deny rule (`admin.example.com`), and a Tester user JWT.
2. An integration test calls `POST /api/v1/projects/{id}/web-vapt/scans` for `https://admin.example.com`.
3. The API authenticates the user, passes RBAC, but `policies/scope_validator.py` marks the target excluded.
4. The test asserts a `403/422` (per exception contract), verifies no job was enqueued, and confirms an audit event records the blocked attempt (if policy requires).
5. A second test submits `https://app.example.com` and asserts `202` with a `job_id`, plus an enqueued job payload containing the validated target.
