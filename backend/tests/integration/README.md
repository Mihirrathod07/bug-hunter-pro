# Integration Tests (`backend/tests/integration`)

## 1. PURPOSE
This folder contains integration tests that verify BugHunter Pro backend modules work together correctly: FastAPI routes, dependencies, domain services, PostgreSQL persistence, migrations, audit logging, and job enqueueing.

Integration tests ensure the platform's end-to-end backend contracts hold: authenticated requests are authorized, validated, persisted, audited, and (for scan/report actions) translated into safe queued jobs rather than direct target interaction.

## 2. WHAT GOES HERE
| Path | What it will contain |
|---|---|
| `test_auth_flow.py` (planned) | Register/login/refresh/logout flows; JWT handling; `/auth/me`; audit events for auth actions. |
| `test_projects_and_scope.py` (planned) | Workspace/project creation, authorization-proof storage, scope rule CRUD, scope-check endpoint behavior. |
| `test_scan_job_flow.py` (planned) | Scan submission endpoints (`recon/web/api/network`) validating scope/rate-limit gates and asserting job enqueue payloads/status transitions with a fake queue/worker. |
| `test_findings_evidence_reports.py` (planned) | Finding CRUD/status transitions, evidence upload/linking, report generation job creation and download metadata. |
| `test_assets_coverage_dashboard.py` (planned) | Asset import/listing, coverage matrix updates, dashboard summary aggregation. |
| `conftest.py` (planned, local or shared) | Integration fixtures: test app, DB setup/teardown, seeded data, authenticated clients per role, fake Redis/Celery queue. |
| `README.md` | This file; integration-test scope and conventions. |

(Names are indicative; files will be added as features land.)

## 3. CONCEPT/LOGIC
**Input**
- HTTP requests via FastAPI `TestClient` (or async client) with real route wiring.
- Seeded DB state (users, workspace memberships, projects, scope rules).
- Fake queue/worker and mocked scanner adapters.

**Process**
- Apply migrations/create schema on a test database.
- Execute realistic API sequences (create workspace → project → scope rule → enqueue scan → record finding).
- Assert HTTP responses, DB state, emitted audit events, and enqueued job payloads.

**Output**
- Verification that module boundaries and contracts work together.
- Regression coverage for request → auth → RBAC → policy → service → DB/queue → response flows.

**Validations / security rules**
- Every protected endpoint rejects unauthenticated/unauthorized requests.
- Scan endpoints must not enqueue jobs when scope/authorization/rate checks fail.
- Mutating endpoints must create audit events with actor/resource/action.
- Responses must match expected schemas (compatible with frontend API client).
- Tests use isolated test DB/Redis and never perform real outbound scans.
- Uploaded evidence/import files are handled via temp storage and cleaned up.

## 4. HOW IT CONNECTS
- Exercises `app/main.py`, `app/api/router.py`, and `app/api/routes/*` end-to-end.
- Uses `app/core/database.py` sessions and `app/models/` persistence.
- Verifies `app/policies/` gates are invoked by scan routes.
- Verifies `app/jobs/queue.py` enqueue behavior (worker/scanners mocked).
- Verifies `app/audit/` events are written for mutations.
- Complements `unit/` (logic), `security/` (abuse cases), and `scope/` (scope invariants).

## 5. EXAMPLE FLOW
1. Seed a workspace, an Admin user, and a project with valid authorization proof and allow rule `api.example.com`.
2. Call `POST /api/v1/projects/{id}/api-vapt/scans` as an authorized Tester with `{base_url:"https://api.example.com", profile:"safe"}`.
3. Assert `202` response with `job_id`; confirm a job record/payload was enqueued containing project, target, profile, and requester.
4. Simulate worker completion (mock) that creates a finding and evidence record.
5. Call `GET /api/v1/projects/{id}/findings` and `GET /api/v1/projects/{id}/coverage` to assert the persisted results and audit trail are visible through the API.
