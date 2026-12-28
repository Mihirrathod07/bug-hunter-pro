# Backend Cross-Module Tests

## PURPOSE
`tests/backend/` holds backend test harnesses that span more than one backend module (for example API → service → repository → Celery task → DB), complementing `backend/tests/` for fast isolated unit and scope suites. It validates that backend components cooperate correctly under realistic configuration.

## WHAT GOES HERE
- `README.md` — this document.
- Planned files in later phases: `test_api_contracts.py`, `test_job_pipeline.py`, `test_finding_to_report.py`, `test_evidence_lifecycle.py`, `test_coverage_updates.py`, and `conftest.py` for DB/worker fixtures.

## CONCEPT/LOGIC
- **Input**: isolated test PostgreSQL schema or transactional fixtures, in-memory/mock Redis broker, synthetic users/workspaces/programs/projects, and local mock HTTP/DNS targets.
- **Process**: create fixtures, call `/api/v1` endpoints or services, execute eager Celery tasks (or a controlled worker), and assert on cross-module state (jobs → findings → evidence → coverage → reports → audit).
- **Output**: pass/fail assertions plus coverage artifacts in `artifacts/test-reports/`.
- **Validations / security rules**: no production `vault/` keys or `.env` values; test secrets generated per run; all outbound target interactions still pass `backend/app/policies/*` (tests verify this, never bypass it); rollback/teardown removes all fixture rows and temporary `storage/`/`reports/` files; no real external targets.

## HOW IT CONNECTS
- Exercises `backend/app/api/*`, `core/*`, `auth/*`, `jobs/*`, `scanners/*`, `findings/*`, `evidence/*`, `reporting/*`, `coverage/*`, and `audit/*`.
- Uses `backend/app/core/database.py` engine with test DSN and `backend/migrations/` for schema setup.
- Complements `backend/tests/{unit,integration,security,scope}/` and `tests/integration/`.

## EXAMPLE FLOW
1. `conftest.py` provisions a migrated test DB, mock Redis, and a local mock target server.
2. Test authenticates as a workspace member and POSTs a scan request to `/api/v1/recon/subdomains`.
3. Eager worker executes the recon scanner with full policy checks and persists discovered assets.
4. Test asserts asset rows in PostgreSQL, coverage tracker update, and audit event emission.
5. Teardown rolls back transactions and deletes temporary artifacts; results go to `artifacts/test-reports/`.
