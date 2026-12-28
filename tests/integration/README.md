# Integration Tests

## PURPOSE
`tests/integration/` verifies end-to-end flows across the whole BugHunter Pro stack (frontend build/API layer, FastAPI, PostgreSQL, Redis/Celery workers, storage, and mock targets). It proves that a complete engagement workflow — from login and scope confirmation through scanning, triage, evidence, and reporting — works together.

## WHAT GOES HERE
- `README.md` — this document.
- Planned files in later phases: `test_engagement_lifecycle.py`, `test_scan_to_finding_to_report.py`, `test_websocket_progress.py`, `test_program_import.py`, `test_workbench_policy_enforcement.py`, plus local mock-target fixtures under `fixtures/`.

## CONCEPT/LOGIC
- **Input**: assembled services from `infra/docker-compose.yml` (or local equivalents started by `scripts/run_development.ps1`), seeded synthetic users/programs/projects, and local mock HTTP/DNS/TLS targets representing in-scope and excluded hosts.
- **Process**: drive the system through real HTTP/WebSocket APIs (and optionally headless browser for UI), wait for Celery jobs to reach terminal states, then assert on database records, stored/redacted evidence, generated reports, and emitted audit events.
- **Output**: integration pass/fail reports and timing diagnostics in `artifacts/test-reports/`.
- **Validations / security rules**: isolated test DB and storage volume; synthetic credentials only; mock targets in RFC 5737 ranges; tests must prove that even manual workbench requests and redirect chains cannot escape scope; no destructive payloads; cleanup after each run.

## HOW IT CONNECTS
- Spans `frontend/` → `backend/app/api/*` → `backend/app/policies/*` → `backend/app/jobs/*` → `backend/app/scanners/*` → `backend/app/findings/*`, `evidence/*`, `coverage/*`, `reporting/*`, `audit/*`.
- Orchestrated using `infra/docker-compose.yml` and documented in `docs/TESTING_STRATEGY.md`.
- Complements `tests/backend/` (backend-only cross-module) and `tests/security/` (adversarial checks).

## EXAMPLE FLOW
1. Harness starts the compose stack with test env vars and seeds an authorized project whose scope includes `lab.example.com`.
2. Test logs in, confirms authorization proof, and triggers a Web VAPT XSS scan via the API (equivalent to `XSSAnalysis.tsx`).
3. Worker runs `scanners/web/xss.py` against the local mock target under `policies/*`; WebSocket emits progress to the client.
4. Test verifies a finding appears in `/api/v1/findings`, evidence is uploaded/redacted, coverage shows the module tested, and a PDF report downloads from `reports/`.
5. Audit log contains login, scope confirmation, scan start/complete, evidence upload, and report export events; stack fixtures are torn down.
