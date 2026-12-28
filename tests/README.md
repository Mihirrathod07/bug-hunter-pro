# Top-Level Tests

## PURPOSE
The top-level `tests/` folder is a cross-cutting test workspace for BugHunter Pro covering UI behavior, backend behavior, full-stack integration flows, and system-wide security guarantees. It complements module-local `backend/tests/` (which lives beside backend code for fast unit/scope suites) by holding tests that span multiple services or require the assembled environment.

## WHAT GOES HERE
- `frontend/` — frontend test suites (component/unit tests, route guards, form validation, API service mocks).
- `backend/` — backend test harnesses that cross module boundaries (API contract tests, worker + DB flows).
- `integration/` — end-to-end tests combining frontend, FastAPI, PostgreSQL, Redis/Celery, and mock targets.
- `security/` — system-level security tests (RBAC enforcement, auth/MFA flows, secret leakage checks, scope bypass attempts, report/evidence access control).
- `README.md` — this document.

## CONCEPT/LOGIC
- **Input**: fixture data (synthetic programs, users, projects, mock in-scope/out-of-scope HTTP/DNS targets from documentation-reserved ranges), configuration overrides from `config/`, and test secrets injected only in CI/local env (never `vault/` production keys).
- **Process**: tests set up isolated DB/schema or transactional rollbacks, start services or mocks, execute user journeys/API calls, and assert on DB state, responses, emitted audit events, and absence of outbound requests to out-of-scope hosts.
- **Output**: pass/fail reports and coverage artifacts written to `artifacts/test-reports/`, feeding CI quality gates documented in `docs/TESTING_STRATEGY.md`.
- **Validations / security rules**: tests NEVER target real third-party systems; all targets are local mock servers or RFC 5737 reserved ranges; no real secrets or customer data in fixtures; security tests must assert deny-by-default behavior (no scan without authorization proof, exclusion precedence, redirect re-validation, rate limits); test fixtures are excluded from production startup.

## HOW IT CONNECTS
- Exercises `frontend/` and `backend/` end-to-end, including `backend/app/policies/*` (via `backend/tests/scope/` for unit-level rules) and `backend/app/jobs/*`.
- Uses `config/` test profiles and `infra/docker-compose*.yml` for service orchestration.
- `docs/TESTING_STRATEGY.md` defines coverage targets and CI gates; `scripts/run_development.ps1` can start prerequisites.
- Results land in `artifacts/test-reports/` and `logs/`.

## EXAMPLE FLOW
1. CI starts PostgreSQL, Redis, a local mock target server, and the backend from `infra/docker-compose.yml`.
2. `tests/security/` creates an authorized project with `example.com` in scope and `admin.example.com` excluded.
3. `tests/integration/` triggers a web XSS job against the mock target and verifies findings appear via `/api/v1` and in the UI.
4. `tests/security/` attempts a scan against `admin.example.com` and a redirect to it, asserting both are blocked before any outbound request and that an audit event is recorded.
5. Test results and coverage are written to `artifacts/test-reports/`; CI fails the build on any scope violation.
