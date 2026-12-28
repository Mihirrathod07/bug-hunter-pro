# Backend (FastAPI Service)

## 1. PURPOSE
This folder is the Python/FastAPI backend for **BugHunter Pro**, a professional bug bounty and VAPT (Vulnerability Assessment & Penetration Testing) platform. It exposes the `/api/v1` HTTP API consumed by the React frontend and hosts the core business logic for workspaces, programs, projects, scoped assets, scanning jobs, findings, evidence, reporting, coverage tracking, integrations, and settings.

The backend enforces the platform's non-negotiable safety rule: **every outbound target interaction is allowed only when it is in scope, not excluded, within rate limits, and backed by recorded authorization/proof**. All mutating actions are audit-logged. Scanners run as asynchronous jobs (Redis/Celery) and produce normalized finding records rather than calling targets directly from request handlers.

## 2. WHAT GOES HERE
| Path | What it will contain |
|---|---|
| `app/` | The FastAPI application package: entrypoint (`main.py`), config (`config.py`), API layer, domain modules (auth, users, workspaces, programs, projects, assets, scanners, findings, evidence, reporting, coverage, integrations, audit, policies, jobs), ORM models, and shared core utilities. |
| `migrations/` | Alembic migration environment and versioned migration scripts that evolve the PostgreSQL schema in lockstep with `app/models/`. |
| `tests/` | Pytest test suites split by intent: `unit/` (pure logic), `integration/` (API+DB+jobs), `security/` (auth/RBAC/abuse cases), and `scope/` (scope/exclusion/rate-limit enforcement). |
| `.env.example` | Documented environment-variable template (no secrets). Will list keys such as `APP_ENV`, `DATABASE_URL`, `REDIS_URL`, `JWT_SECRET`, `JWT_ACCESS_TTL_MIN`, `JWT_REFRESH_TTL_DAYS`, `CORS_ORIGINS`, `CELERY_BROKER_URL`, `CELERY_RESULT_BACKEND`, `STORAGE_PATH`, `LOG_LEVEL`. |
| `pyproject.toml` | Python project metadata and tool configuration (ruff/black/isort/mypy/pytest settings), package name, and build-system definition. |
| `requirements.txt` | Pinned runtime/dev dependencies (FastAPI, Uvicorn, SQLAlchemy, Alembic, psycopg, Pydantic, python-jose/passlib, redis, celery, httpx, pytest, etc.). |
| `README.md` | This file; orientation for the backend package. |

## 3. CONCEPT/LOGIC
**Input**
- HTTP requests from `frontend/src/services/api.ts` to `/api/v1/*` (JSON bodies, JWT bearer tokens, query params for filters/pagination).
- Environment configuration loaded at startup (DB/Redis URLs, JWT secrets, CORS, storage paths).
- Background job payloads consumed by Celery workers (scan requests, report generation).

**Process**
- `app/main.py` creates the FastAPI app, loads `app/config.py`, registers middleware (CORS, request ID, logging, error normalization), mounts `app/api/router.py`, and wires startup/shutdown hooks (DB engine, Redis, job client).
- Requests flow: middleware → auth/JWT validation (`core/security.py`) → RBAC permission check (`core/permissions.py`) → route handler (`app/api/routes/*`) → domain service (`app/<module>/`) → repository/model/DB (`core/database.py`, `app/models/`) → response schema.
- For scan/report actions: route validates scope & rate limits (`policies/`) → records audit event (`audit/`) → enqueues job (`jobs/queue.py`) → worker executes (`jobs/worker.py`) → scanner/reporting module runs → findings/evidence persisted.

**Output**
- Versioned JSON API responses and error envelopes.
- Persisted rows in PostgreSQL (users, workspaces, programs, projects, scope rules, assets, jobs, findings, evidence, reports, audit events).
- Enqueued/updated background jobs and generated report artifacts.

**Validations / security rules**
- JWT access/refresh token validation; password hashing; optional MFA hooks; account/workspace membership checks.
- RBAC enforced per route (e.g., Viewer read-only, Tester can run scans, Admin manages workspace/settings). Deny by default.
- Scope enforcement is mandatory before any scanner or outbound request: target must match an allow rule, must not match an exclusion, project must carry valid authorization proof metadata.
- Rate limiting per workspace/project/target; idempotency for job submission; safe error handling (no stack traces/secrets to clients).
- Every mutating action emits an audit event (who, what, when, target, outcome).

## 4. HOW IT CONNECTS
- **Frontend (`frontend/src/services/api.ts`)** → calls this backend at `/api/v1`. Response shapes must stay compatible with `frontend/src/types/` and page expectations.
- **`app/api/router.py`** mounts all `app/api/routes/*` modules under `/api/v1`.
- **`app/core/*`** is imported everywhere: `database.py` by models/repos/services, `security.py` by auth dependencies, `permissions.py` by routes, `exceptions.py`/`middleware.py` by `main.py`.
- **`app/policies/*`** is invoked by scanner/report routes and by `jobs/worker.py` before any outbound action.
- **`app/jobs/*`** bridges API requests to `app/scanners/*` and `app/reporting/*` via Redis/Celery.
- **`app/audit/*`** is called by routes/services on mutations and by workers on job state changes.
- **Docker/infra**: `docker-compose.yml` and `infra/docker/backend.Dockerfile` build/run this service alongside `postgres` and `redis` services.

## 5. EXAMPLE FLOW
1. A Tester submits `POST /api/v1/projects/{project_id}/web-vapt/scans` with a target URL and scan profile.
2. `main.py` middleware attaches a request ID and parses the JWT via `core/security.py`; `core/permissions.py` confirms the user has `scan:run` in the workspace.
3. The `routes/web_vapt.py` handler loads the project/scope via domain services and calls `policies/scope_validator.py` and `policies/rate_limits.py`; if the target is out of scope, excluded, or over limit, a typed error from `core/exceptions.py` is returned (403/422/429).
4. On success the route records an audit event (`audit/`), enqueues a scan job (`jobs/queue.py`) with a normalized payload, and returns `202 Accepted` with a `job_id`.
5. `jobs/worker.py` picks up the job, re-checks scope/rate limit, runs the appropriate `scanners/web/*` scanner, normalizes output into `findings/` records, stores evidence via `evidence/`, updates job status, and emits audit/job events; the frontend polls job/status endpoints for progress.
