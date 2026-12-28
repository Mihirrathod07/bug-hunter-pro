# API Layer (`backend/app/api`)

## 1. PURPOSE
`backend/app/api` defines the HTTP interface of the BugHunter Pro backend. It contains the top-level API router and the route modules that expose `/api/v1` endpoints to the React frontend.

This layer is responsible for request/response mapping, dependency wiring (auth, RBAC, DB session), and translating domain outcomes into HTTP status codes. It must not contain scanner logic or direct outbound target interaction; instead it delegates to domain modules and enforces the platform safety gates (scope, rate limit, authorization proof, audit logging) through those dependencies.

## 2. WHAT GOES HERE
| Path | What it will contain |
|---|---|
| `router.py` | The central FastAPI `APIRouter`. Will import routers from `routes/` (auth, users, dashboard, workspaces, programs, projects, scope, assets, recon, web_vapt, api_vapt, network_vapt, findings, evidence, reports, coverage, integrations, settings), set per-router prefixes (e.g., `/auth`, `/projects`) and tags, and expose a single `api_router` mounted by `app/main.py` under `/api/v1`. |
| `routes/` | One module per endpoint group. Each module defines path operations, request/response Pydantic schemas (or imports them), FastAPI dependencies (current user, permissions, DB session), and calls into domain services. See `routes/README.md` for per-file detail. |
| `README.md` | This file; describes API-layer responsibilities and conventions. |

## 3. CONCEPT/LOGIC
**Input**
- HTTP requests from `frontend/src/services/api.ts` (JSON, query params, path params, multipart uploads for evidence/imports).
- Auth context via `Authorization: Bearer <access_token>` header.
- Pagination/filter params (e.g., `page`, `page_size`, `severity`, `status`, `q`).

**Process**
- `router.py` composes all route modules into one versioned router.
- Each route handler:
  1. Parses/validates input with Pydantic schemas.
  2. Resolves identity via `core/security.py` dependency.
  3. Enforces RBAC via `core/permissions.py` dependency (resource-scoped).
  4. Calls the relevant domain service/module (`app/<domain>/...`).
  5. For scan/import actions, ensures policy checks (`policies/`) and audit emission (`audit/`) occur before enqueueing work.
  6. Returns a typed response schema or raises a typed exception.

**Output**
- JSON responses (resource objects, lists with pagination metadata, job IDs, report metadata).
- Consistent error envelope from `core/exceptions.py` handlers.
- HTTP status codes: 200/201/202/204 for success, 401/403/404/409/422/429 for controlled failures.

**Validations / security rules**
- All endpoints (except explicit public auth endpoints) require authenticated user.
- RBAC is enforced per endpoint; workspace/project ownership is verified before returning resources.
- Mutating endpoints emit audit events (actor, action, resource, before/after or summary, request_id).
- Scan-launch endpoints must verify: target in scope, not excluded, authorization proof present/valid, rate limit available; then enqueue via `jobs/queue.py` (no direct scanner execution in request thread).
- Input validation rejects unknown fields where appropriate; file uploads are size/type checked.
- No secrets or internal stack traces in responses.

## 4. HOW IT CONNECTS
- **`app/main.py`** mounts `router.api_router` under `/api/v1`.
- **`app/api/routes/*`** are included by `router.py`.
- **`app/core/security.py`** provides `get_current_user`; **`app/core/permissions.py`** provides permission guards.
- **`app/core/database.py`** provides `get_db` sessions injected into handlers.
- **`app/core/exceptions.py`** defines error types/handlers used across routes.
- **Domain modules** (`app/auth`, `app/users`, `app/projects`, `app/scanners`, `app/findings`, etc.) implement the real logic routes delegate to.
- **`app/policies/scope_validator.py` and `app/policies/rate_limits.py`** are called by scan/scope-sensitive routes before enqueueing jobs.
- **`app/jobs/queue.py`** receives scan/report jobs from routes.
- **`frontend/src/services/api.ts`** is the primary consumer; route paths/shapes must match frontend types.

## 5. EXAMPLE FLOW
1. Frontend calls `POST /api/v1/workspaces/{workspace_id}/projects/{project_id}/web-vapt/scans`.
2. `router.py` has mounted `routes/web_vapt.py` under the appropriate prefix; FastAPI routes the request.
3. The handler validates the body (`target`, `profile`, `options`), authenticates the user (`core/security.py`), checks `scan:run` permission (`core/permissions.py`), and loads project/scope data.
4. The handler calls policy checks (`policies/scope_validator.py`, `policies/rate_limits.py`); on pass it emits an audit event and enqueues a job via `jobs/queue.py`.
5. The handler returns `202` with `{job_id, status, target, submitted_at}`; the frontend polls a job/status endpoint exposed by the same API layer.
