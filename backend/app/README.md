# Backend Application Package (`backend/app`)

## 1. PURPOSE
`backend/app` is the root Python package of the BugHunter Pro FastAPI service. It contains the application entrypoint, runtime configuration, API routing, domain modules, ORM models, and cross-cutting infrastructure used to deliver authorized bug-bounty/VAPT workflows.

This package is where the platform's safety model is implemented: scope validation, authorization proof checks, rate limiting, RBAC, and audit logging are treated as first-class concerns that gate scanner execution and sensitive mutations.

## 2. WHAT GOES HERE
| Path | What it will contain |
|---|---|
| `main.py` | FastAPI app factory/instance. Will load settings from `config.py`, register middleware from `core/middleware.py`, attach exception handlers from `core/exceptions.py`, mount `api/router.py` under `/api/v1`, configure CORS, and define startup/shutdown hooks (DB engine init, Redis/Celery health, log setup). |
| `config.py` | Central configuration using Pydantic settings. Will define typed env vars (app name/env/debug, `DATABASE_URL`, `REDIS_URL`, JWT settings, CORS origins, storage paths, rate-limit defaults, scan timeouts) and a cached `get_settings()` accessor. |
| `api/` | HTTP layer: `router.py` aggregates versioned routers; `routes/` holds one module per resource/domain endpoint group. No business logic beyond request/response mapping. |
| `core/` | Cross-cutting infrastructure: DB session/engine, security (JWT/passwords), permissions/RBAC, exceptions, logging, and middleware. Imported by nearly every other module. |
| `models/` | SQLAlchemy ORM models (and base/mixins) representing PostgreSQL tables: users, roles/memberships, workspaces, programs, projects, scope rules, assets, scans/jobs, findings, evidence, reports, audit events, integrations, settings. |
| `auth/` | Authentication domain logic: login, token issuance/refresh, password reset, MFA hooks, session revocation. Used by `api/routes/auth.py`. |
| `users/` | User profile/service logic: CRUD, profile updates, role lookup helpers. Used by `api/routes/users.py`. |
| `workspaces/` | Workspace domain: creation, membership, workspace settings, invitations. Used by `api/routes/workspaces.py`. |
| `programs/` | Bug bounty program management: program metadata, policy text, platform linkage. Used by `api/routes/programs.py`. |
| `projects/` | Project/engagement management: project lifecycle, authorization proof metadata, target summary. Used by `api/routes/projects.py`. |
| `assets/` | Asset inventory: domains, hosts, APIs, endpoints, services; normalization/dedup; asset discovery ingestion. Used by `api/routes/assets.py` and scanners. |
| `scanners/` | Scanner implementations and adapters (`web/`, `api/`, `network/`, `recon/`), plus shared base interfaces/result normalization. Scanners never accept a raw target without a validated scope context. |
| `findings/` | Finding domain: normalization, deduplication, severity/status transitions, evidence linkage, export-ready records. Used by scanner workers and `api/routes/findings.py`. |
| `evidence/` | Evidence storage/indexing: request/response captures, screenshots, logs, hashes/metadata; safe storage paths. Used by `api/routes/evidence.py`. |
| `reporting/` | Report generation (HTML/PDF/DOCX payload assembly), templates, and export packaging. Used by `api/routes/reports.py`. |
| `coverage/` | Coverage matrix computation: which assets/endpoints/tests were attempted, passed, skipped, or blocked by scope/rate limits. Used by `api/routes/coverage.py` and dashboard. |
| `integrations/` | External integrations (Burp import, Nuclei, Nmap, OWASP ZAP, Slack/Jira/webhooks as configured). Credential handling and import/export adapters. |
| `policies/` | Safety/policy enforcement: `scope_validator` (allow/exclude matching), rate limits, authorization proof checks, scan guardrails. Mandatory gate before outbound actions. |
| `jobs/` | Async execution: queue client, job models/helpers, Celery worker tasks, status transitions, retry/backoff policy. |
| `audit/` | Audit event models/helpers/emitters for immutable activity records (actor, action, resource, target, result, timestamp, request ID). |
| `workbench/` | Analyst workbench helpers: notes, payload snippets, repeatable test workflows (non-destructive metadata). |
| `README.md` | This file; package-level orientation. |

## 3. CONCEPT/LOGIC
**Input**
- App startup configuration (env vars) and incoming HTTP/WebSocket-less HTTP requests.
- Domain commands from routes (e.g., "create project", "enqueue web scan", "transition finding").
- Worker task payloads (job id, project id, target, scan profile, requested by).

**Process**
- `main.py` constructs the app; `config.py` provides settings; `core/` supplies DB sessions, auth dependencies, permission guards, logging, and error mapping.
- A route receives a validated Pydantic schema, resolves the current user/workspace context, checks RBAC, delegates to a domain service module, and returns a response schema.
- For active testing: domain service calls `policies/` to validate scope/exclusions/authorization/rate limit, writes an audit event, then enqueues a job via `jobs/queue.py`. The worker re-validates policy, invokes `scanners/`, and persists assets/findings/evidence/coverage.

**Output**
- JSON responses, persisted domain records, audit events, queued jobs, scan results, and report artifacts.

**Validations / security rules**
- Deny-by-default RBAC; workspace/project membership required for resource access.
- No scanner runs without scope + exclusion + rate-limit + authorization-proof checks.
- Pydantic request validation at API boundary; SQLAlchemy constraints at DB boundary.
- Secrets never logged; errors normalized via `core/exceptions.py`.
- All mutations (create/update/delete/enqueue/import/export) emit audit events.

## 4. HOW IT CONNECTS
- **`frontend/`** consumes this package's API via `frontend/src/services/api.ts` (`/api/v1`).
- **`api/router.py`** composes `api/routes/*`; routes depend on `core/`, domain modules, and `models/` schemas.
- **`core/database.py`** provides sessions used by `models/`, repositories/services, and tests.
- **`policies/`** is a mandatory dependency of `scanners/`, `jobs/worker.py`, and scan-launching routes.
- **`jobs/`** connects API-side enqueue requests to worker-side scanner/report execution.
- **`migrations/`** versions the schema defined by `models/`.
- **`infra/docker` & `docker-compose.yml`** run this package with PostgreSQL and Redis.

## 5. EXAMPLE FLOW
1. `main.py` boots, loads `config.py`, and mounts `api/router.py`.
2. A request hits `POST /api/v1/projects/{id}/scope/rules` (route in `api/routes/scope.py`).
3. `core/security.py` authenticates the JWT; `core/permissions.py` verifies the caller can manage scope for the project.
4. The scope domain validates the rule shape (CIDR/domain/URL pattern), stores it via `models/` + DB session, and `audit/` records the change.
5. Later, a scan route uses `policies/scope_validator.py` to evaluate targets against these stored rules before `jobs/queue.py` enqueues any scanner work.
