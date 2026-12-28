# BugHunter Pro — System Architecture

## 1. Architectural Overview

BugHunter Pro is a **layered, asynchronous, authorization-first platform** for managing authorized bug bounty and VAPT engagements. The browser never contacts target systems directly: it submits intent to a FastAPI backend, which enforces authentication, RBAC, authorization proof, scope, exclusions, and rate limits before enqueuing work. Celery workers execute scanners and integrations behind the same policy gate, persist normalized assets/findings/evidence, update coverage, emit audit events, and stream progress back to the UI.

Design principles:
1. **Frontend is untrusted** — all security decisions occur in `backend/app/policies/*` and `backend/app/core/*`.
2. **Deny-by-default outbound traffic** — every outbound request passes the policy pipeline (`docs/SCOPE_VALIDATION.md`).
3. **Asynchronous by design** — scans and report generation run in Redis/Celery workers, never blocking HTTP requests.
4. **Domain-modular backend** — feature modules own their services, models, schemas, and repositories; `api/routes/*` stay thin.
5. **Audit and evidence integrity** — sensitive actions are append-only logged; evidence is redacted, encrypted, and hashed.

---

## 2. High-Level Component Diagram

```
                         ┌──────────────────────────────────────────┐
                         │   Researcher / Team Lead / Admin Browser │
                         │  React + TypeScript + Vite + TailwindCSS │
                         │  frontend/src/{app,components,features}  │
                         └──────────────┬───────────────▲───────────┘
                        HTTPS /api/v1  │               │ JSON + WebSocket
                                       ▼               │ progress/events
            ┌──────────────────────────────────────────┴────────────┐
            │  FastAPI Backend (backend/app/main.py, api/router.py) │
            │  ┌─────────────────────────────────────────────────┐  │
            │  │ core/middleware · security · permissions        │  │
            │  │ API routes /api/v1/* (thin validation layer)    │  │
            │  └───────────────────────┬─────────────────────────┘  │
            │                          ▼                            │
            │  ┌─────────────────────────────────────────────────┐  │
            │  │ Domain services: auth, users, workspaces,      │  │
            │  │ programs, projects, assets, findings, evidence, │  │
            │  │ coverage, reporting, audit, workbench           │  │
            │  └──────────────┬───────────────────┬──────────────┘  │
            │                 ▼                   ▼                 │
            │  ┌──────────────────────┐  ┌──────────────────────┐  │
            │  │ policies/*           │  │ jobs/queue.py        │  │
            │  │ (MANDATORY PREFLIGHT)│  │ (publish tasks)      │  │
            │  └──────────────────────┘  └──────────┬───────────┘  │
            └───────────┬────────────────────────────┼──────────────┘
                        │ SQLAlchemy                │ Celery task
                        ▼                            ▼
        ┌───────────────────────────┐   ┌────────────────────────────┐
        │ PostgreSQL                │   │ Redis (broker + rate limit │
        │ models/*, migrations/*    │   │ counters, job state cache) │
        └───────────────────────────┘   └─────────────┬──────────────┘
                                                      │ consume
                                                      ▼
                    ┌──────────────────────────────────────────────────┐
                    │ Celery Worker (backend/app/jobs/worker.py)       │
                    │  ┌────────────────────────────────────────────┐  │
                    │  │ scanners/common/{base_scanner,job_manager, │  │
                    │  │   result_parser,safety_checks}             │  │
                    │  │  └─> policies/* preflight on EVERY request │  │
                    │  ├────────────┬────────────┬──────────────────┤  │
                    │  │ recon/*    │ web/*      │ api/*  network/* │  │
                    │  └─────┬──────┴─────┬──────┴──────┬───────────┘  │
                    │        ▼            ▼             ▼              │
                    │  integrations/{nmap,nuclei,burp,zap}             │
                    │  payloads/* · config/* · vault/* (secrets)        │
                    └──────────────┬──────────────┬─────────────────────┘
                                   │ results      │ artifacts/logs
                                   ▼              ▼
                    ┌──────────────────────┐  ┌──────────────────────────┐
                    │ DB: assets, findings │  │ storage/ (encrypted      │
                    │ evidence meta,       │  │ evidence), artifacts/    │
                    │ coverage, audit      │  │ (raw output), logs/      │
                    └──────────┬───────────┘  └────────────┬─────────────┘
                               ▼                           ▼
                    ┌──────────────────────┐  ┌──────────────────────────┐
                    │ reporting/* → reports/│  │ audit/ append-only log   │
                    └──────────────────────┘  └──────────────────────────┘
                                   │
                                   ▼
                     Authorized in-scope targets only
              (zero traffic without policy approval + rate-limit token)
```

---

## 3. Component Responsibilities

### 3.1 Frontend (`frontend/`)
- **App shell** (`src/app/*`): `main.tsx` mounts `providers.tsx` → `App.tsx` → `routes.tsx`; guards routes by auth/RBAC state.
- **Shared UI** (`src/components/{common,layout,charts}/*`): buttons, inputs, modals, loaders, data tables, `MainLayout` with `Sidebar`/`Header`/`Footer`, and `ConsolePanel` for live WebSocket scan output.
- **Feature modules** (`src/features/*`): auth, dashboard, users, workspaces, programs, projects, scope, assets, recon, web-vapt, api-vapt, network-vapt, workbench, findings, evidence, reports, coverage, learning-lab, integrations, audit, settings.
- **Clients/state** (`src/services/*`, `context/*`, `store/*`, `hooks/*`, `types/*`, `utils/*`): `api.ts` attaches JWT and handles refresh/errors; `websocket.service.ts` subscribes to job progress; typed contracts mirror backend Pydantic schemas.
- **Boundary rule:** no scanner payload execution, no direct target requests, no secrets in bundle. UI scope confirmation is UX only.

### 3.2 Backend API (`backend/app/`)
- **Entrypoint/config** (`main.py`, `config.py`): FastAPI app, lifespan startup (DB check, config validation, vault key load), `/api/v1` router mounting, CORS/security headers, health/readiness.
- **Core** (`core/*`): `database.py` engine/sessions, `security.py` crypto/JWT helpers, `permissions.py` RBAC and workspace scoping, `exceptions.py` safe error envelopes, `logging.py` redaction filters, `middleware.py` correlation IDs and request logging.
- **API layer** (`api/router.py`, `api/routes/*`): 18 thin route modules validating Pydantic schemas, checking auth/RBAC, calling `policies/*` before enqueueing or sending, delegating to domain services, emitting audit events.
- **Domain services**: `auth/*`, `users/*`, `workspaces/*`, `programs/*`, `projects/*`, `assets/*`, `workbench/*`, `findings/*`, `evidence/*`, `coverage/*`, `reporting/*`, `audit/*`, `models/*`.

### 3.3 Policy Engine (`backend/app/policies/`)
The single choke point for all outbound interactions: `target_resolver.py`, `scope_validator.py`, `exclusion_checker.py`, `authorization.py`, `rate_limits.py`, `redirect_validator.py` plus `scanners/common/safety_checks.py`. See `docs/SCOPE_VALIDATION.md` for exact decision order and denial codes.

### 3.4 Job System and Scanners (`backend/app/jobs/`, `scanners/`)
- `jobs/queue.py` publishes Celery tasks to Redis with queue routing (`recon`, `web`, `api`, `network`, `reports`); `worker.py` executes them with timeouts, heartbeat, cancellation, and retry/backoff; `scheduler.py` handles recurring/expiry tasks; `job_status.py` tracks state transitions.
- `scanners/common/base_scanner.py` defines the lifecycle (validate → preflight → probe → normalize → report); `job_manager.py` manages progress/cancellation; `result_parser.py` turns raw tool output into normalized candidates; `safety_checks.py` enforces budgets and destructive-check gates.
- `scanners/{recon,web,api,network}/*` implement specific checks; `payloads/*` supplies safety-tagged payload data; `config/*` supplies profiles and ceilings.

### 3.5 Data, Storage, Secrets, Outputs
- **PostgreSQL + Alembic** (`backend/app/models/*`, `backend/migrations/`, `database/DATABASE_DESIGN.md`): source of truth for users, workspaces, programs/scope, projects/authorization proofs, assets, scan jobs, findings, evidence metadata, coverage state, integrations config, and append-only audit rows.
- **Redis**: Celery broker/result backend, rate-limit token buckets, concurrency counters, job status cache.
- **`storage/`**: encrypted evidence and upload files under server-generated UUID paths; `vault/`: signing/encryption keys, DB credentials, integration secrets, signed authorization documents (never committed).
- **`artifacts/`**: intermediate raw scanner/tool output for parsing and debugging (sensitive, retention-bounded).
- **`reports/`**: generated PDF/HTML deliverables (validated findings + redacted evidence + disclaimers).
- **`logs/`**: redacted, rotated operational logs with correlation IDs (distinct from DB audit trail).

---

## 4. Key Interaction Flows

### 4.1 Authentication & API Request Flow
1. Browser posts credentials to `POST /api/v1/auth/login`; `auth/service.py` verifies Argon2id hash and TOTP (if enabled), `auth/tokens.py` signs short-lived access + rotating refresh JWT using `vault/` key.
2. `frontend/src/services/api.ts` attaches `Authorization: Bearer <access_token>`; on 401 it attempts refresh via `auth.service.ts` and retries once.
3. `core/middleware.py` assigns `request_id`, validates JWT via `core/security.py`, and loads user/workspace context; `core/permissions.py` enforces role + workspace membership on every route.
4. Route validates request schema, calls service, writes audit event on mutations, returns typed JSON; errors are normalized by `core/exceptions.py` with no secret leakage.

### 4.2 Scan Job Execution Flow (Authoritative Security Path)
1. User selects an authorized project/target in a feature page (e.g., `frontend/src/features/web-vapt/XSSAnalysis.tsx`) and confirms scope; UI POSTs to `backend/app/api/routes/web_vapt.py`.
2. Route runs `core/permissions.py` then `policies/{target_resolver,scope_validator,exclusion_checker,authorization,rate_limits}.py`; on any denial → `403`/`422` + `audit/` event, **no job created**.
3. On approval: `models/scan_job.py` row (`QUEUED`) + `jobs/queue.py` publishes task; `audit/logger.py` records `SCAN_STARTED`.
4. `jobs/worker.py` refreshes scope/authorization snapshot and initializes `scanners/common/base_scanner.py` + the target scanner.
5. For **every outbound request**: full policy preflight (including `redirect_validator.py` per hop and IP pinning) → `rate_limits.py` token → `safety_checks.py` budget/destructive check → send probe via client or `integrations/*`.
6. Raw output goes to `artifacts/`; `result_parser.py` normalizes candidates; `findings/{duplicate_detection,severity,validation}.py` prepare candidate records; `evidence/{redaction,storage,integrity}.py` store redacted encrypted proof; `coverage/tracker.py` records `TESTED` / `INCONCLUSIVE` / `NOT_APPLICABLE`.
7. `jobs/job_status.py` publishes progress → WebSocket → `frontend/src/services/websocket.service.ts` → `ConsolePanel.tsx` and feature view; `audit/` records `SCAN_COMPLETED`.

### 4.3 Manual Workbench Flow
`RequestEditor.tsx` → `api/routes/*` → `workbench/request_handler.py` → **identical `policies/*` preflight** → outbound request → `response_handler.py` (redaction) → `ResponseViewer.tsx`; `notes.py` stores research notes; optional "create finding" calls `findings/service.py`. No browser-to-target traffic.

### 4.4 Findings → Evidence → Report Flow
Candidate findings from `scanners/*` or `workbench/*` → `findings/validation.py` (manual triage to `VALIDATED`) → `evidence/redaction.py` + encrypted `storage/` + SHA-256 metadata → `reporting/report_generator.py` pulls only validated findings, redacted evidence, coverage state, and program scope → templates in `reporting/templates/` → PDF/HTML written to `reports/` → RBAC-gated download → `audit/` export event.

---

## 5. Data Model Overview (Logical)

| Entity | Key Fields / Relations | Owning Files |
|---|---|---|
| `User` | id, email, password_hash, mfa_secret_enc, status, roles | `models/user.py`, `users/models.py`, `auth/models.py` |
| `Workspace` | id, name, owner_id, settings; membership (user_id, role) | `models/workspace.py`, `workspaces/models.py` |
| `Program` | id, workspace_id, platform, policy_ref, inclusions/exclusions, rate_limits, test_window | `models/program.py`, `programs/models.py` |
| `Project` | id, workspace_id, program_id, status, authorization_proof_ref, valid_from/to | `models/project.py`, `projects/models.py` |
| `Asset` | id, project_id, type, value, resolved_ips, source, first_seen, last_seen, tags | `models/asset.py`, `assets/inventory.py` |
| `ScanJob` | id, project_id, module, target, status, profile, progress, request_id, timestamps | `models/scan_job.py`, `jobs/job_status.py` |
| `Finding` | id, project_id, asset_id, title, category, severity, cvss, cwe, status, fingerprint, payload, confidence | `models/finding.py`, `findings/service.py` |
| `Evidence` | id, finding_id, type, storage_path, sha256, redacted, size, uploaded_by | `models/evidence.py`, `evidence/storage.py` |
| `CoverageEntry` | project_id, target, module, check, state, reason, updated_at | `coverage/tracker.py` |
| `AuditEvent` | id, request_id, job_id, actor_id, workspace_id, action, target, decision, metadata, timestamp (append-only) | `audit/events.py`, `audit/logger.py` |

Full column definitions, constraints, indexes, and retention live in `database/DATABASE_DESIGN.md` and `docs/DATABASE_DESIGN.md`.

---

## 6. Deployment Architecture (`infra/`)

- `Dockerfile.frontend`: multi-stage Vite build served by a static web server with SPA fallback and security headers; proxies `/api/v1` to backend over internal network.
- `Dockerfile.backend`: Python image running Uvicorn/Gunicorn for API, with command override for `jobs/worker.py` and `jobs/scheduler.py`; non-root user; no secrets baked in.
- `docker-compose.yml`: PostgreSQL (named volume), Redis, backend, frontend, worker, scheduler; healthchecks and dependency ordering; mounts `storage/`, `reports/`, `logs/`, and read-only `vault/` secrets.
- `docker-compose.worker-broker.yml`: overlay scaling dedicated workers per queue (`recon`, `web`, `api`, `network`, `reports`), broker tuning, resource limits to bound scan impact.
- Production hardening: TLS termination, network egress policy restricting worker traffic to authorized target ranges, managed secret store/backups, log shipping, and restricted admin access.

---

## 7. Security Boundaries Summary

| From → To | Control |
|---|---|
| Browser → API | JWT + refresh rotation, MFA, RBAC, CSRF-safe headers, CSP, rate-limited auth endpoints |
| API → Target | **None directly** — all target traffic is delegated to workers through `policies/*` |
| Worker → Target | `policies/*` preflight on every request/hop, IP pinning, rate tokens, safety budgets, allowlisted tool profiles |
| Service → DB | SQLAlchemy parameterized queries, workspace-scoped filters, least-privilege DB role |
| Service → `storage/`/`reports/` | UUID paths, redaction, encryption, RBAC-gated access, audit events |
| Code → `vault/` | Environment or read-only mounted secrets, never logged/returned/committed |
| Scanner output → User/Report | `CANDIDATE` until validated; only validated findings in default reports; four-state coverage; mandatory limitations disclaimer |

See `docs/SECURITY_MODEL.md` (the 12 mandatory rules) and `docs/SCOPE_VALIDATION.md` (policy pipeline) for full enforcement detail.

---

## 8. Failure Modes and Resilience

| Failure | Handling |
|---|---|
| Invalid/expired authorization mid-scan | Worker re-checks proof, cancels job (`CANCELLED_POLICY`), audits reason |
| Rate limit or budget exceeded | `DELAY` with backoff; hard `DENY` aborts check cleanly; coverage records reason |
| Redirect/private IP/DNS rebinding | Blocked before socket; `POLICY_DENIED` audit event |
| Worker crash or timeout | Celery visibility timeout + heartbeat, bounded retries (idempotent job IDs), job marked `FAILED` with sanitized error |
| Redis unavailable | Job enqueue and rate-limit acquisition fail closed — no outbound scan starts |
| PostgreSQL unavailable | API persists nothing, returns 503; workers pause/retry without sending traffic |
| Evidence integrity mismatch | Download refused, `EVIDENCE_INTEGRITY_FAILURE` alert logged |
| External tool misbehavior | Subprocess timeouts, allowlisted arguments, output size caps, sandbox/container isolation |

---

## 9. Related Documents
- `docs/PRODUCT_REQUIREMENTS.md` — features, roles, and acceptance criteria.
- `docs/SECURITY_MODEL.md` — 12 mandatory security rules and code enforcement.
- `docs/SCOPE_VALIDATION.md` — policy pipeline and worked validation example.
- `docs/DEVELOPMENT_ROADMAP.md` and `STARTER_MANIFEST.json` — phased delivery plan and checklist.
- `database/DATABASE_DESIGN.md` — schema design.
- `docs/TESTING_STRATEGY.md` — verification and CI gates.
