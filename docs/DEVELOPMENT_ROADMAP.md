# BugHunter Pro — Development Roadmap

## 1. Overview

BugHunter Pro is delivered in twelve incremental phases. Each phase produces usable, testable capability and has explicit exit criteria so that no scanning functionality is enabled before the authorization and scope engine that constrains it exists. Security gates are sequenced deliberately: **Phase 4 (Authorization + Scope Engine) is a hard prerequisite for Phases 5–9**, and every scanner must pass `backend/app/policies/*` before any outbound request.

Priorities:
- **Critical** — required for safe operation and core multi-user workflow.
- **High** — primary product functionality that differentiates the platform.
- **Later** — extensibility, education, and ecosystem integrations.

Status values used in `STARTER_MANIFEST.json`: `not_started`, `in_progress`, `completed`, `blocked`. All phases start as `not_started`.

- **Granular file-by-file implementation order:** `docs/STEP_BY_STEP_BUILD_GUIDE.md` (expands Steps 1–8 below into concrete sub-steps, interfaces, security gates, and test commands).
- **Three-phase sequential engine delivery (Web → API → Network):** `docs/THREE_PHASE_ROADMAP.md`.
- **Advanced Web VAPT detection engineering (OWASP Top 10 2021 + 2025 and full bug-class matrix):** `docs/WEB_VAPT_ENGINE.md`.

---

## 2. Full Phase Table

| Phase | Module Name | Priority | Scope of Work | Modules / Folders | Exit Criteria |
|---|---|---|---|---|---|
| **1** | Frontend + Backend Foundation | **Critical** | Project skeleton, Vite/React/TS/Tailwind setup, FastAPI entrypoint, core config/logging/database/exceptions/middleware, Docker/compose, env templates, CI skeleton | `frontend/src/app/*`, `frontend/src/components/*`, `frontend/src/services/api.ts`, `frontend/src/styles/*`, `backend/app/main.py`, `config.py`, `backend/app/core/*`, `infra/*`, `scripts/*`, `config/*` | App boots; `/health` returns 200; frontend builds and talks to `/api/v1`; Alembic connects to PostgreSQL; Docker compose stack starts |
| **2** | Authentication + User Management | **Critical** | Registration, login, JWT access/refresh rotation, Argon2id/bcrypt password hashing, email verification, password reset, TOTP MFA, user profile and admin user management, RBAC primitives | `backend/app/auth/*`, `backend/app/users/*`, `backend/app/api/routes/{auth,users}.py`, `backend/app/core/{security,permissions}.py`, `frontend/src/features/{auth,users}/*` | Full auth + MFA flows pass `backend/tests/security/`; tokens validated on all protected routes; no secrets in frontend/logs |
| **3** | Workspaces, Programs, Projects | **Critical** | Multi-tenant workspaces, memberships/roles, bug bounty program import (policy + scope + test window), project lifecycle and authorization-proof attachment, dashboards | `backend/app/workspaces/*`, `programs/*`, `projects/*`, `api/routes/{workspaces,programs,projects,dashboard}.py`, `frontend/src/features/{workspaces,programs,projects,dashboard}/*` | Tenant isolation tests pass; project cannot become `ACTIVE` without authorization proof; program policy/scope parsed into structured rules |
| **4** | Authorization + Scope Engine | **Critical** | Implement `policies/{target_resolver,scope_validator,exclusion_checker,authorization,rate_limits,redirect_validator}.py`, Redis token buckets, IP pinning, per-hop redirect checks, safety checks, audit decisions, scope management UI | `backend/app/policies/*`, `backend/app/scanners/common/safety_checks.py`, `api/routes/scope.py`, `frontend/src/features/scope/*` | **Hard gate:** 100% of `backend/tests/scope/` and scope bypass tests in `tests/security/` pass; zero outbound requests possible without policy approval |
| **5** | Asset Inventory + Recon | **High** | Asset CRUD/inventory, domain/subdomain/IP/technology/history tracking, passive + active recon scanners, Celery job queue/worker/scheduler/status, WebSocket progress | `backend/app/assets/*`, `scanners/common/*`, `scanners/recon/*`, `jobs/*`, `api/routes/{assets,recon}.py`, `frontend/src/features/{assets,recon}/*`, `components/layout/ConsolePanel.tsx` | Recon jobs run through policy preflight; discovered assets persisted with source/history; live progress in console panel |
| **6** | Web VAPT | **High** | Web scanners for XSS (reflected/stored/DOM), SQLi (error/boolean/time/UNION), CSRF, SSRF, IDOR, authentication, session, headers, configuration; web payload catalogs | `backend/app/scanners/web/*`, `payloads/web/*`, `api/routes/web_vapt.py`, `frontend/src/features/web-vapt/*` | Every scanner calls full `policies/*` preflight; non-destructive payloads by default; candidate findings normalized |
| **7** | API VAPT | **High** | OpenAPI/GraphQL endpoint discovery and testing, auth/authz checks, BOLA/IDOR, JWT analysis, rate-limit checks, OWASP API Top 10 mapping, API payload catalogs | `backend/app/scanners/api/*`, `payloads/api/*`, `api/routes/api_vapt.py`, `frontend/src/features/api-vapt/*` | BOLA/JWT/rate-limit checks produce redacted evidence and candidate findings; destructive verbs gated by proof + confirmation |
| **8** | Network VAPT | **High** | Host discovery, port scanning, service detection, CVE/NVT correlation, SSL/TLS checks, configuration audit using safe Nmap/Nuclei profiles | `backend/app/scanners/network/*`, `payloads/network/*`, `api/routes/network_vapt.py`, `frontend/src/features/network-vapt/*` | Only authorized CIDRs/ports scanned; safe profiles allowlisted; no disruptive scan profiles enabled by default |
| **9** | Manual Testing Workbench | **High** | Request editor, response viewer, repeater, manual test helpers, research notes; every send/replay runs through `workbench/request_handler.py` and full `policies/*` preflight | `backend/app/workbench/*`, `api/routes/*` (workbench endpoints), `frontend/src/features/workbench/*` | Security tests prove manual requests and redirects cannot bypass scope/exclusion/rate limits; notes scoped to workspace |
| **10** | Findings + Evidence Management | **High** | Candidate→validated lifecycle, severity/CVSS/CWE, duplicate detection and correlation, encrypted evidence storage, upload validation, redaction, SHA-256 integrity | `backend/app/findings/*`, `evidence/*`, `api/routes/{findings,evidence}.py`, `frontend/src/features/{findings,evidence}/*`, `storage/` | Automated findings remain `CANDIDATE` until validated; secrets/PII redacted before persistence/display/export; integrity mismatch blocks download |
| **11** | Coverage + Reporting | **High** | Four-state coverage tracker/matrix/gap analysis, technical/executive/finding PDF & HTML report generation with templates and mandatory scope/limitations disclaimer | `backend/app/coverage/*`, `reporting/*`, `api/routes/{coverage,reports}.py`, `frontend/src/features/{coverage,reports}/*`, `reports/` | Coverage distinguishes `TESTED`, `NOT_TESTED`, `INCONCLUSIVE`, `NOT_APPLICABLE`; reports include only validated findings + redacted evidence + disclaimers |
| **12** | Integrations + Learning Lab | **Later** | Nmap/Nuclei/Burp/ZAP adapters and integration manager, tool configuration and API connections UI, vulnerability guides, OWASP learning content, practice labs | `backend/app/integrations/*`, `frontend/src/features/{integrations,learning-lab}/*`, `config/*` | External tools normalize output into assets/findings via result_parser; integrations respect policy preflight; learning content contains no real target data |

---

## 3. Final Implementation Strategy (Steps 1–8)

The phases above are executed in the following dependency order. Do not advance past a step until its exit criteria and automated tests pass.

### Step 1 — Frontend Structure
Establish the React + TypeScript + Vite + TailwindCSS application shell: `frontend/src/app/{main,App,routes,providers}.tsx`, shared `components/{common,layout,charts}/*`, `services/api.ts`, `websocket.service.ts`, `styles/*`, `hooks/`, `context/`, `store/`, `types/`, `utils/`, and the feature-based folder layout under `frontend/src/features/*`. Define typed API contracts and design-system primitives first; no scan controls are wired to real targets yet.

### Step 2 — FastAPI Backend & Routing
Create `backend/app/main.py`, `config.py`, `core/*` (database, exceptions, logging, middleware, permissions, security), `api/router.py`, and the `/api/v1` route skeletons under `api/routes/*`. Implement standard error envelopes, request-ID propagation, health/readiness endpoints, and CORS/security headers. All routes are protected by default unless explicitly public (health, auth login/register).

### Step 3 — PostgreSQL + SQLAlchemy + Alembic Setup
Implement `core/database.py` (engine, session factory, declarative base), ORM models in `backend/app/models/*` (user, workspace, program, project, asset, finding, evidence, scan_job plus associations), `database/DATABASE_DESIGN.md` schema, and initial Alembic migrations in `backend/migrations/`. Add workspace-scoped query helpers, indexes, constraints, and `scripts/setup_database.py`. Verify migrations up/down on a clean database.

### Step 4 — Auth + Users + Workspaces
Implement `backend/app/auth/*` (password hashing, JWT access/refresh tokens, email verification, password reset, TOTP MFA), `backend/app/users/*`, `backend/app/workspaces/*`, `core/permissions.py` RBAC, and matching frontend flows in `frontend/src/features/{auth,users,workspaces}/*`. Add project/program CRUD and authorization-proof attachment storage in `vault/authorizations/`. Enforce tenant isolation in every query and write `backend/tests/security/` isolation tests.

### Step 5 — Authorization + Scope Validation BEFORE Scanners Are Enabled
Implement the entire `backend/app/policies/*` pipeline (resolver, scope validator, exclusion checker, authorization proof, Redis rate limits, redirect validator), `scanners/common/safety_checks.py`, scope UI in `frontend/src/features/scope/*`, and audit events. **No scanner module may be enabled until every scope bypass, expired-proof, redirect-escape, DNS-rebinding, and rate-limit test in `backend/tests/scope/` and `tests/security/` passes.** Wire `workbench/request_handler.py` and integrations to the same gate by design.

### Step 6 — Recon / Web / API / Network VAPT Implementation
Implement the Celery job infrastructure (`backend/app/jobs/*`), `scanners/common/{base_scanner,job_manager,result_parser}.py`, then scanners in dependency-friendly order:
1. `scanners/recon/*` + `backend/app/assets/*` (feeds targets and endpoints to all other scanners)
2. `scanners/web/*` + `payloads/web/*`
3. `scanners/api/*` + `payloads/api/*`
4. `scanners/network/*` + `payloads/network/*`

Each scanner inherits the policy preflight, enforces `safety_tier` and request budgets, emits per-check status (`TESTED`, `INCONCLUSIVE`, `NOT_APPLICABLE`), and forwards normalized candidates to `findings/`. Wire live progress through `websocket.service.ts` and `ConsolePanel.tsx`, and pages in `frontend/src/features/{recon,web-vapt,api-vapt,network-vapt}/*`.

### Step 7 — Manual Validation + Findings + Evidence + Reports
Implement `backend/app/findings/*` (lifecycle, severity/CVSS/CWE, duplicate detection, correlation, validation), `backend/app/evidence/*` (upload validation, redaction, encrypted storage in `storage/`, SHA-256 integrity), `backend/app/workbench/*`, `backend/app/coverage/*`, and `backend/app/reporting/*` (templates + PDF/HTML exports into `reports/`). Wire `frontend/src/features/{workbench,findings,evidence,coverage,reports}/*`. Enforce: automated output stays `CANDIDATE`; evidence is redacted before display or export; reports include validated findings only and explicit scope/limitations disclaimers.

### Step 8 — Integrations + Automated Testing + Security Review + Deployment
Implement `backend/app/integrations/{nmap,nuclei,burp,zap}/*` and `frontend/src/features/{integrations,learning-lab}/*`. Complete `tests/{frontend,backend,integration,security}/*` and `docs/TESTING_STRATEGY.md` gates. Conduct a full security review against all 12 rules in `docs/SECURITY_MODEL.md`, verify secret handling in `vault/` and `.env`, run container builds (`infra/Dockerfile.*`, `docker-compose*.yml`), document `docs/RUN_GUIDE.md`, and perform a staged deployment with monitoring, log rotation, and backup verification.

---

## 4. Cross-Cutting Quality Gates

| Gate | Applies to | Verification |
|---|---|---|
| Policy preflight on every outbound request | Phases 4–9, 12 | `backend/tests/scope/`, `tests/security/` (assert zero forbidden outbound traffic) |
| Tenant isolation | Phases 2–12 | `backend/tests/security/`, `tests/backend/` cross-workspace tests |
| Redaction & secret hygiene | Phases 7–11 | Evidence redaction tests, secret leakage scans on `logs/`, `reports/`, API responses |
| Append-only audit coverage | All mutating/security actions | Audit assertions in integration and security suites |
| Four-state coverage honesty | Phases 5–12 | Coverage matrix/gap tests verifying `NOT_TESTED`/`INCONCLUSIVE`/`NOT_APPLICABLE` |
| No guarantee disclaimer | Phase 11+ | Template and UI checks for Scope & Limitations section |
| No real targets in tests or docs | All phases | Fixtures limited to local mocks and RFC 5737 / `example.com` ranges |

---

## 5. Phase Dependencies

```
Phase 1 (Foundation)
   └─> Phase 2 (Auth/Users)
          └─> Phase 3 (Workspaces/Programs/Projects)
                 └─> Phase 4 (Authorization + Scope Engine)  ── HARD GATE ──┐
                        ├─> Phase 5 (Assets + Recon + Jobs)                  │
                        │      ├─> Phase 6 (Web VAPT)                        │
                        │      ├─> Phase 7 (API VAPT)                        │
                        │      └─> Phase 8 (Network VAPT)                    │
                        ├─> Phase 9 (Workbench)                              │
                        └─> Phase 10 (Findings + Evidence) <── Phases 6–9 ───┘
                               └─> Phase 11 (Coverage + Reporting)
                                      └─> Phase 12 (Integrations + Learning Lab)
```

Progress and phase status are tracked in machine-readable form in `STARTER_MANIFEST.json`; architectural intent is documented in `docs/SYSTEM_ARCHITECTURE.md` and `docs/PRODUCT_REQUIREMENTS.md`.
