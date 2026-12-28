# Step-by-Step Build Guide — AutoVAPT Professional / BugHunter Pro

> **How to use this guide:** This is the concrete, file-by-file implementation order for turning the scaffold into a working professional VAPT & bug bounty platform. It expands the 8-step Final Implementation Strategy and the 12-phase table in `docs/DEVELOPMENT_ROADMAP.md` / `docs/THREE_PHASE_ROADMAP.md` into actionable sub-steps, interfaces, security gates, and test commands. **Do not implement active scanners before Step 5 passes.**
>
> All code files in the current scaffold are placeholders (`TODO`). Every file path below exists; implement it in order and mark the matching entry in `STARTER_MANIFEST.json` only when its exit criteria pass.

---

## Step 0 — Prerequisites and Workspace Confirmation

1. Install Python 3.12, Node LTS, PostgreSQL 16, Redis (Docker/WSL2/Memurai), and VS Code (`docs/SETUP_GUIDE.md`).
2. Create `.env` from `.env.example` / `backend/.env.example` / `frontend/.env.example`; generate secrets; never commit them (`.gitignore`).
3. Confirm structure integrity: 271 blueprint paths present, 112 folders, 113 READMEs with 5 sections, no duplicate module responsibilities (`README.md`, `docs/README.md`).
4. Confirm the **hard rule**: `backend/app/policies/*` is the single outbound gate; frontend never sends direct target traffic or executes tools.

**Gate:** `docs/SETUP_GUIDE.md` verification steps pass; `docker compose -f infra/docker-compose.yml config` succeeds.

---

## Step 1 — Frontend Foundation and Dashboard Layout (Phase 1)

Build in this exact order:

1. **Config & entry:** `frontend/package.json` (React 18, TypeScript strict, Vite, Tailwind CSS, React Query, React Router, Zustand, Axios, Lucide icons, Recharts, Vitest/RTL), `tsconfig.json`, `vite.config.ts`, `frontend/.env.example` (`VITE_API_BASE_URL=http://127.0.0.1:8000/api/v1`, `VITE_WS_BASE_URL=ws://127.0.0.1:8000/ws`; **no secrets**).
2. **App bootstrap:** `src/app/main.tsx` → `providers.tsx` (QueryClientProvider, AuthProvider, ThemeProvider, ToastProvider, RouterProvider) → `App.tsx` → `routes.tsx` (public auth routes + protected routes wrapped in `MainLayout.tsx`, role guards).
3. **Design system:** `src/styles/variables.css`, `themes.css` (dark-first + light), `globals.css`; `src/components/common/{Button,Input,Modal,Loader,DataTable}.tsx` with loading/empty/error/success states, keyboard navigation, accessible contrast, and escaped text rendering (never `dangerouslySetInnerHTML` for untrusted data).
4. **Shell:** `src/components/layout/{MainLayout,Sidebar,Header,Footer,ConsolePanel}.tsx`. Sidebar renders the **18 v3 items** (Dashboard, Programs, Projects, Scope, Assets, Recon, Web VAPT, API VAPT, Network VAPT, Workbench, Findings, Evidence, Reports, Coverage, Learning Lab, Integrations, Settings, Audit) filtered by role and phase availability. Header shows workspace/project context, global search, theme toggle, notifications. ConsolePanel subscribes to `websocket.service.ts` and renders sanitized text with an explicit stop control — no hidden scanning.
5. **Services/types/state:** `src/services/api.ts` (typed client, JWT refresh interceptor, CSRF header for cookie sessions, error envelope handling), `auth.service.ts`, `websocket.service.ts` (authenticated WS with reconnect backoff), `src/types/*`, `src/hooks/*`, `src/context/*`, `src/store/*`, `src/utils/*`.
6. **Dashboard:** `src/features/dashboard/Dashboard.tsx` + `components/*` + `services/*`, charts `src/components/charts/{SeverityChart,VulnerabilityChart,AssetChart}.tsx`. **All figures come from stored DB records**, never hard-coded sample counts; include quick actions and filters (project, client, date, severity, status, asset).

**Gate:** `npm run build` and `npm test` pass; UI boots and renders login/dashboard shell with empty states; zero target URLs or secrets in frontend source.

---

## Step 2 — FastAPI Backend and API Routing (Phase 1)

1. `backend/requirements.txt` (fastapi, uvicorn, pydantic, sqlalchemy, alembic, psycopg, redis, celery, httpx, argon2-cffi, pyjwt, pyotp, reportlab, jinja2, pytest, pytest-asyncio, playwright, semgrep-safe deps as needed), `backend/pyproject.toml`, `backend/.env.example`.
2. `backend/app/config.py` — typed settings from env + `config/*.json`, safe ceilings for rate limits and budgets (`config/README.md`); fail closed if required secrets missing.
3. `backend/app/main.py` — FastAPI app factory, CORS/security headers, exception handlers, router include, `/health`, `/docs`, `/redoc`, `/api/v1/openapi.json`.
4. `backend/app/core/{security,database,permissions,exceptions,logging,middleware}.py` — DB session dependency, structured **redacted** logging filter, request ID middleware, RBAC dependency (`require_permission`), central error envelope, password/token primitives.
5. `backend/app/api/router.py` + all **18** `backend/app/api/routes/*.py`: `auth`, `users`, `dashboard`, `workspaces`, `programs`, `projects`, `scope`, `assets`, `recon`, `web_vapt`, `api_vapt`, `network_vapt`, `findings`, `evidence`, `reports`, `coverage`, `integrations`, `settings`. Thin routes → Pydantic schemas → domain services. Match every method/path/request/response in `docs/API_DOCUMENTATION.md` (83 endpoint rows + WS).
6. `backend/app/models/*.py` — SQLAlchemy ORM models mirroring `database/DATABASE_DESIGN.md`; every workspace-owned model carries `workspace_id`, UUID PK, timestamps.

**Gate:** `uvicorn app.main:app --reload` boots; `/health` returns `{"status":"ok"}`; `/docs` lists all 18 route modules; `docs/API_DOCUMENTATION.md` matches `openapi.json`.

---

## Step 3 — PostgreSQL, SQLAlchemy and Alembic (Phase 1)

1. Create PostgreSQL role/database per `docs/SETUP_GUIDE.md`; configure `DATABASE_URL` in `.env`.
2. `backend/migrations/` — Alembic env with UUID/`TIMESTAMPTZ` types, `env.py` importing all ORM metadata, initial migration creating the **24 core tables** (`database/DATABASE_DESIGN.md` §2) + indexes §3 and constraints (unique, FK, `workspace_id` index, tenant isolation).
3. Add v2/v3 extension tables via later additive migrations per `docs/DATABASE_DESIGN.md` §4 (`clients`, `endpoints`, `tool_runs`, `test_cases`, `retests`, `auth_profiles`, `test_identities`, `workflow_recordings`, `policy_decisions`, `asset_changes`, `lab_mode_records`).
4. Implement backup/restore script logic in `scripts/setup_database.py`; test `alembic upgrade head` → `alembic downgrade base` → `alembic upgrade head` on a clean DB.
5. Enforce tenant isolation in every service/repository: mandatory `workspace_id` predicate + optional PostgreSQL RLS policy; parameterized queries only.

**Gate:** clean migrations pass; integration tests verify cross-workspace reads/writes are denied; `docs/DATABASE_DESIGN.md` and `database/DATABASE_DESIGN.md` stay synchronized.

---

## Step 4 — Authentication, Users and Workspaces (Phases 2–3)

1. `backend/app/auth/{models,schemas,password,tokens,service,email_verification,password_reset,mfa}.py`: Argon2id password hashing, JWT access + rotating refresh tokens, email verification, single-use time-limited reset tokens, TOTP MFA, session revocation, secure cookie flags (`Secure`, `HttpOnly`, `SameSite`), CSRF protection for cookie sessions.
2. `backend/app/users/{models,schemas,repository,service}.py` and `backend/app/workspaces/{models,permissions,repository,service}.py`: RBAC roles (`admin`, `lead`, `researcher`, `viewer` / read-only client), workspace membership, invite/remove, `require_permission` on **every** API operation.
3. `backend/app/programs/{models,policy_parser,scope_parser,service}.py`: program registry, policy text import with extraction review, immutable `program_policy_versions` (timestamp + content hash), side-by-side uncertain-rule review, snapshot diff.
4. `backend/app/projects/{models,service,lifecycle}.py`: project CRUD, explicit authorization proof attachment, rules of engagement, testing window, prohibited actions; status machine forbids `active` without valid authorization and approved scope.
5. Frontend auth/account pages: `frontend/src/features/auth/pages/{Login,Register,ForgotPassword,ResetPassword,VerifyEmail,MFA}.tsx`, `features/users/*`, `features/workspaces/*`, `features/programs/*`, `features/projects/*`.
6. `backend/app/audit/{logger,events}.py`: append-only audit events for login, RBAC changes, scope edits, authorizations, exports, finding changes.

**Gate:** pytest unit + security tests pass (auth, RBAC, CSRF, MFA, tenant isolation); no secrets in logs/fixtures.

---

## Step 5 — Authorization & Server-Side Scope Engine (Phase 4 — CRITICAL GATE)

**No scanner, workbench replay, Playwright navigation, integration, or scheduled task may be enabled before this step is fully tested.**

Implement the single control plane in `backend/app/policies/*`:

1. `target_resolver.py` — normalize IDN/punycode, case, trailing dots, IPv4/IPv6, URLs, paths, ports; resolve DNS and classify IP ranges; deny loopback/link-local/RFC1918/multicast/unspecified unless explicitly authorized; pin outbound connection to the validated IP.
2. `scope_validator.py` — exact host, wildcard host (boundary-safe), URL, path prefix, IP, CIDR; include/exclude/conditional-scope; `{in_scope, excluded, conditional, out_of_scope, ambiguous}` with **deny wins**.
3. `exclusion_checker.py` — explicit exclusions, prohibited test categories, prohibited HTTP methods, protected paths always override inclusions.
4. `authorization.py` — project/program authorization status, rules-of-engagement confirmation, expiry, testing window, quiet hours, required approvals.
5. `rate_limits.py` — token buckets for requests/second & minute, concurrency, per-host/per-project/per-endpoint budgets, pause-on-error, circuit breakers (`docs/SAFE_EXECUTION_BUDGETS.md`).
6. `redirect_validator.py` — disable blind auto-redirects; validate **every hop** immediately before connecting; re-resolve DNS and re-check destination IP to defeat DNS rebinding.
7. `scanners/common/safety_checks.py` — final pre-socket deny check, job cancellation/policy-change state, emergency stop, response size/timeouts.
8. `backend/app/scanners/common/base_scanner.py` — abstract scanner enforcing the mandatory pre-run chain:
   `target_resolver → scope_validator → exclusion_checker → authorization → rate_limits → redirect_validator → safety_checks`
   and logging every allow/deny decision with reason + `policy_snapshot_id` to `policy_decisions` and `audit_logs`.
9. `backend/app/jobs/{queue,worker,scheduler,job_status}.py` — Celery/Redis job lifecycle (`draft → awaiting_scope_approval → queued → running → completed / completed_with_warnings / failed / cancelled`), timeouts, retry, checkpoint recovery, duplicate-job prevention, pause on material policy change, emergency stop, WebSocket progress.
10. Frontend `features/scope/{ScopeManager,AllowedTargets,ExcludedTargets,AuthorizationStatus}.tsx` — CSV/JSON import, duplicate detection, **scope decision preview** before launch, explicit confirmation checkbox (UX only — backend authoritative).

**Gate (Foundation exit criteria — mandatory):**
- `backend/tests/scope/` + `tests/security/` prove **zero outbound requests** for: out-of-scope host, excluded CIDR, expired authorization, ambiguous wildcard, redirect escape, DNS rebinding, imported unapproved target, quota exhaustion, policy-change pause, emergency stop.
- `pytest backend/tests/scope backend/tests/security -q` → 100% pass.
- Only then enable Step 6 modules.

---

## Step 6 — Recon, Web VAPT, API VAPT and Network VAPT (Phases 5–8, sequential)

### 6A. Asset Inventory + Recon (Phase 5)
- `backend/app/assets/{inventory,domains,subdomains,dns,ip_addresses,technologies,history}.py`, `backend/app/scanners/recon/{subdomain,dns,port_discovery,endpoint_discovery,js_analysis,technology_detection}.py`.
- Passive first → active probing with budgets; every discovered child asset, CNAME, IP, endpoint is a **candidate** requiring researcher approval (`docs/ASSET_GRAPH_AND_PRIORITIZATION.md`); store source, timestamp, confidence, scope decision, DNS answers, change snapshots.
- Frontend: `features/assets/*`, `features/recon/*`.
- **Gate:** candidate assets cannot be scanned until explicitly approved; all probes pass control plane.

### 6B. Complete Web VAPT (Phase 1 of 3-phase delivery — deepest)
- Implement `docs/WEB_VAPT_ENGINE.md`, `docs/WEB_VULNERABILITY_CATALOGUE.md` (families A–N, OWASP Top 10 2021 & 2025), and `docs/ADVANCED_BUG_CLASS_SUPPLEMENT.md` (16 high-value modern classes) across `backend/app/scanners/web/*` + `features/web-vapt/*` + `payloads/web/*`.
- Order: passive checks (`headers.py`, `configuration.py`) → active safe checks (`xss.py`, `sqli.py`, `csrf.py`, `ssrf.py`, `idor.py`, `authentication.py`, `session.py`) → manual/Playwright-assisted workflows (`workbench/*`, coverage matrix).
- Every check: deterministic test ID, safe profile, dry-run preview, bounded payload budget, request/response evidence, confidence, v3 result classification, coverage update.
- **Gate:** all catalogue families have documented coverage status; zero destructive payloads; 100% scope-bypass + false-positive regression tests.

### 6C. API VAPT (Phase 2 of 3-phase delivery)
- OpenAPI/Swagger JSON/YAML + Postman import → endpoint/method/parameter/schema inventory; `backend/app/scanners/api/{endpoint_testing,authentication,authorization,bola,jwt,rate_limit,owasp_api_top10}.py`; OWASP API Top 10 2023 mapping; multi-role/tenant authorization matrix; `features/api-vapt/*`.
- **Gate:** API assessment runs from approved spec/inventory only; imported alerts are never auto-confirmed.

### 6D. Network VAPT (Phase 3 of 3-phase delivery)
- Separate per-project enablement; explicit IP/CIDR authorization; fixed reviewed Nmap adapter (`backend/app/integrations/nmap/*`) with allowlisted args (no shell interpolation); `backend/app/scanners/network/{host_discovery,port_scan,service_detection,vulnerability_assessment,ssl_tls,configuration_audit}.py`; Nmap XML import/normalization; `features/network-vapt/*`.
- **Gate:** zero traffic outside approved IP/CIDR; rate/concurrency/time-window controls verified.

---

## Step 7 — Manual Validation, Findings, Evidence and Reports (Phases 9–11)

1. **Manual Workbench (Phase 9):** `backend/app/workbench/{request_handler,response_handler,manual_tests,notes}.py` + `features/workbench/*` — request editor, repeater with scope preflight + budget + cancellation, response diff, parameter mutation, multi-account compare, saved requests/history, research notes; imported HAR/Burp/ZAP/Nmap/SARIF are untrusted and **never auto-replayed**.
2. **Findings (Phase 10):** `backend/app/findings/{service,severity,validation,correlation,duplicate_detection}.py` + `features/findings/*` — v3 result classification, confidence separate from severity, 24+ required fields, CVSS 4.0 vector/score/rationale + documented manual override, CWE/OWASP mapping, duplicate fingerprinting and root-cause correlation with researcher confirmation, status workflow with actor/reason audit.
3. **Evidence (Phase 10):** `backend/app/evidence/{storage,upload,redaction,integrity}.py` + `features/evidence/*` — validate MIME/magic bytes/size, UUID storage paths under `storage/`, redact tokens/cookies/passwords/PII **before** persistence and export, SHA-256 integrity hash, provenance (test ID, tool version, scope snapshot), retention/deletion audit.
4. **Coverage (Phase 11):** `backend/app/coverage/{tracker,coverage_matrix,gap_analysis}.py` + `features/coverage/*` — 7 v3 states per endpoint × role × family, honest percentages disclosing catalogue version/exclusions/manual-only checks, never a "100% secure" score (`docs/COVERAGE_MATRIX.md`).
5. **Reporting (Phase 11):** `backend/app/reporting/{report_generator,pdf_export,html_export,finding_pdf_export}.py`, `templates/{full_report_template,finding_report_template}.html` + `features/reports/*` — 15 mandatory PDF fields, technical/executive/per-finding/retest reports, HTML/PDF/JSON/Markdown/CSV exports, report quality gate + privacy scan, scope & limitations disclaimer, **drafts until manual review**, no automatic submission (`backend/app/reporting/README.md`, `docs/RESULT_CLASSIFICATION.md`).

**Gate:** automated results remain candidates until verified; exports contain zero raw secrets; report figures match stored DB records; retest before/after evidence works.

---

## Step 8 — Integrations, Automated Testing, Security Review and Deployment (Phase 12)

1. **Integrations:** `backend/app/integrations/integration_manager.py` + `{nmap,nuclei,burp,zap}/*` + `features/integrations/*` — fixed versioned adapters, health/version status, per-project enablement, allowlisted command args, stdout/stderr/exit code recorded in `tool_runs`, normalized output, untrusted import validation (`docs/INTEGRATION_ADAPTERS.md`).
2. **Learning Lab:** `features/learning-lab/*` — isolated synthetic local labs, guided paths, false-positive/evidence-quality/report-writing exercises, AI assistance boundaries (`docs/RESEARCH_ACADEMY.md`).
3. **Automated tests (`docs/TESTING_STRATEGY.md`):**
   - `backend/tests/unit/` — parsers, scope rules, policy evaluation, normalization, redaction, CVSS scoring, report generation.
   - `backend/tests/integration/` — API/DB/queue/browser/evidence/migration/backup-restore.
   - `backend/tests/scope/` + `tests/security/` — zero-outbound-traffic denial assertions, RBAC, CSRF, SSRF, path traversal, upload validation, tenant isolation, policy-change pause, emergency stop.
   - `tests/frontend/`, `tests/backend/`, `tests/integration/` — end-to-end assessment workflow, regression fixtures for false positives and safe cases, local-fixture performance, worker crash/cancellation/timeout/retry, safe local parser fuzzing.
   - CI gates: lint, typecheck, pytest, frontend tests, dependency/secret scan, SBOM, build.
4. **Deployment & ops:** `infra/{Dockerfile.frontend,Dockerfile.backend,docker-compose.yml,docker-compose.worker-broker.yml}`, `scripts/{setup_windows.ps1,setup_database.py,run_development.ps1}`, `docs/RUN_GUIDE.md`; pinned dependencies, least-privilege containers, encrypted secrets/evidence, key rotation, health checks, metrics, retention/backup/restore.
5. **Docs sync in the same milestone:** update affected folder `README.md`, `docs/API_DOCUMENTATION.md`, `docs/DATABASE_DESIGN.md` / `database/DATABASE_DESIGN.md`, `docs/THREE_PHASE_ROADMAP.md`, `CHANGELOG.md`, `STARTER_MANIFEST.json`.

**Release acceptance:** `docs/workflows/assessment-workflow.md` §7 checklist + `CONTRIBUTING.md` §4 Definition of Done, demonstrated against a deliberately vulnerable local lab or controlled fixture.

---

## Implementation Rule Summary

| Never | Always |
|---|---|
| Enable a scanner before Step 5 gate | Run every outbound request through `backend/app/policies/*` |
| Auto-confirm scanner alerts or auto-submit reports | Require manual verification, redaction, and report review |
| Store raw secrets/tokens/PII | Use `vault/`, encrypted auth profiles, redaction + privacy scan |
| Show "100% secure" or guarantee a bounty | Show coverage states, limitations, confidence and uncertainty |
| Use shell string concatenation in adapters | Use fixed allowlisted adapters with recorded versions |
| Rely on frontend scope warnings | Fail closed server-side with logged `policy_decisions` |
