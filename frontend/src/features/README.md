# Features

## 1. PURPOSE

`frontend/src/features` is the domain-layer root of the BugHunter Pro React/TypeScript frontend. It groups pages, feature-local components, services, and types by product capability rather than by technical layer, so every bug-bounty/VAPT workflow (scope confirmation, reconnaissance, web/API/network testing, findings, evidence, reporting) can be developed, reviewed, and permission-gated independently. The folder sits beside `frontend/src/app` (routing/providers), `frontend/src/components` (shared UI), `frontend/src/services` (API/WebSocket clients), `frontend/src/context`, `frontend/src/hooks`, `frontend/src/store`, and `frontend/src/types`.

This layer is a **presentation and orchestration layer only**. It never decides whether a target is authorized or whether a scan may run; those authoritative decisions belong to `backend/app/policies/*`, `backend/app/core/permissions.py`, and `backend/app/scanners/common/safety_checks.py`. Features render backend state, collect operator intent, display progress and findings, and attach evidence/reports.

## 2. WHAT GOES HERE

`README.md` — this architecture and implementation guide for the feature domain layer.

Feature subfolders (each currently contains placeholder `.tsx`/`.ts` files and its own detailed `README.md`):

- `api-vapt/` — API security testing: `ApiVaptDashboard.tsx`, `ApiDocumentation.tsx`, `EndpointTesting.tsx`, `AuthenticationTesting.tsx`, `AuthorizationTesting.tsx`, `BOLA_IDOR.tsx`, `JWTAnalysis.tsx`, `OWASPApiTop10.tsx`, `RateLimitTesting.tsx`.
- `assets/` — asset inventory: `AssetInventory.tsx`, `DomainAssets.tsx`, `SubdomainAssets.tsx`, `IPAssets.tsx`, `TechnologyDetection.tsx`, `AssetHistory.tsx`.
- `audit/` — audit trail: `AuditLogs.tsx`, `ActivityHistory.tsx`.
- `auth/` — authentication and account access, with `pages/`, `components/`, `services/`, `types/`.
- `coverage/` — testing coverage matrix: `CoverageDashboard.tsx`, `TestedModules.tsx`, `CoverageGaps.tsx`.
- `dashboard/` — main overview with `components/` and `services/`.
- `evidence/` — evidence vault, screenshots, redaction: `EvidenceVault.tsx`, `UploadEvidence.tsx`, `ScreenshotManager.tsx`, `EvidenceRedaction.tsx`.
- `findings/` — vulnerability lifecycle with `services/findingPdf.service.ts`.
- `integrations/` — external tool connections: `IntegrationList.tsx`, `ToolConfiguration.tsx`, `ApiConnections.tsx`.
- `learning-lab/` — OWASP guides and practice labs.
- `network-vapt/` — host discovery, port scanning, service detection, SSL/TLS, vulnerability assessment.
- `programs/` — bug bounty program metadata, policy, and scope overview.
- `projects/` — engagement creation, listing, and detail views.
- `recon/` — passive/active discovery workflows (7 files).
- `reports/` — executive and technical report generation.
- `scope/` — allowed/excluded targets and authorization status display.
- `settings/` — general, notification, preference, and security settings.
- `users/` — user management, profile, activity.
- `web-vapt/` — web application testing across 10 vulnerability/check views.
- `workbench/` — manual testing, request editor, repeater, response viewer, research notes.
- `workspaces/` — workspace list, details, team management.

## 3. CONCEPT/LOGIC

**Input** — authenticated user session, active workspace/project/program selection, route parameters (`:projectId`, `:findingId`, `:jobId`), filter/sort/pagination query state, and form inputs from operators.

**Process** — `frontend/src/app/routes.tsx` maps URLs to feature pages behind auth/role guards. A feature page reads workspace/project context from `frontend/src/context` and `frontend/src/store`, calls `frontend/src/services/api.ts` (central `fetch`/axios client with base `/api/v1` and auth headers), and subscribes to `frontend/src/services/websocket.service.ts` for asynchronous scan progress. Shared presentation comes from `frontend/src/components/common` (`DataTable.tsx`, `Button.tsx`, `Input.tsx`, `Modal.tsx`, `Loader.tsx`) and `frontend/src/components/charts` (`SeverityChart.tsx`, `VulnerabilityChart.tsx`, `AssetChart.tsx`).

**Output** — rendered dashboards, tables, evidence panels, and reports, plus mutations (create project, confirm scope, start scan, triage finding, attach evidence).

**Validations / security rules**
- Client-side validation is for UX only; every mutation is re-validated server-side by `backend/app/api/routes/*` and `backend/app/policies/*`.
- Destructive or scan-triggering actions require an explicit scope-confirmation step and an RBAC check (`owner`/`admin`/`operator`) sourced from `backend/app/core/permissions.py` and `backend/app/workspaces/permissions.py`.
- Never inject target strings, payloads, or HTTP responses with `innerHTML`/`dangerouslySetInnerHTML`; render as escaped React text inside `<code>` blocks and validate/sanitize any URLs before making them clickable.
- Every server error/empty/loading state must be handled explicitly (no silent failures); authorization denials are surfaced from `backend/app/core/exceptions.py` as clear non-leaky messages.
- No secrets, scan credentials, or raw tokens in feature-local state persisted to `localStorage`; auth tokens follow `features/auth/services/README.md`.

## 4. HOW IT CONNECTS

- Routing and providers: `frontend/src/app/App.tsx`, `frontend/src/app/providers.tsx`, `frontend/src/app/routes.tsx`, `frontend/src/app/main.tsx`.
- Shared UI: `frontend/src/components/common/*`, `frontend/src/components/charts/*`, `frontend/src/components/layout/*` (`MainLayout.tsx`, `Sidebar.tsx`, `Header.tsx`, `ConsolePanel.tsx`).
- Shared clients/state: `frontend/src/services/api.ts`, `frontend/src/services/auth.service.ts`, `frontend/src/services/websocket.service.ts`, `frontend/src/context/README.md`, `frontend/src/hooks/README.md`, `frontend/src/store/README.md`, `frontend/src/types/README.md`, `frontend/src/utils/README.md`.
- Backend API aggregation: `backend/app/api/router.py` -> `backend/app/main.py`; per-domain routes in `backend/app/api/routes/*.py`.
- Enforcement: `backend/app/policies/scope_validator.py`, `authorization.py`, `exclusion_checker.py`, `redirect_validator.py`, `target_resolver.py`, `rate_limits.py`; `backend/app/core/permissions.py`, `security.py`, `middleware.py`.
- Async execution: `backend/app/jobs/queue.py`, `worker.py`, `job_status.py`, `scheduler.py` (Redis/Celery via `infra/docker-compose.worker-broker.yml`).
- Domain processing: `backend/app/scanners/*`, `backend/app/findings/*`, `backend/app/evidence/*`, `backend/app/reporting/*`, `backend/app/audit/logger.py`.
- Configuration: `config/app.json`, `config/scanner-config.json`, `config/web-vapt.json`, `config/api-vapt.json`, `config/network-vapt.json`.

## 5. EXAMPLE FLOW

1. User signs in via `features/auth/pages/Login.tsx` and lands on `features/dashboard/Dashboard.tsx`.
2. User selects a workspace and project; `features/scope/ScopeManager.tsx` loads allowed/excluded targets from `backend/app/api/routes/scope.py`.
3. User selects a module (e.g. `features/web-vapt/XSSAnalysis.tsx`), chooses an in-scope target, and ticks the authorization confirmation.
4. Page calls `POST /api/v1/web-vapt/xss` through `frontend/src/services/api.ts`; `backend/app/api/routes/web_vapt.py` re-checks `backend/app/policies/scope_validator.py`, `exclusion_checker.py`, `rate_limits.py`, and `backend/app/core/permissions.py`.
5. Route enqueues a Celery job in `backend/app/jobs/queue.py`; `backend/app/jobs/worker.py` runs `backend/app/scanners/web/xss.py` guarded by `backend/app/scanners/common/safety_checks.py`.
6. Progress events travel over `frontend/src/services/websocket.service.ts`; findings are normalized and stored through `backend/app/findings/service.py` and `severity.py`.
7. `XSSAnalysis.tsx` re-fetches findings via `GET /api/v1/findings`, renders severity badges/charts with `DataTable.tsx` and `SeverityChart.tsx`, and the user attaches evidence (`features/evidence/UploadEvidence.tsx`) or generates a report (`features/reports/GenerateReport.tsx`).
