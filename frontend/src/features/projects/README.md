# Projects

## 1. PURPOSE

`frontend/src/features/projects` manages individual security assessment engagements (projects) inside a workspace. A project binds a program/authorization, a set of in-scope assets, scan jobs, findings, evidence, coverage metrics, and reports into one deliverable unit. This module provides the create/list/detail workflows that give every scan and finding its `projectId` context; authorization and scope enforcement remain in `backend/app/policies/*`.

## 2. WHAT GOES HERE

All four files in this folder:

- `README.md` — this engagement lifecycle specification, validation rules, and backend map.
- `CreateProject.tsx` — multi-step or single-form creation of a project: name, description, linked program, start/end dates, engagement type (Bug Bounty / VAPT / Retest), initial scope selection, and explicit authorization confirmation.
- `ProjectList.tsx` — filterable, paginated table/cards of projects in the active workspace with status (`DRAFT|ACTIVE|PAUSED|COMPLETED|ARCHIVED`), severity/finding counts, date range, program link, and quick actions (open, archive).
- `ProjectDetails.tsx` — engagement overview with tabs/sections for scope summary, assets, scan jobs, findings summary, coverage, evidence, reports, and activity; links into `features/scope`, `features/recon`, `features/web-vapt`, `features/findings`, `features/coverage`, and `features/reports`.

## 3. CONCEPT/LOGIC

**CreateProject.tsx**
- **Input**: active workspace ID, name, description, `programId`, engagement type, start/end dates, selected initial targets, and authorization acknowledgment checkbox.
- **Process**: client validates required fields, date ordering (`end >= start`), and acknowledgment -> `POST /api/v1/projects` via `frontend/src/services/api.ts` -> backend checks RBAC, program authorization (`backend/app/policies/authorization.py`), and target validity (`backend/app/policies/scope_validator.py`, `exclusion_checker.py`) -> navigate to `ProjectDetails.tsx`.
- **Output**: new project with `DRAFT`/`ACTIVE` lifecycle state owned by `backend/app/projects/lifecycle.py`, plus audit entry.
- **Validations / security rules**: only `owner`/`admin`/`operator` may create; server-side validation is authoritative (`backend/app/projects/models.py`, `schemas.py`); initial targets must come from the linked program's approved scope (UI offers only candidates, never free-text arbitrary hosts for scanning); explicit confirmation required before any testing-related creation; all text rendered escaped; no HTML from descriptions.

**ProjectList.tsx**
- **Input**: workspace ID, search, status/type/program filters, page/pageSize.
- **Process**: `GET /api/v1/projects?workspaceId=&status=&search=&page=` -> `DataTable.tsx` with server-side pagination and status badges.
- **Output**: filtered project list with navigation to `ProjectDetails.tsx`.
- **Validations / security rules**: backend enforces workspace isolation via `backend/app/core/permissions.py`; archive/delete actions gated by role and confirmation modal (`Modal.tsx`); no target hostnames or payloads injected into DOM as HTML; 403/404/empty states handled explicitly.

**ProjectDetails.tsx**
- **Input**: `:projectId` route param and active tab/filter state.
- **Process**: `GET /api/v1/projects/{projectId}` (plus tab-specific queries to `scope.py`, `assets.py`, `findings.py`, `dashboard.py`, `reports.py`); live job progress via `frontend/src/services/websocket.service.ts`.
- **Output**: unified engagement view with severity badges from `backend/app/findings/severity.py`, progress bars, and links to launch/scan pages after scope confirmation.
- **Validations / security rules**: tabs/actions permission-gated by `backend/app/core/permissions.py`; "Launch scan" is a navigation to the relevant module with a scope-confirmation gate, never a direct unvalidated request; data refetched on project switch to avoid cross-project leakage; no secrets/tokens in project state; safe internal links only.

## 4. HOW IT CONNECTS

- Routes/layout/state: `frontend/src/app/routes.tsx`, `frontend/src/components/layout/MainLayout.tsx`, `frontend/src/context/README.md`, `frontend/src/store/README.md`.
- Shared UI/clients: `frontend/src/components/common/DataTable.tsx`, `Button.tsx`, `Input.tsx`, `Modal.tsx`, `Loader.tsx`; `frontend/src/components/charts/SeverityChart.tsx`; `frontend/src/services/api.ts`, `frontend/src/services/websocket.service.ts`.
- Backend: `backend/app/api/routes/projects.py` -> `backend/app/projects/service.py`, `lifecycle.py`, `models.py`; persistence `backend/app/models/project.py`, `program.py`, `asset.py`, `finding.py`, `scan_job.py`, `backend/app/core/database.py`.
- Policy/RBAC: `backend/app/core/permissions.py`, `backend/app/workspaces/permissions.py`, `backend/app/policies/authorization.py`, `scope_validator.py`, `exclusion_checker.py`, `rate_limits.py`; audit `backend/app/audit/logger.py`.
- Connected features: `features/programs/*`, `features/scope/*`, `features/assets/*`, `features/recon/*`, `features/web-vapt/*`, `features/api-vapt/*`, `features/network-vapt/*`, `features/findings/*`, `features/coverage/*`, `features/reports/*`.

## 5. EXAMPLE FLOW

1. An `owner` opens `/projects/new` -> `CreateProject.tsx` loads candidate programs from `GET /api/v1/programs` and their parsed scope via `features/programs/ScopeOverview.tsx` data source.
2. User enters name, dates, engagement type, selects a program and approved initial targets, and ticks the authorization confirmation.
3. `POST /api/v1/projects` travels through `frontend/src/services/api.ts` to `backend/app/api/routes/projects.py`; `backend/app/projects/service.py` calls `backend/app/policies/authorization.py` and `scope_validator.py` to verify program validity and target membership, and `backend/app/projects/lifecycle.py` sets initial status.
4. On success, app navigates to `ProjectDetails.tsx`, which loads `GET /api/v1/projects/{projectId}` and renders scope, asset, finding, and coverage summaries.
5. Operator clicks "Web VAPT" -> `features/web-vapt/WebVaptDashboard.tsx` with `projectId` in route/query; all subsequent scan requests are re-checked against `backend/app/policies/*`.
6. `frontend/src/services/websocket.service.ts` streams job progress back to `ProjectDetails.tsx`; `backend/app/audit/logger.py` records project creation, status changes, and scan launches.
