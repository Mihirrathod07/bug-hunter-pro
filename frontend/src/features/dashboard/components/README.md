# Dashboard Components

## 1. PURPOSE

`frontend/src/features/dashboard/components` holds dashboard-only widgets composed by `frontend/src/features/dashboard/Dashboard.tsx`. These widgets translate backend overview metrics into compact cards, charts, status bars, and feeds while keeping data fetching in `frontend/src/features/dashboard/services`. Separating them from `frontend/src/components/common` and `frontend/src/components/charts` lets the dashboard evolve its layout and KPI vocabulary without affecting scan or findings pages.

This folder currently contains only `README.md`. The file list below defines the exact contracts to implement later; no `.tsx` files are created in this phase.

## 2. WHAT GOES HERE

- `README.md` — this widget contract, validation/security guide, and connection map.

Planned widgets:
- `MetricCard.tsx` — single KPI (e.g. "In-scope targets", "Active scans", "Critical findings", "Coverage %") with `label`, `value`, `delta`, `tone`, `loading`, `href` props; click-through restricted to internal routes.
- `ScanStatusPanel.tsx` — live list of Celery scan jobs (job ID, module, target, status `QUEUED|RUNNING|COMPLETED|FAILED|CANCELLED`, percent progress, ETA) fed by `frontend/src/services/websocket.service.ts`; exposes cancel only when RBAC permits and shows queued/empty/error states.
- `RecentFindingsWidget.tsx` — compact `frontend/src/components/common/DataTable.tsx` of the latest findings with severity badge, CVSS score, target, status, and link to `features/findings/FindingDetails.tsx`; server-side pagination/filter controls.
- `ScopeHealthWidget.tsx` — read-only summary of allowed/excluded targets and authorization document expiry from `backend/app/api/routes/scope.py`; warns when authorization is near expiry or unverified but never grants permission itself.
- `ActivityFeed.tsx` — chronological audit/activity entries from `backend/app/audit/logger.py`, showing actor, action, target, and timestamp with pagination.
- `DashboardFilters.tsx` — workspace/project selector and date-range/severity filter bar; updates query state without mutating backend data.
- `index.ts` — barrel exports for `Dashboard.tsx`.

## 3. CONCEPT/LOGIC

**Input** — typed view-model props produced by `frontend/src/features/dashboard/services/dashboardMetrics.service.ts`; loading/error flags and callbacks (`onFilterChange`, `onCancelJob`, `onNavigate`). Widgets perform no direct API calls except optional subscription wiring delegated to the parent page or `services/`.

**Process** — Each widget renders a deterministic state machine: `loading` -> `error` (retry CTA) -> `empty` (guidance to create a project/confirm scope) -> `data`. `ScanStatusPanel.tsx` merges WebSocket progress events into job rows and de-duplicates by `jobId`. `RecentFindingsWidget.tsx` and `ActivityFeed.tsx` render only server-paginated slices and pass filter/pagination changes upward.

**Output** — accessible, responsive KPI/chart/status UI with explicit states and navigational links.

**Validations / security rules**
- Pure presentation: no token handling, no `localStorage`, no direct scan triggering without parent confirmation and backend policy checks (`backend/app/policies/scope_validator.py`, `authorization.py`).
- All target names, payload snippets, usernames, and audit messages are escaped React text; never `innerHTML`/`dangerouslySetInnerHTML`, and never construct clickable `href` directly from a target string (reject `javascript:` and external open-redirect URLs).
- Severity badges/colors must come from `backend/app/findings/severity.py` via typed view models, not ad-hoc string matching.
- Action buttons (e.g. cancel job) are hidden/disabled unless the backend permission set from `backend/app/core/permissions.py` / `backend/app/workspaces/permissions.py` includes it; backend re-enforces on the endpoint.
- Avoid leaking full raw payloads or credentials in tooltips/console logs; truncate long strings safely.

## 4. HOW IT CONNECTS

- Used by: `frontend/src/features/dashboard/Dashboard.tsx`.
- Data providers: `frontend/src/features/dashboard/services/dashboardApi.service.ts`, `dashboardMetrics.service.ts`, `frontend/src/services/api.ts`, `frontend/src/services/websocket.service.ts`.
- Shared primitives: `frontend/src/components/common/DataTable.tsx`, `Button.tsx`, `Input.tsx`, `Loader.tsx`, `Modal.tsx`; `frontend/src/components/charts/SeverityChart.tsx`, `VulnerabilityChart.tsx`, `AssetChart.tsx`.
- Backend sources: `backend/app/api/routes/dashboard.py`, `backend/app/api/routes/scope.py`, `backend/app/api/routes/findings.py`, `backend/app/jobs/job_status.py`, `backend/app/audit/logger.py`, `backend/app/models/*`, `backend/app/core/permissions.py`.
- Navigation targets: `frontend/src/features/scope/AuthorizationStatus.tsx`, `features/findings/FindingDetails.tsx`, `features/projects/ProjectDetails.tsx`.

## 5. EXAMPLE FLOW

1. `Dashboard.tsx` fetches the overview via `dashboardApi.service.ts` and passes normalized KPI props into `MetricCard.tsx` and `SeverityChart.tsx`.
2. `ScopeHealthWidget.tsx` receives authorization status and allowed/excluded counts from `GET /api/v1/scope/status`; if the authorization document is expired it shows a warning linking to `features/scope/AuthorizationStatus.tsx`.
3. `frontend/src/services/websocket.service.ts` emits a `job.progress` event; `Dashboard.tsx` updates its job state and `ScanStatusPanel.tsx` re-renders the progress bar for that `jobId` without duplicating rows.
4. A completed job produces new findings; `RecentFindingsWidget.tsx` refreshes its server-paginated page from `GET /api/v1/findings`, displaying severity badges derived from `backend/app/findings/severity.py`.
5. User changes date range in `DashboardFilters.tsx`; `Dashboard.tsx` refetches with updated query parameters and all widgets transition through `loading` -> `data` or `empty`.
6. If an API call fails with `403`, `MetricCard.tsx` and `DataTable.tsx` areas are replaced by a sanitized permission error; actions are disabled according to `backend/app/core/permissions.py`.
