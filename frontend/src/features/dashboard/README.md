# Dashboard

## 1. PURPOSE

`frontend/src/features/dashboard` provides the authenticated landing view of BugHunter Pro: a single operational picture of active projects, scope/authorization posture, scan jobs in flight, discovered assets, severity-ranked findings, and recent activity. It is deliberately a **read-heavy aggregation surface** — it never starts scans or changes authorization on its own, but surfaces what is in scope, what is running, and what needs triage so the operator can navigate into `features/scope`, `features/web-vapt`, `features/findings`, or `features/reports`.

## 2. WHAT GOES HERE

- `README.md` — this architecture, widget contract, and data-flow guide.
- `Dashboard.tsx` — main page composing KPI cards, charts, active-scan progress panel, recent findings, and recent activity; owns workspace/project selector, date-range filter, and refresh/polling lifecycle.
- `components/` — dashboard-specific widgets (currently empty; contract in `components/README.md`: `MetricCard.tsx`, `ScanStatusPanel.tsx`, `RecentFindingsWidget.tsx`, `ScopeHealthWidget.tsx`, `ActivityFeed.tsx`).
- `services/` — dashboard data fetch/aggregation helpers (currently empty; contract in `services/README.md`: `dashboardApi.service.ts`, `dashboardMetrics.service.ts`, `index.ts`).

## 3. CONCEPT/LOGIC

**Input** — authenticated user with workspace membership, selected `:workspaceId`/`:projectId`, date-range and severity filters, and live job events from `frontend/src/services/websocket.service.ts`.

**Process** — `Dashboard.tsx` resolves the active workspace from `frontend/src/context` / `frontend/src/store`, calls `dashboard/services/dashboardApi.service.ts` -> `GET /api/v1/dashboard/overview?workspaceId=&projectId=&range=`, and merges cached REST state with WebSocket job progress. Data is normalized in `dashboard/services/dashboardMetrics.service.ts` into KPI values (in-scope targets, active jobs, open findings by severity, coverage percentage) and chart series. Widgets are rendered with `frontend/src/components/common/*` and `frontend/src/components/charts/*`, with links to detail pages.

**Output** — responsive dashboard with loading skeletons, explicit empty state ("No projects or in-scope targets yet"), permission-aware hidden sections, and actionable error/retry banners.

**Validations / security rules**
- RBAC gating: widget visibility and values are filtered by the backend using `backend/app/core/permissions.py` and `backend/app/workspaces/permissions.py`; `viewer` roles see metrics but no launch/acknowledge actions; the UI must not assume hidden data is secret — the backend enforces authorization on every query.
- Widgets consume typed view models only; `dashboard/services/dashboardMetrics.service.ts` is the single place where backend counters and series are shaped for `MetricCard.tsx`, `ScanStatusPanel.tsx`, `RecentFindingsWidget.tsx`, `ScopeHealthWidget.tsx`, and `ActivityFeed.tsx`.
- No target names, hostnames, or finding titles are injected as HTML; all rendered as escaped React text, URLs validated to internal paths.
- Severity badges derive from `backend/app/findings/severity.py` (Critical/High/Medium/Low/Info with CVSS) rather than client guesswork.
- Pagination on recent findings/activity tables is server-side; limit page size and avoid dumping full payloads or raw HTTP responses onto the dashboard.
- WebSocket subscriptions are scoped to the authenticated workspace/jobs on `frontend/src/services/websocket.service.ts`; unsubscribe on unmount; reconnect with backoff and fall back to REST polling.
- Timestamps rendered in a consistent timezone; no PII/credentials or secrets in dashboard state.
- Widget-level error isolation: a failing activity or job-progress request must not blank the entire overview; each widget renders its own `Loader.tsx` and retry CTA.
- Workspace switching aborts in-flight requests (`AbortController`) and clears in-memory metrics to prevent leaking another tenant's counts across views.

## 4. HOW IT CONNECTS

- Route: `frontend/src/app/routes.tsx` renders `Dashboard.tsx` inside `frontend/src/components/layout/MainLayout.tsx` after auth guard from `frontend/src/app/providers.tsx`.
- Feature-local: `frontend/src/features/dashboard/components/*`, `frontend/src/features/dashboard/services/*`.
- Shared UI: `frontend/src/components/common/DataTable.tsx`, `Button.tsx`, `Loader.tsx`; `frontend/src/components/charts/SeverityChart.tsx`, `VulnerabilityChart.tsx`, `AssetChart.tsx`; `frontend/src/components/layout/ConsolePanel.tsx`.
- Shared clients: `frontend/src/services/api.ts`, `frontend/src/services/websocket.service.ts`, `frontend/src/context/README.md`, `frontend/src/store/README.md`.
- Backend: `backend/app/api/routes/dashboard.py` -> `backend/app/core/database.py` and models `backend/app/models/project.py`, `workspace.py`, `asset.py`, `finding.py`, `scan_job.py`; aggregates from `backend/app/jobs/job_status.py`, `backend/app/findings/service.py`, `backend/app/coverage/coverage_matrix.py`, `backend/app/audit/logger.py`.
- Security: `backend/app/core/permissions.py`, `backend/app/workspaces/permissions.py`, `backend/app/policies/authorization.py`, `backend/app/policies/scope_validator.py` (for scope-health counters); API aggregation via `backend/app/api/router.py` -> `backend/app/main.py`.

## 5. EXAMPLE FLOW

1. After login, `frontend/src/app/routes.tsx` mounts `Dashboard.tsx`; auth context supplies the active workspace.
2. `Dashboard.tsx` calls `dashboard/services/dashboardApi.service.ts` -> `GET /api/v1/dashboard/overview` via `frontend/src/services/api.ts`.
3. `backend/app/api/routes/dashboard.py` enforces workspace RBAC (`backend/app/core/permissions.py`) and aggregates counts from `backend/app/models/*`, `backend/app/jobs/job_status.py`, `backend/app/findings/service.py`, and `backend/app/coverage/coverage_matrix.py`.
4. `dashboardMetrics.service.ts` normalizes the response; `SeverityChart.tsx` and `MetricCard.tsx` render severity totals and coverage, while `DataTable.tsx` renders recent findings with CVSS badges from `backend/app/findings/severity.py`.
5. `frontend/src/services/websocket.service.ts` subscribes to active job channels; as `backend/app/jobs/worker.py` emits progress, `ScanStatusPanel.tsx` updates a progress bar without a full reload.
6. Operator clicks a finding -> `features/findings/FindingDetails.tsx`, or clicks a scope warning -> `features/scope/AuthorizationStatus.tsx`, where scope enforcement is explained and managed.
7. `backend/app/audit/logger.py` records dashboard-driven navigation and any cancel-job action (subject to `backend/app/core/permissions.py` and `backend/app/policies/rate_limits.py`), which then appears in `ActivityFeed.tsx` on the next refresh.
