# Dashboard Services

## 1. PURPOSE

`frontend/src/features/dashboard/services` will centralize all dashboard data retrieval and client-side metric normalization so `frontend/src/features/dashboard/Dashboard.tsx` and its widgets stay declarative. It defines the query parameters, response shapes, caching/refresh rules, and WebSocket subscription helpers for the overview page, ensuring that every request goes through the shared authenticated `frontend/src/services/api.ts` client and respects workspace RBAC.

This folder currently contains only `README.md`. The contracts below specify the files to add when implementation begins; no `.ts` files are modified now.

## 2. WHAT GOES HERE

- `README.md` — this service contract, caching/error rules, and backend map.

Planned modules:
- `dashboardApi.service.ts` — typed fetchers: `getOverview({ workspaceId, projectId, from, to }) -> GET /api/v1/dashboard/overview`, `getActiveJobs() -> GET /api/v1/jobs?status=QUEUED,RUNNING`, `getRecentFindings({ page, pageSize, severity }) -> GET /api/v1/findings`, `getRecentActivity({ page, pageSize }) -> GET /api/v1/audit/logs`; returns AbortSignal-capable promises and normalized errors from `backend/app/core/exceptions.py`.
- `dashboardMetrics.service.ts` — pure transformation from backend DTOs to widget view models: KPI totals, severity distribution for `SeverityChart.tsx`, coverage percentage from `backend/app/coverage/coverage_matrix.py`, scope-expiry countdown, and job progress merge (`jobId` keyed, latest event wins).
- `dashboardRealtime.service.ts` — thin wrapper over `frontend/src/services/websocket.service.ts` to subscribe/unsubscribe to workspace job topics with reconnect backoff and a REST fallback poll.
- `index.ts` — barrel exports for `Dashboard.tsx`.

## 3. CONCEPT/LOGIC

**Input** — filter state (workspaceId, projectId, date range, severity), pagination state, and live job progress events.

**Process** — `dashboardApi.service.ts` calls `frontend/src/services/api.ts` with `credentials: 'include'` and `AbortController` to cancel stale requests when filters change. `dashboardMetrics.service.ts` computes derived values (e.g. open findings grouped by `Critical/High/Medium/Low/Info` using `backend/app/findings/severity.py` labels; coverage = tested in-scope assets / total in-scope assets) without duplicating business logic. `dashboardRealtime.service.ts` bridges WebSocket events into the same normalized job shape returned by REST, preventing flicker or duplicate rows.

**Output** — typed view models for `MetricCard.tsx`, `SeverityChart.tsx`, `ScanStatusPanel.tsx`, `RecentFindingsWidget.tsx`, `ScopeHealthWidget.tsx`, and `ActivityFeed.tsx`.

**Validations / security rules**
- Never cache sensitive findings/targets in `localStorage`; keep response data in memory and clear it on workspace switch or logout (`frontend/src/context`, `frontend/src/store`).
- Always pass workspace/project filters to the backend; the backend enforces tenant isolation via `backend/app/core/permissions.py` and `backend/app/workspaces/permissions.py` — the client is never an authorization boundary.
- Single-flight/debounced refresh to avoid hammering `/api/v1/dashboard/overview`; honor `429`/`Retry-After` from `backend/app/policies/rate_limits.py`.
- Do not log raw responses (which may include target hostnames or payloads) to the browser console in production builds.
- Normalize 401 by delegating to `frontend/src/services/auth.service.ts` refresh flow rather than showing raw auth failures in widgets.
- Protect against duplicate WebSocket event handling using monotonic sequence numbers or timestamps from `backend/app/jobs/job_status.py`.

## 4. HOW IT CONNECTS

- Consumer: `frontend/src/features/dashboard/Dashboard.tsx`, `frontend/src/features/dashboard/components/*`.
- Shared clients: `frontend/src/services/api.ts`, `frontend/src/services/websocket.service.ts`, `frontend/src/services/auth.service.ts`, `frontend/src/context/README.md`.
- Types: `frontend/src/types/README.md`, `frontend/src/features/auth/types/*` for user/role context.
- Backend: `backend/app/api/routes/dashboard.py`, `backend/app/api/routes/jobs` equivalents in `backend/app/jobs/job_status.py` / `backend/app/api/router.py`, `backend/app/api/routes/findings.py`, `backend/app/api/routes/scope.py`, `backend/app/audit/logger.py`; aggregations in `backend/app/findings/service.py`, `backend/app/findings/severity.py`, `backend/app/coverage/coverage_matrix.py`, `backend/app/jobs/queue.py`.
- Security: `backend/app/core/permissions.py`, `backend/app/workspaces/permissions.py`, `backend/app/policies/rate_limits.py`, `backend/app/core/exceptions.py`.

## 5. EXAMPLE FLOW

1. `Dashboard.tsx` mounts with `workspaceId` from `frontend/src/context` and calls `dashboardApi.service.ts.getOverview()`.
2. `api.ts` sends `GET /api/v1/dashboard/overview?workspaceId=...` with the access token; `backend/app/api/routes/dashboard.py` verifies workspace membership via `backend/app/core/permissions.py`.
3. Backend aggregates counts from `backend/app/models/project.py`, `asset.py`, `scan_job.py`, `finding.py`, `backend/app/coverage/coverage_matrix.py`, and `backend/app/audit/logger.py`.
4. `dashboardMetrics.service.ts` maps the response into KPI props and severity distribution; `Dashboard.tsx` passes them to `MetricCard.tsx` and `SeverityChart.tsx`.
5. `dashboardRealtime.service.ts` subscribes through `frontend/src/services/websocket.service.ts` to `/ws/v1/...` job events; incoming progress from `backend/app/jobs/worker.py` merges into `ScanStatusPanel.tsx` state.
6. User changes the date range -> prior request is aborted via `AbortController`, new query runs, and empty/error states are rendered explicitly; on logout, in-memory cache is cleared.
