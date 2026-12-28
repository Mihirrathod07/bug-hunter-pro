# API Routes (`backend/app/api/routes`)

## 1. PURPOSE
This folder contains the FastAPI route modules that make up the BugHunter Pro `/api/v1` surface. Each file owns one resource/domain area and maps HTTP requests to domain services.

Routes are thin: they validate input, enforce auth/RBAC, invoke policy gates for any target-facing action, emit audit events for mutations, and delegate work. **No route may directly perform outbound scanning**; scan/report execution is enqueued through `jobs/queue.py` after scope, exclusion, rate-limit, and authorization-proof checks pass.

## 2. WHAT GOES HERE
| File | Endpoints (representative) | Request/response shapes | Delegates to |
|---|---|---|---|
| `auth.py` | `POST /auth/register`, `POST /auth/login`, `POST /auth/refresh`, `POST /auth/logout`, `POST /auth/password/forgot`, `POST /auth/password/reset`, `GET /auth/me` | Login/register request `{email, password, ...}`; token response `{access_token, refresh_token, token_type, expires_in}`; current-user profile response. | `app/auth/` service, `core/security.py` (hash/JWT), `core/database.py`, `audit/` (login/logout events). |
| `users.py` | `GET /users/me`, `PATCH /users/me`, `GET /users/{id}` (admin), `GET /workspaces/{wid}/users` | Profile update `{name, avatar, timezone}`; user response `{id, email, name, roles, status}`. | `app/users/` service, `core/permissions.py` for admin/list access. |
| `dashboard.py` | `GET /dashboard/summary`, `GET /dashboard/recent-activity`, `GET /dashboard/metrics` (scoped by workspace/project) | Query `{workspace_id, project_id?, range}`; response with counts (assets, findings by severity, jobs running, coverage %), recent audit/job items. | `app/coverage/`, `app/findings/`, `app/jobs/`, `app/audit/` read services. |
| `workspaces.py` | `POST /workspaces`, `GET /workspaces`, `GET /workspaces/{id}`, `PATCH /workspaces/{id}`, `POST /workspaces/{id}/members`, `DELETE /workspaces/{id}/members/{user_id}` | Workspace `{name, slug, settings}`; membership `{user_id/email, role}`; responses include workspace + role. | `app/workspaces/` service, `core/permissions.py` (workspace admin), `audit/`. |
| `programs.py` | `POST /programs`, `GET /programs`, `GET /programs/{id}`, `PATCH /programs/{id}`, `DELETE /programs/{id}` | Program `{name, platform, policy_url, notes, workspace_id}`; list filters by workspace. | `app/programs/` service, `audit/`. |
| `projects.py` | `POST /projects`, `GET /projects`, `GET /projects/{id}`, `PATCH /projects/{id}`, `POST /projects/{id}/authorization-proof` | Project `{name, program_id, workspace_id, status, targets_summary}`; authorization proof metadata `{type, issuer, reference, valid_from, valid_to, file_ref}`. | `app/projects/` service, `app/evidence/` for proof artifacts, `policies/` proof checks, `audit/`. |
| `scope.py` | `GET /projects/{id}/scope`, `POST /projects/{id}/scope/rules`, `PATCH /scope/rules/{rule_id}`, `DELETE /scope/rules/{rule_id}`, `POST /projects/{id}/scope/check` | Scope rule `{type: domain|cidr|url|ip_range, pattern, action: allow|deny, notes}`; check request `{target}` → `{in_scope, matched_rule, excluded, reason}`. | `app/policies/scope_validator.py`, project/scope service, `audit/`. |
| `assets.py` | `GET /projects/{id}/assets`, `POST /projects/{id}/assets`, `GET /assets/{id}`, `PATCH /assets/{id}`, `POST /projects/{id}/assets/import` | Asset `{type, value, source, tags, metadata}`; filters by type/tag/source; import payload (file/ref). | `app/assets/` service, `app/integrations/` import adapters, `audit/`. |
| `recon.py` | `POST /projects/{id}/recon/jobs`, `GET /projects/{id}/recon/jobs`, `GET /recon/jobs/{job_id}`, `GET /projects/{id}/recon/results` | Recon job request `{targets, profile, passive_only}`; job response `{job_id, status}`; results list discovered assets/subdomains. | `policies/scope_validator.py`, `policies/rate_limits.py`, `jobs/queue.py`, `scanners/recon/` (via worker), `assets/`. |
| `web_vapt.py` | `POST /projects/{id}/web-vapt/scans`, `GET /web-vapt/scans/{job_id}`, `GET /projects/{id}/web-vapt/scans`, `POST /web-vapt/scans/{job_id}/cancel` | Scan request `{target_url, profile, depth, auth_context_ref?, allowed_tests[]}`; response `{job_id, status, target, queued_at}`. | `policies/scope_validator.py`, `policies/rate_limits.py`, authorization proof check, `jobs/queue.py`, `scanners/web/`, `audit/`. |
| `api_vapt.py` | `POST /projects/{id}/api-vapt/scans`, `GET /api-vapt/scans/{job_id}`, `GET /projects/{id}/api-vapt/scans` | Scan request `{base_url, spec_url_or_file, auth_scheme_ref, profile}`; job status/summary response. | `policies/` (scope/rate/auth-proof), `jobs/queue.py`, `scanners/api/`, `audit/`. |
| `network_vapt.py` | `POST /projects/{id}/network-vapt/scans`, `GET /network-vapt/scans/{job_id}`, `GET /projects/{id}/network-vapt/scans` | Scan request `{targets[], ports/profile, safe_mode}`; targets must resolve to in-scope assets/ranges. | `policies/` (scope/rate/auth-proof), `jobs/queue.py`, `scanners/network/`, `audit/`. |
| `findings.py` | `GET /projects/{id}/findings`, `GET /findings/{id}`, `POST /findings`, `PATCH /findings/{id}`, `POST /findings/{id}/status`, `POST /findings/{id}/evidence` | Finding `{title, severity, status, asset_id, cwe, cvss, description, impact, remediation, repro_steps}`; status transition `{status, comment}`. | `app/findings/` service, `app/evidence/`, `audit/` (all mutations/status changes). |
| `evidence.py` | `POST /evidence/upload`, `GET /evidence/{id}`, `GET /findings/{id}/evidence`, `DELETE /evidence/{id}` | Multipart upload or metadata `{finding_id, type, filename, content_type}`; response includes storage ref, hash, size. | `app/evidence/` service, storage backend, `core/permissions.py`, `audit/`. |
| `reports.py` | `POST /projects/{id}/reports`, `GET /reports/{id}`, `GET /projects/{id}/reports`, `GET /reports/{id}/download` | Report request `{template, format: html|pdf|docx, scope_sections[], include_evidence}`; response `{report_id/job_id, status, download_url}`. | `app/reporting/`, `jobs/queue.py` for async generation, `audit/`. |
| `coverage.py` | `GET /projects/{id}/coverage`, `GET /projects/{id}/coverage/matrix`, `POST /projects/{id}/coverage/items` | Coverage item `{asset_id, surface, test_case, status: planned|in_progress|tested|blocked|skipped, notes}`; matrix aggregates by asset/test. | `app/coverage/` service, `audit/`. |
| `integrations.py` | `GET /integrations`, `POST /integrations/{name}/connect`, `POST /integrations/{name}/import`, `POST /integrations/webhooks`, `DELETE /integrations/{id}` | Connection/import payloads (API keys refs, file imports for Burp/Nuclei/Nmap/ZAP); webhook config `{url, events, secret_ref}`. | `app/integrations/` adapters, `core/security.py` (secret handling), `audit/`. |
| `settings.py` | `GET /settings`, `PATCH /settings`, `GET /workspaces/{id}/settings`, `PATCH /workspaces/{id}/settings` | Settings `{default_rate_limits, scan_defaults, notification_prefs, retention, theme_defaults}`. | `app/workspaces/`/settings service, `core/permissions.py` (admin), `audit/`. |
| `README.md` | (this file) | — | — |

## 3. CONCEPT/LOGIC
**Input**
- Authenticated HTTP requests with path/query/body parameters.
- Current user identity injected by `core/security.py` dependency.
- DB session injected by `core/database.py`.

**Process (common pattern)**
1. Validate request schema (Pydantic).
2. Authenticate (JWT) and authorize (RBAC + workspace/project ownership).
3. Load/validate referenced resources (project exists, belongs to workspace).
4. For scan/recon actions: call `policies/scope_validator.py` (allow + not excluded), verify authorization proof, call `policies/rate_limits.py`, then enqueue via `jobs/queue.py`.
5. For mutations: persist via domain service and emit audit event via `audit/`.
6. Return response schema.

**Output**
- Resource JSON, paginated lists, `202` job submissions, or safe error envelope.

**Validations / security rules**
- Public only: selected `auth.py` endpoints; all others require valid JWT.
- RBAC per action (read/write/admin/scan-run). Deny by default.
- Scope check mandatory before any recon/web/api/network scan or any target-touching job.
- Rate limits enforced per workspace/project/target; return 429 with retry metadata.
- Authorization proof required for active scan projects; missing proof blocks enqueue.
- File uploads (evidence/import) validated for size/type; stored with safe names/hashes.
- Audit event on every mutation: create/update/delete/enqueue/import/export/login/logout.

## 4. HOW IT CONNECTS
- **`app/api/router.py`** includes every module in this folder and mounts them under `/api/v1`.
- **`core/security.py`** → auth dependency used by all protected routes.
- **`core/permissions.py`** → RBAC guards per route.
- **`core/database.py`** → DB session dependency.
- **`core/exceptions.py`** → typed errors mapped to HTTP responses.
- **`policies/scope_validator.py` & `policies/rate_limits.py`** → mandatory gates for `scope.py` check and all scan-launch routes (`recon.py`, `web_vapt.py`, `api_vapt.py`, `network_vapt.py`).
- **`jobs/queue.py`** → receives scan/report jobs; **`jobs/worker.py`** executes them.
- **`audit/`** → receives mutation events from routes.
- **`frontend/src/services/api.ts`** → calls these endpoints; keep paths/shapes stable.

## 5. EXAMPLE FLOW
1. Frontend sends `POST /api/v1/projects/{project_id}/web-vapt/scans` with `{target_url, profile}`.
2. `web_vapt.py` validates the body, resolves current user (`core/security.py`), and checks `scan:run` (`core/permissions.py`).
3. It loads the project and scope rules, calls `policies/scope_validator.py` to confirm `target_url` is allowed and not excluded, verifies authorization proof exists, then calls `policies/rate_limits.py`.
4. On pass, it emits an audit event (`action=web_scan_enqueued`, target, actor, request_id) and calls `jobs/queue.py.enqueue_web_scan(...)`.
5. It returns `202 {job_id, status:"queued"}`; the frontend polls `GET /api/v1/web-vapt/scans/{job_id}` for status until the worker completes and findings appear via `findings.py`.
