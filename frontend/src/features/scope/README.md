# Scope

## 1. PURPOSE

`frontend/src/features/scope` is the operator-facing **read and request layer** for authorized testing boundaries in BugHunter Pro. It displays allowed targets, excluded targets, and current authorization status so a tester can confirm what may be touched before launching recon or VAPT jobs. Critically, this module is **not** an enforcement boundary: every allow/exclude decision, redirect check, target resolution, and rate limit is authoritatively enforced in `backend/app/policies/*` (`scope_validator.py`, `authorization.py`, `exclusion_checker.py`, `redirect_validator.py`, `target_resolver.py`, `rate_limits.py`) and `backend/app/scanners/common/safety_checks.py`. The UI helps humans avoid mistakes; the backend prevents unauthorized traffic.

## 2. WHAT GOES HERE

All five files in this folder:

- `README.md` — this scope-boundary specification, UI-vs-backend responsibility split, and example flows.
- `ScopeManager.tsx` — main scope screen with program/project selector, search/filter by target type (`DOMAIN|WILDCARD|IP|CIDR|URL|API`), pagination, add/edit/remove target request forms (for authorized roles), diff/validation preview, and mandatory authorization-acknowledgment step.
- `AllowedTargets.tsx` — table/list of in-scope entries with target value, type, source program, included test categories, verification state, and safe `<code>` rendering; shows exclusion precedence warnings.
- `ExcludedTargets.tsx` — table of explicitly out-of-scope hosts, paths, IPs/CIDRs, or endpoints with reason and source (program policy vs. manual exclusion); clearly marked as blocking.
- `AuthorizationStatus.tsx` — authorization posture panel: active authorization document/reference, validity window, acknowledgement state, attached policy version, expiry warnings, and last validation result from `backend/app/policies/authorization.py`; read-only with links to `features/programs/ProgramPolicy.tsx`.

## 3. CONCEPT/LOGIC

**ScopeManager.tsx**
- **Input**: `workspaceId`, `programId`/`projectId`, target search/type filters, pagination, proposed target string/type/category, and explicit confirmation checkbox ("I confirm this target is covered by an active authorization").
- **Process**: `GET /api/v1/scope?workspaceId=&programId=&projectId=` -> merge `AllowedTargets.tsx` and `ExcludedTargets.tsx` views; optional `POST /api/v1/scope/targets` or `DELETE /api/v1/scope/targets/{id}` (request only) -> backend `scope_validator.py` and `exclusion_checker.py` validate before persisting; display validation errors inline.
- **Output**: current effective scope view and backend-confirmed add/edit/remove result.
- **Validations / security rules**: client-side normalization (trim, lowercase hostname, strip scheme/path where appropriate) is for preview only; backend `scope_validator.py` and `target_resolver.py` are authoritative. `owner`/`admin` gating from `backend/app/core/permissions.py`; backend re-checks. Never allow a UI-only checkbox to unlock scanning — it is an audit/UX gate, not security enforcement. Targets rendered as escaped `<code>` text, never executable links or `innerHTML`.

**AllowedTargets.tsx**
- **Input**: allowed-target DTOs, type filter, search, page/pageSize.
- **Process**: `DataTable.tsx` with server-side pagination/filtering and status badges from `backend/app/policies/scope_validator.py`; clicking a row may prefill a scan module's target selector.
- **Output**: readable allowed-target list with source and validation state.
- **Validations / security rules**: presence in this list never guarantees a specific payload is permitted — exclusions override allowances (`backend/app/policies/exclusion_checker.py`), and `backend/app/policies/redirect_validator.py` blocks redirect hops to out-of-scope hosts; show this caveat in the UI.

**ExcludedTargets.tsx**
- **Input**: exclusion DTOs, reason/source filters, pagination.
- **Process**: render blocked entries with reason and origin (program policy parsed by `backend/app/programs/scope_parser.py` or workspace-level exclusion); highlight matches when a user searches a target.
- **Output**: clear "do not test" list and match warnings.
- **Validations / security rules**: exclusions always take precedence over allowances in `backend/app/policies/exclusion_checker.py`; the UI must not offer a "force override" control; escaped text rendering.

**AuthorizationStatus.tsx**
- **Input**: active `programId`/`projectId`, authorization reference/version.
- **Process**: `GET /api/v1/scope/authorization-status` -> `backend/app/policies/authorization.py` evaluates validity window, signed acknowledgement, and policy version; render `VALID|EXPIRING|EXPIRED|MISSING|REVOKED` badge and expiry countdown.
- **Output**: unambiguous go/no-go authorization signal plus links to `features/programs/ProgramPolicy.tsx` and `features/scope/ScopeManager.tsx`.
- **Validations / security rules**: if status is not `VALID`, downstream scan pages must disable job launch buttons in the UI, while `backend/app/api/routes/*` and `backend/app/policies/authorization.py` reject any bypass request with `403`; timestamps/timezone consistent; no legal text injected as HTML.

All scope views implement loading, empty, and error/retry states and never display or accept scan credentials.

## 4. HOW IT CONNECTS

- Routes/layout/state: `frontend/src/app/routes.tsx`, `frontend/src/components/layout/MainLayout.tsx`, `frontend/src/context/README.md`.
- Shared UI/clients: `frontend/src/components/common/DataTable.tsx`, `Button.tsx`, `Input.tsx`, `Modal.tsx`, `Loader.tsx`; `frontend/src/services/api.ts`.
- Backend route: `backend/app/api/routes/scope.py` (aggregated by `backend/app/api/router.py`) -> `backend/app/core/permissions.py`, `backend/app/models/program.py`, `project.py`, `asset.py`, `backend/app/programs/scope_parser.py`.
- **Authoritative enforcement (UI is read/request only)**: `backend/app/policies/scope_validator.py`, `backend/app/policies/authorization.py`, `backend/app/policies/exclusion_checker.py`, `backend/app/policies/redirect_validator.py`, `backend/app/policies/target_resolver.py`, `backend/app/policies/rate_limits.py`, `backend/app/scanners/common/safety_checks.py`; audit `backend/app/audit/logger.py`.
- Consumers of scope state: `frontend/src/features/recon/*`, `web-vapt/*`, `api-vapt/*`, `network-vapt/*`, `workbench/*`, `features/dashboard/components/ScopeHealthWidget.tsx`, `features/projects/CreateProject.tsx`.

## 5. EXAMPLE FLOW

1. Operator opens `/scope` -> `ScopeManager.tsx` calls `GET /api/v1/scope?programId=...` via `frontend/src/services/api.ts`.
2. `backend/app/api/routes/scope.py` checks workspace RBAC (`backend/app/core/permissions.py`) and returns allowed/excluded entries plus authorization metadata from `backend/app/programs/scope_parser.py`.
3. `AuthorizationStatus.tsx` calls `GET /api/v1/scope/authorization-status`; `backend/app/policies/authorization.py` verifies the active authorization window and returns `VALID` (or blocks with expiry/revocation details).
4. Operator enters a candidate target in `ScopeManager.tsx`; local normalization previews the value, and `POST /api/v1/scope/targets` asks `backend/app/policies/scope_validator.py` and `exclusion_checker.py` to validate before any record is saved.
5. Operator ticks the authorization confirmation and navigates to `features/web-vapt/XSSAnalysis.tsx`; that page disables launch unless `AuthorizationStatus` is `VALID`.
6. When `POST /api/v1/web-vapt/xss` is submitted, `backend/app/api/routes/web_vapt.py` independently re-runs `scope_validator.py`, `exclusion_checker.py`, `redirect_validator.py`, `rate_limits.py`, and `authorization.py`; `backend/app/scanners/common/safety_checks.py` aborts on any mismatch, and `backend/app/audit/logger.py` records both allowed and denied attempts.
