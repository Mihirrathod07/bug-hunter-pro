# Programs

## 1. PURPOSE

`frontend/src/features/programs` presents bug bounty and VAPT program definitions: the rules of engagement, disclosure policy, reward/contact metadata, and the program's declared scope as parsed from program policy documents. Programs establish **what the client has authorized**; this UI is a read/interpretation layer that helps operators understand the authorization before any testing module is invoked. It does not grant permission itself — authoritative scope decisions are made by `backend/app/policies/*` and `backend/app/programs/scope_parser.py`.

## 2. WHAT GOES HERE

All five files in this folder:

- `README.md` — this program/policy contract and enforcement mapping guide.
- `ProgramList.tsx` — searchable, filterable, paginated table/cards of programs visible in the active workspace with status (`ACTIVE|PAUSED|EXPIRED`), platform/link, scope size, and authorized date range; create/edit CTA for `owner`/`admin`.
- `ProgramDetails.tsx` — program overview (name, organization, description, authorization window, points of contact, linked projects/workspaces, scope summary, quick links to `ScopeOverview.tsx` and `ProgramPolicy.tsx`).
- `ProgramPolicy.tsx` — rendered rules of engagement, safe-harbor terms, disclosure requirements, prohibited techniques (e.g. DoS/social engineering), rate limits, and policy version/history; parsed from `backend/app/programs/policy_parser.py`.
- `ScopeOverview.tsx` — read-only view of in-scope and out-of-scope entries with wildcard/domain/IP types, exclusion reasons, and validation status; links to `features/scope/ScopeManager.tsx` for authoritative authorization status.

## 3. CONCEPT/LOGIC

**ProgramList.tsx**
- **Input**: active workspace ID, search string, status filter, page/pageSize.
- **Process**: `GET /api/v1/programs?workspaceId=&search=&status=&page=` -> `DataTable.tsx`; select program -> `features/programs/ProgramDetails.tsx`.
- **Output**: paginated program list with status badges and explicit empty/error/loading states.
- **Validations / security rules**: backend filters by workspace membership and RBAC (`backend/app/core/permissions.py`); create/edit only for `owner`/`admin`; program URLs validated (only `https://` external links, `rel="noopener noreferrer"`, no `javascript:`); program names rendered as escaped text.

**ProgramDetails.tsx**
- **Input**: `:programId` route param.
- **Process**: `GET /api/v1/programs/{programId}` backed by `backend/app/programs/service.py` and `backend/app/models/program.py`; displays authorization window, contacts, linked scope summary, and navigation.
- **Output**: structured program overview with clear "authorization expired / upcoming" notices.
- **Validations / security rules**: never treat a displayed program as scope approval; UI explicitly points to `features/scope/AuthorizationStatus.tsx` and `backend/app/policies/authorization.py`; contact emails rendered as safe `mailto:` only after validation; loading/404/403 states handled.

**ProgramPolicy.tsx**
- **Input**: `:programId`, optional `version` selector.
- **Process**: `GET /api/v1/programs/{programId}/policy` returning parsed sections from `backend/app/programs/policy_parser.py` (allowed testing windows, prohibited actions, disclosure SLA, rate limits).
- **Output**: versioned, readable policy with last-updated timestamp and acknowledgment checkbox where required.
- **Validations / security rules**: parsed policy text is rendered as escaped React text (no `dangerouslySetInnerHTML` from uploaded policy documents); acknowledgment is recorded by the backend for audit (`backend/app/audit/logger.py`) and is not a substitute for `backend/app/policies/scope_validator.py`; never show unredacted private keys/credentials contained in uploaded documents.

**ScopeOverview.tsx**
- **Input**: `:programId`, scope-type filter (domain/wildcard/IP/CIDR/URL/API), include/exclude toggle, pagination/search.
- **Process**: `GET /api/v1/programs/{programId}/scope` from `backend/app/programs/scope_parser.py`; shows in-scope entries, exclusions from `backend/app/policies/exclusion_checker.py`, and validation flags from `backend/app/policies/scope_validator.py`.
- **Output**: filterable scope table plus link to `features/scope/ScopeManager.tsx`.
- **Validations / security rules**: read-only preview; any "Start test" action must still pass scope confirmation and backend policy validation; targets rendered as `<code>` text, never clickable raw URLs or `innerHTML`.

## 4. HOW IT CONNECTS

- Routes/layout/state: `frontend/src/app/routes.tsx`, `frontend/src/components/layout/MainLayout.tsx`, `frontend/src/context/README.md`.
- Shared UI: `frontend/src/components/common/DataTable.tsx`, `Button.tsx`, `Input.tsx`, `Modal.tsx`, `Loader.tsx`.
- Shared clients: `frontend/src/services/api.ts`, `frontend/src/services/auth.service.ts`.
- Backend: `backend/app/api/routes/programs.py` -> `backend/app/programs/service.py`, `models.py`, `policy_parser.py`, `scope_parser.py`; persistence `backend/app/models/program.py`, `backend/app/core/database.py`; RBAC `backend/app/core/permissions.py`, `backend/app/workspaces/permissions.py`.
- Authoritative enforcement: `backend/app/policies/scope_validator.py`, `authorization.py`, `exclusion_checker.py`, `target_resolver.py`, `rate_limits.py`; audit `backend/app/audit/logger.py`.
- Downstream UI: `features/scope/*` (authoritative authorization status display), `features/projects/CreateProject.tsx` (program selection), `features/web-vapt/*`, `features/recon/*`, `features/network-vapt/*`, `features/api-vapt/*`.

## 5. EXAMPLE FLOW

1. Operator opens `/programs`; `ProgramList.tsx` calls `GET /api/v1/programs?workspaceId=...`, and `backend/app/api/routes/programs.py` checks workspace RBAC via `backend/app/core/permissions.py`.
2. Operator selects a program -> `ProgramDetails.tsx` calls `GET /api/v1/programs/{programId}`, showing the authorization window and policy version.
3. `ProgramPolicy.tsx` loads `GET /api/v1/programs/{programId}/policy`; `backend/app/programs/policy_parser.py` returns parsed sections, rendered as escaped text with a policy-acknowledgment action logged by `backend/app/audit/logger.py`.
4. `ScopeOverview.tsx` calls `GET /api/v1/programs/{programId}/scope` from `backend/app/programs/scope_parser.py`, displaying in-scope domains and exclusions alongside `backend/app/policies/scope_validator.py` validation flags.
5. Operator clicks through to `features/scope/AuthorizationStatus.tsx` to confirm the active authorization record before any scan; when a scan is later requested, `backend/app/policies/authorization.py` and `scope_validator.py` re-verify the program's window and target list regardless of what the UI displayed.
