# Workspaces

## 1. PURPOSE

`frontend/src/features/workspaces` manages the top-level collaboration boundary of BugHunter Pro. A workspace groups a team, its programs/projects, assets, scope, findings, evidence, and reports, and is the unit used for RBAC and data isolation. These screens let users switch workspaces, view/configure workspace metadata, and manage team membership and roles — never bypassing the server-side authorization checks that govern access to scoped security testing.

## 2. WHAT GOES HERE

All four files in this folder:

- `README.md` — this workspace/team contract, permission model, and integration guide.
- `WorkspaceList.tsx` — list/switcher of workspaces the authenticated user belongs to, with name, slug, role badge, member count, project count, creation CTA for eligible users, and empty/limited-access states.
- `WorkspaceDetails.tsx` — workspace settings/overview (name, description, owner, default scope/program associations, authorization status summary, retention/security settings) with edit form gated to `owner`/`admin` and a dangerous delete/archive flow behind confirmation.
- `TeamManagement.tsx` — team roster and role management: invite/remove members, assign `owner`/`admin`/`operator`/`analyst`/`viewer` roles, pending invitations, and role permission matrix display.

## 3. CONCEPT/LOGIC

**WorkspaceList.tsx**
- **Input**: authenticated user's workspace memberships from `frontend/src/context` / `GET /api/v1/workspaces`, optional create-workspace form.
- **Process**: fetch -> `DataTable.tsx` or card grid; selecting a workspace updates active workspace in `frontend/src/context`/`frontend/src/store` and refetches workspace-scoped data (dashboard, scope, projects).
- **Output**: active workspace context consumed by every other feature page.
- **Validations / security rules**: backend returns only memberships the user is authorized to see (`backend/app/workspaces/repository.py`, `permissions.py`); client never guesses IDs to escalate; creation gated by backend role policy; slugs/names rendered as escaped text; switching workspace clears stale findings/targets cached in memory.

**WorkspaceDetails.tsx**
- **Input**: `:workspaceId`, editable metadata, confirmation text for archive/delete.
- **Process**: `GET /api/v1/workspaces/{workspaceId}` -> form -> `PATCH /api/v1/workspaces/{workspaceId}`; `DELETE`/archive triggers destructive-action modal.
- **Output**: updated workspace metadata reflected in `frontend/src/components/layout/Header.tsx`/`Sidebar.tsx` and child views.
- **Validations / security rules**: `owner`/`admin` required; backend enforces in `backend/app/workspaces/permissions.py`; authorization/scope summary is read-only (authoritative scope lives in `features/scope` and `backend/app/policies/*`); no raw authorization documents or secrets displayed; type-to-confirm modal for deletion; all fields escaped.

**TeamManagement.tsx**
- **Input**: `:workspaceId`, member search/role filter, invite email + role, role-change selection, remove-member confirmation.
- **Process**: `GET /api/v1/workspaces/{workspaceId}/members`, `POST .../invitations`, `PATCH .../members/{userId}`, `DELETE .../members/{userId}`; role matrix displayed from a static description matching `backend/app/workspaces/permissions.py`.
- **Output**: updated membership and pending invitations, recorded in `backend/app/audit/logger.py`.
- **Validations / security rules**: only `owner`/`admin` may mutate; cannot remove/demote the last `owner`; invited email validated by `backend/app/users/schemas.py`; invitations are single-use and expiring (`backend/app/auth/email_verification.py` pattern); role escalation cannot be performed by a lower role; user-provided names/emails escaped; error/loading/empty states explicit.

## 4. HOW IT CONNECTS

- Routes: `frontend/src/app/routes.tsx`; layout: `frontend/src/components/layout/MainLayout.tsx`, `Sidebar.tsx`, `Header.tsx`; state: `frontend/src/context/README.md`, `frontend/src/store/README.md`.
- Shared UI/services: `frontend/src/components/common/DataTable.tsx`, `Button.tsx`, `Input.tsx`, `Modal.tsx`, `Loader.tsx`; `frontend/src/services/api.ts`, `frontend/src/services/auth.service.ts`.
- Backend: `backend/app/api/routes/workspaces.py` -> `backend/app/workspaces/service.py`, `repository.py`, `permissions.py`, `models.py`; users via `backend/app/users/service.py`, `schemas.py`; models `backend/app/models/workspace.py`, `user.py`; core RBAC `backend/app/core/permissions.py`; audit `backend/app/audit/logger.py`; database `backend/app/core/database.py`.
- Dependent features: `features/projects/ProjectList.tsx`, `features/programs/ProgramList.tsx`, `features/scope/ScopeManager.tsx`, `features/dashboard/Dashboard.tsx`, `features/users/UserManagement.tsx` all consume the active workspace ID.

## 5. EXAMPLE FLOW

1. After login, `WorkspaceList.tsx` calls `GET /api/v1/workspaces`; `backend/app/workspaces/repository.py` returns only memberships for the authenticated user.
2. User selects a workspace; `frontend/src/context` stores the active `workspaceId`, and `frontend/src/app/providers.tsx` propagates it to `Dashboard.tsx` and other features.
3. An `owner` opens `WorkspaceDetails.tsx`, edits the workspace name, and submits `PATCH /api/v1/workspaces/{workspaceId}`; `backend/app/workspaces/permissions.py` verifies the role and `backend/app/audit/logger.py` logs the change.
4. In `TeamManagement.tsx`, the owner invites `pentester@example.com` as `operator` -> `POST /api/v1/workspaces/{workspaceId}/invitations`; backend validates email and role, issues an expiring invite, and records it.
5. The invitee accepts via `features/auth/pages/Register.tsx`/`VerifyEmail.tsx` and gains `operator` access only within this workspace, enforced by `backend/app/core/permissions.py`.
6. Attempting to remove the last owner returns a `403/409` from `backend/app/workspaces/service.py`; `Modal.tsx` displays the sanitized error and refreshes the roster.
