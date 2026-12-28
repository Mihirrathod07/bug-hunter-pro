# Users

## 1. PURPOSE

`frontend/src/features/users` provides the identity-administration and self-service profile views for BugHunter Pro: listing and managing users, assigning workspace roles, reviewing a user's activity, and editing the current user's profile/security preferences. Because user roles determine who can confirm scope and launch scans, this module is tightly coupled to workspace RBAC and to the audit trail.

## 2. WHAT GOES HERE

All four files in this folder:

- `README.md` — this specification of views, role rules, API contracts, and example flows.
- `UserManagement.tsx` — admin/owner table of users in the active workspace with search, role filter, status filter (`ACTIVE|INVITED|SUSPENDED`), pagination, invite flow, role assignment, suspend/reactivate, and confirmation modal for destructive changes.
- `UserProfile.tsx` — current user's profile view/edit (display name, email display, avatar metadata, password change link, MFA status, active sessions) with read-only email/verification state and links to `features/settings/SecuritySettings.tsx`.
- `UserActivity.tsx` — per-user activity/audit history (login events, role changes, scan launches, finding edits, evidence uploads) with date/action filters and server-side pagination.

## 3. CONCEPT/LOGIC

**UserManagement.tsx**
- **Input**: active workspace ID, search term, role/status filters, page/pageSize, invite form (email + role), and selected user + target role.
- **Process**: fetch `GET /api/v1/workspaces/{workspaceId}/users` -> render `frontend/src/components/common/DataTable.tsx`; invite via `POST /api/v1/workspaces/{workspaceId}/invitations`; role change via `PATCH /api/v1/users/{userId}` or `PATCH /api/v1/workspaces/{workspaceId}/members/{userId}`; suspend via `POST /api/v1/users/{userId}/suspend`.
- **Output**: updated member roster, toast/success banner, audit entry, or sanitized error (e.g. "Cannot demote the last owner").
- **Validations / security rules**: RBAC gated to `owner`/`admin` from `backend/app/core/permissions.py` and `backend/app/workspaces/permissions.py`; UI hides/disables controls for unauthorized users, backend re-enforces; prevent self-demotion of last owner; email format validation client-side and `backend/app/users/schemas.py` server-side; role changes require confirmation modal (`Modal.tsx`); no password or token shown; user-supplied names rendered as escaped text.

**UserProfile.tsx**
- **Input**: authenticated user from `frontend/src/context`, editable display name/preferences, optional password-change fields delegated to `features/settings/SecuritySettings.tsx`.
- **Process**: `GET /api/v1/users/me` on mount; `PATCH /api/v1/users/me` on save; MFA status read from `backend/app/auth/mfa.py`; session list from `backend/app/api/routes/auth.py`.
- **Output**: updated profile reflected in `frontend/src/components/layout/Header.tsx` and auth context.
- **Validations / security rules**: email and verification status are read-only here (change requires verification flow in `features/auth/pages/VerifyEmail.tsx`); never expose password hashes, MFA secrets, or recovery codes; unsaved-changes guard; escaped rendering of profile fields and avatar URLs validated as safe HTTPS/internal paths.

**UserActivity.tsx**
- **Input**: `userId` route param or selected row, date range, action-category filter, page/pageSize.
- **Process**: `GET /api/v1/users/{userId}/activity` backed by `backend/app/audit/logger.py` and `backend/app/audit/events.py`; `DataTable.tsx` with chronological order.
- **Output**: filtered paginated activity log or explicit empty state.
- **Validations / security rules**: visibility limited to the actor's own history or users in authorized workspaces (enforced by `backend/app/core/permissions.py`); log entries rendered as plain text (no HTML) and exclude credentials, tokens, or TOTP codes; per-user privacy respected.

All views implement loading (`Loader.tsx`), empty, and error/retry states and use server-side pagination/filtering rather than loading all users into memory.

## 4. HOW IT CONNECTS

- Routes: `frontend/src/app/routes.tsx` inside `frontend/src/components/layout/MainLayout.tsx`; auth state from `frontend/src/app/providers.tsx` and `frontend/src/context/README.md`.
- Shared UI: `frontend/src/components/common/DataTable.tsx`, `Button.tsx`, `Input.tsx`, `Modal.tsx`, `Loader.tsx`.
- Shared clients: `frontend/src/services/api.ts`, `frontend/src/services/auth.service.ts`, `frontend/src/store/README.md`, `frontend/src/types/README.md`.
- Backend: `backend/app/api/routes/users.py` and `backend/app/api/routes/workspaces.py` -> `backend/app/users/service.py`, `repository.py`, `schemas.py`, `models.py`, `backend/app/workspaces/permissions.py`, `service.py`, `models.py`, `backend/app/core/permissions.py`; storage via `backend/app/models/user.py`, `workspace.py` and `backend/app/core/database.py`.
- Auth/audit: `backend/app/auth/service.py`, `mfa.py`, `tokens.py`, `backend/app/audit/logger.py`, `events.py`, `backend/app/policies/rate_limits.py`.

## 5. EXAMPLE FLOW

1. An `owner` opens `/users` -> `UserManagement.tsx` calls `GET /api/v1/workspaces/{workspaceId}/users` via `frontend/src/services/api.ts`.
2. `backend/app/api/routes/workspaces.py` checks `backend/app/core/permissions.py` and `backend/app/workspaces/permissions.py` before returning the member list.
3. Admin filters by role `viewer` and searches an email; filters are sent as query parameters to the backend with server-side pagination.
4. Admin clicks "Invite user", enters an email and `operator` role; `POST /api/v1/workspaces/{workspaceId}/invitations` validates the email in `backend/app/users/schemas.py` and sends an invite; `backend/app/audit/logger.py` records the event.
5. Admin changes a member's role via `Modal.tsx` confirmation -> `PATCH .../members/{userId}`; backend prevents demoting the last owner and returns `403/422` as needed.
6. User opens `UserProfile.tsx` -> `GET /api/v1/users/me`, edits display name -> `PATCH /api/v1/users/me`, and sees MFA status/sessions; `UserActivity.tsx` shows their logins and scan actions from `backend/app/audit/logger.py`.
