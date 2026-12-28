# Users Module

## 1. Purpose
The `backend/app/users` module manages user profiles and user-level persistence operations for BugHunter Pro. It is the canonical place for user CRUD/query logic (excluding authentication secrets/flows, which live in `app/auth`).

It supports workspace collaboration by providing stable user identities, profile data, and lookup operations used by RBAC, audit trails, ownership, and assignment of findings/projects. All user data handling must respect least-privilege and auditability.

## 2. What Goes Here
- `README.md` — This documentation.
- `models.py` — User-facing domain models or ORM-adjacent model helpers specific to this module (e.g., profile representations, status enums). The canonical SQLAlchemy table definition may live in `app/models/user.py`; this file holds module-level model constructs used by service/repository.
- `repository.py` — Data-access layer for users (queries by id/email, list/filter/paginate, create/update/soft-delete). No business rules beyond persistence concerns.
- `schemas.py` — Pydantic DTOs for user create/update/read/list responses; controls which fields are exposed (never password hashes, MFA secrets, or raw tokens).
- `service.py` — Business logic for user lifecycle and profile management (create profile, update display settings, deactivate/reactivate, admin-safe lookups). Emits audit events on mutations.

## 3. CONCEPT/LOGIC

### `schemas.py`
- **Input:** API payloads for create/update; ORM objects for serialization.
- **Process:** Validate types/lengths/formats (email format, name limits, timezone/locale choices); map internal models to safe response DTOs.
- **Output:** Validated command objects and sanitized response objects.
- **Validations / security rules:** Exclude sensitive fields (`password_hash`, MFA secrets, reset tokens); enforce immutable/privileged fields (e.g., `is_superadmin` cannot be self-assigned).

### `repository.py`
- **Input:** User identifiers (UUID/id), email, filters, pagination cursors/limits.
- **Process:** Execute DB queries via SQLAlchemy session; apply deterministic ordering; support case-normalized email lookup.
- **Output:** User row(s) or `None`.
- **Validations / security rules:** Parameterized ORM queries only (no SQL string interpolation); enforce tenant/workspace scoping when used in workspace contexts; avoid returning soft-deleted users by default.

### `service.py`
- **Input:** Validated DTOs and actor context (current user, workspace role).
- **Process:** Normalize data (lowercase email), check uniqueness/conflicts, call repository, coordinate with `app/auth` for credential setup when creating users, and emit audit events.
- **Output:** Created/updated user DTO, or domain errors (not found/conflict/forbidden).
- **Validations / security rules:** Permission checks via `app/workspaces/permissions.py` for admin actions; prevent privilege escalation; do not allow deactivation that orphans a workspace without owner handling (policy decision surfaced as validation error); emit audit event for create/update/deactivate/role-related changes.

### `models.py`
- **Input:** User attributes / DB rows.
- **Process:** Define enums/status helpers (active/disabled/pending verification) and lightweight domain projections.
- **Output:** Consistent model objects for service/repo layers.
- **Validations / security rules:** Represent only non-secret profile state; secrets belong to auth-specific storage.

## 4. How It Connects
- **`app/models/user.py`:** Canonical ORM table for users; this module operates on it.
- **`app/auth/`:** Auth owns passwords/tokens/MFA; `users.service` may call auth helpers during user provisioning or delegate credential changes.
- **`app/workspaces/`:** Workspace membership/roles reference users; permission checks gate user-management operations.
- **`app/audit/` (`events.py`):** Mutations emit audit records (`user.created`, `user.updated`, `user.deactivated`) with actor and target IDs.
- **`app/api/v1/` user routes:** API layer calls `service.py` and returns `schemas.py` responses.
- **`app/findings/`, `app/projects/`:** Use user IDs for ownership/assignment/attribution; they read user data but do not mutate it directly.

## 5. Example Flow
1. Admin submits a "create user" request from the frontend.
2. API validates input with `schemas.py` and passes actor + payload to `users.service.create_user()`.
3. `service` checks RBAC via `workspaces/permissions.py`, normalizes email, and asks `repository` whether the email exists.
4. `repository` inserts the user row (or returns conflict); `service` coordinates with `app/auth` to set initial credential/verification state.
5. `service` emits `user.created` via `app/audit/events.py`.
6. API returns a sanitized `UserRead` schema (no secrets).
