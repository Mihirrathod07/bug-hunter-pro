# Workspaces Module

## 1. Purpose
The `backend/app/workspaces` module implements multi-tenant workspace boundaries for BugHunter Pro. A workspace is the primary isolation unit for programs, projects, assets, findings, evidence, jobs, and reports. This module manages workspace lifecycle data, membership, and permission checks.

Isolation is critical: a user must never read or mutate resources outside workspaces they are authorized for. Workspace RBAC is also the enforcement point that gates dangerous actions (running scans, importing data, exporting reports).

## 2. What Goes Here
- `README.md` — This documentation.
- `models.py` — Workspace-domain model helpers/enums (roles, membership states) used by service/repository. Canonical ORM tables may also be represented in `app/models/workspace.py`.
- `permissions.py` — RBAC/authorization checks (e.g., owner/admin/member/viewer capabilities), FastAPI dependency helpers, and policy predicates used by other modules.
- `repository.py` — Persistence for workspaces and memberships (create workspace, add/remove members, list user workspaces, resolve role).
- `service.py` — Business rules for workspace creation, membership management, role changes, and workspace settings updates. Emits audit events.

## 3. CONCEPT/LOGIC

### `permissions.py`
- **Input:** Current authenticated user, workspace_id, required permission/action (e.g., `workspace:manage`, `scan:run`, `report:export`).
- **Process:** Resolve membership/role from repository/cache; evaluate role-to-permission matrix; return allow/deny.
- **Output:** Boolean/raising dependency that yields authorized context.
- **Validations / security rules:** Default deny; explicit workspace scoping on every check; prevent role escalation (only owner can grant owner/admin as policy defines); system/admin bypasses must be explicit and audited.

### `repository.py`
- **Input:** Workspace IDs, user IDs, membership records, pagination/filter params.
- **Process:** CRUD workspaces and membership rows; query by `(workspace_id, user_id)`; list memberships.
- **Output:** Workspace/membership records.
- **Validations / security rules:** Enforce uniqueness (one membership per user/workspace); use transactions for create-workspace + owner-membership; never query across tenants without an explicit admin path.

### `service.py`
- **Input:** Create/update DTOs, membership change requests, actor context.
- **Process:** Validate slug/name, create workspace, assign owner, manage invites/members/roles, enforce invariants (at least one owner).
- **Output:** Workspace/membership views.
- **Validations / security rules:** Actor must have `workspace:manage` for mutations; block removal/demotion of last owner; emit audit events for all mutations; sanitize workspace settings to prevent SSRF/proxy abuse in later scan config.

### `models.py`
- **Input:** Role/membership attributes.
- **Process:** Define role enums and helper predicates (e.g., `can_run_scans(role)`).
- **Output:** Consistent role model used across app.
- **Validations / security rules:** Centralize role definitions to avoid divergent permission logic.

## 4. How It Connects
- **`app/models/workspace.py`:** Canonical ORM workspace/membership tables.
- **`app/auth/` & `app/users/`:** Supplies authenticated user identity; users are members of workspaces.
- **`app/programs/`, `app/projects/`, `app/assets/`, `app/findings/`, `app/evidence/`, `app/jobs/`, `app/reporting/`:** All resource queries must be scoped by `workspace_id` and gated by `permissions.py`.
- **`app/api/v1/` workspace routes:** Call `service.py`; dependencies use `permissions.py`.
- **`app/audit/events.py`:** Emits `workspace.created`, `workspace.member_added`, `workspace.role_changed`, etc.
- **`app/policies/`:** Scan/run permissions from workspace RBAC complement (but do not replace) target-scope and authorization-proof checks.

## 5. Example Flow
1. Authenticated user creates a workspace via API.
2. `service.create_workspace()` validates name/slug and starts a DB transaction.
3. `repository` inserts the workspace and an owner membership for the actor.
4. `service` emits `workspace.created` and `workspace.member_added` audit events.
5. Later, an API request to run a scan resolves workspace membership via `permissions.py`.
6. If role permits `scan:run`, the request proceeds to `projects/jobs` layers; otherwise a 403 is returned and the denial may be audited.
