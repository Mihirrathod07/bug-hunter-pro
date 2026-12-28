# Models Module

## 1. Purpose
The `backend/app/models` module contains canonical SQLAlchemy ORM model definitions for BugHunter Pro's core domain entities. These models define persisted schema shape, relationships, indexes, and constraints used by repositories/services across the backend.

Centralizing models ensures consistent tenant scoping (`workspace_id`), foreign-key integrity, and audit-friendly timestamps. Model changes must be paired with Alembic migrations.

## 2. What Goes Here
- `README.md` — This documentation.
- `asset.py` — ORM model(s) for assets (domains/subdomains/IPs/URLs), asset types, discovery metadata, workspace/project linkage.
- `evidence.py` — ORM model(s) for evidence metadata (storage key, SHA-256 hash, MIME/size, redaction flags, finding linkage, uploader).
- `finding.py` — ORM model(s) for findings (title, category, severity, CVSS/CWE/CVE, status, fingerprint, affected asset/location, timestamps).
- `program.py` — ORM model(s) for programs and normalized scope/policy snapshots.
- `project.py` — ORM model(s) for projects, configuration, lifecycle status, selected modules/targets.
- `scan_job.py` — ORM model(s) for scan jobs (type, target, status, attempts, worker metadata, error, started/finished timestamps).
- `user.py` — ORM model(s) for users and auth-adjacent persistent fields (email, hashed password reference, verification/MFA flags) as designed.
- `workspace.py` — ORM model(s) for workspaces and memberships/roles.

## 3. CONCEPT/LOGIC

### Common model conventions (all files)
- **Input:** Python class definitions mapped via SQLAlchemy declarative base.
- **Process:** Define columns, relationships, constraints, indexes, enums, and mixins (UUID PKs, timestamps, soft-delete if used).
- **Output:** ORM classes used by Alembic and runtime queries.
- **Validations / security rules:** Include `workspace_id` on tenant-owned entities for isolation; use FK constraints and cascading rules deliberately; index lookup fields (fingerprint, workspace_id, status); never store plaintext secrets; sensitive fields (MFA secrets/tokens) should be encrypted/hashed.

### Key entity responsibilities
- **`user.py`:** Identity record. Stores password hash (not plaintext), verification state, MFA enabled flag/secret reference. Unique normalized email.
- **`workspace.py`:** Workspace and membership/role mapping. Enforces one membership per user/workspace.
- **`program.py`:** Program metadata and scope/policy snapshots. Scope changes should be versioned/auditable.
- **`project.py`:** Project config/state. References program/workspace; captures scan profile/rate-limit settings.
- **`asset.py`:** Canonical asset inventory. Dedupe by normalized value within workspace.
- **`finding.py`:** Vulnerability record with severity/status/fingerprint and evidence links.
- **`evidence.py`:** Evidence metadata only; blob bytes live in storage backend. Stores SHA-256 hash for integrity.
- **`scan_job.py`:** Job execution record; tracks state machine timestamps and error details (sanitized).

## 4. How It Connects
- **`app/db/` (session/base) and Alembic:** Models are imported for migration generation and runtime metadata.
- **`app/*/repository.py` and `service.py`:** All domain modules query/persist through these models.
- **`app/policies/`:** Reads program/project/asset scope-related data; enforces decisions before jobs/scans.
- **`app/audit/`:** Model mutations in services should be accompanied by audit events.
- **`app/reporting/`:** Reads finding/evidence/project models to render reports.
- **`app/jobs/`:** `scan_job.py` is the persistence backbone for queue/worker state.

## 5. Example Flow
1. A project is created: `project.py` row inserted referencing `workspace.py` and `program.py`.
2. A scan is enqueued: `scan_job.py` row created with `PENDING` status.
3. Worker discovers assets and stores them via `asset.py`.
4. A vulnerability is recorded in `finding.py` with a fingerprint and severity.
5. Uploaded proof is stored as `evidence.py` metadata linked to the finding, with SHA-256 hash.
6. Reports/audit queries join these models by workspace/project IDs to produce scoped views.
