# Database Migrations (`backend/migrations`)

## 1. PURPOSE
This folder holds Alembic migration configuration and versioned schema migrations for the BugHunter Pro PostgreSQL database. It ensures the database schema evolves safely and repeatably alongside the SQLAlchemy models in `backend/app/models/`.

Migrations are critical for preserving integrity of security-sensitive data: users/roles, workspace membership, scope rules, authorization proof metadata, scan jobs, findings, evidence records, and immutable audit events.

## 2. WHAT GOES HERE
| Path | What it will contain |
|---|---|
| `alembic.ini` (planned) | Alembic configuration: script location, logging config, and DB URL placeholder (actual URL loaded from env/config). |
| `env.py` (planned) | Alembic environment bootstrap. Will import `app.config` settings and `app.core.database.Base` (and model modules) so autogenerate can detect schema changes; configures online/offline migration runners. |
| `script.py.mako` (planned) | Template used by `alembic revision` to generate new migration files. |
| `versions/` (planned directory) | Versioned migration scripts (`YYYYMMDD_HHMM_<slug>.py` or Alembic default names). Each script defines `upgrade()` and `downgrade()` with explicit operations. |
| `README.md` | This file; migration conventions and workflow. |

> Note: the folder is currently a scaffold placeholder. When migrations are initialized, the files above will be added here (no application code outside this folder should be changed to "fake" migrations).

## 3. CONCEPT/LOGIC
**Input**
- Current SQLAlchemy model definitions from `backend/app/models/`.
- Current database schema state (Alembic version table in PostgreSQL).
- Developer command (generate/apply/rollback migration).

**Process**
- A developer updates models and generates a migration (autogenerate as a starting point, then manually reviewed).
- Migration scripts apply ordered DDL changes: create/alter tables, indexes, constraints, enums, foreign keys.
- Alembic tracks applied revisions in the `alembic_version` table.
- CI/dev startup applies migrations before serving traffic.

**Output**
- Updated PostgreSQL schema compatible with the running application.
- A linear (or carefully branched/merged) migration history in `versions/`.

**Validations / security rules**
- Never edit an applied migration; create a new forward migration.
- Review autogenerate output: confirm types, nullability, defaults, indexes, and FK `ondelete` behavior.
- Audit/event tables should be append-oriented: avoid destructive schema changes that erase audit history; prefer additive columns.
- Scope/authorization/finding status fields must use constrained types (enums/check constraints) to prevent invalid states.
- Destructive downgrades require explicit confirmation in production; prefer backups before rollback.
- Migrations must not contain secrets; DB URL comes from environment/config.

## 4. HOW IT CONNECTS
- **`backend/app/models/`** defines the ORM schema that migrations must reflect.
- **`backend/app/core/database.py`** provides engine/Base conventions; `env.py` will import them.
- **`backend/app/config.py`** supplies `DATABASE_URL` for migration runtime.
- **`docker-compose.yml` / infra scripts** may run `alembic upgrade head` on startup or as a release step.
- **`tests/`** (especially integration) should run migrations against a test database to ensure schema validity.
- Domain impact examples: `policies/scope_validator.py` relies on scope rule tables; `jobs/` relies on job/status tables; `audit/` relies on immutable audit event tables.

## 5. EXAMPLE FLOW
1. A developer adds a `scope_rules` model field (e.g., `action` allow/deny) in `app/models/`.
2. They generate a migration into `migrations/versions/` and manually verify the diff (column type, non-null constraint, index).
3. `alembic upgrade head` runs against PostgreSQL (local Docker or CI), applying the new revision.
4. The FastAPI app starts and `app/core/database.py` connects to the migrated schema.
5. Routes/services (e.g., `api/routes/scope.py`, `policies/scope_validator.py`) can safely read/write the new field; integration tests confirm the migration and query behavior.
