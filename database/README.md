# Database

## PURPOSE
The `database/` folder holds authoritative database design artifacts for BugHunter Pro. It defines the relational model that persists programs, scopes, authorizations, workspaces, users, projects, assets, scan jobs, findings, evidence metadata, coverage state, integrations, and audit events. This folder complements `backend/migrations/` (which holds executable Alembic schema changes) and `docs/DATABASE_DESIGN.md` (the narrative design document).

## WHAT GOES HERE
- `DATABASE_DESIGN.md` — placeholder for the detailed schema specification: entity-relationship diagram, table-by-table column definitions, keys, constraints, indexes, partitioning strategy, and retention rules. Detailed content arrives in a later phase.
- `README.md` — this document describing the folder's role, expected contents, design logic, connections, and data flow.

## CONCEPT/LOGIC
- **Input**: domain requirements from `docs/PRODUCT_REQUIREMENTS.md`, entity definitions from `backend/app/models/*`, and scope/security requirements from `docs/SCOPE_VALIDATION.md` and `docs/SECURITY_MODEL.md`.
- **Process**: design normalized tables with explicit ownership (`workspace_id`, `program_id`, `project_id`), enforce uniqueness where needed (e.g., one finding fingerprint per project, one asset per project+value+type), add foreign keys with restrictive deletes for audit-relevant rows, and index hot query paths (finding severity/status, job status, asset domain, audit timestamp/actor). Sensitive columns (MFA secrets, integration credentials, evidence encryption keys) are encrypted at rest or stored in `vault/` with only references in PostgreSQL.
- **Output**: schema DDL and migration guidance consumed by `backend/migrations/`, plus ER diagrams and query patterns consumed by `backend/app/core/database.py` and repositories.
- **Validations / security rules**: `NOT NULL` and check constraints on severity, status, and scope flags; soft-delete or append-only audit tables; row-level workspace isolation in every query; cascade rules that never silently erase evidence or audit history; parameterized access via SQLAlchemy only (no raw string SQL from user input); PII minimization.

## HOW IT CONNECTS
- `backend/app/models/*` implements these tables as SQLAlchemy ORM classes.
- `backend/migrations/` contains Alembic revisions generated from / validated against this design.
- `backend/app/core/database.py` creates the engine/session factory used by all services and repositories.
- `docs/DATABASE_DESIGN.md` and `docs/API_DOCUMENTATION.md` document the design for developers and API consumers.
- `scripts/setup_database.py` uses this design to bootstrap local databases.

## EXAMPLE FLOW
1. Product and security requirements are captured in `docs/` and mapped to entities here.
2. Tables and constraints are specified in `DATABASE_DESIGN.md` (later phase).
3. `backend/app/models/*` mirrors the tables; `backend/migrations/` produces versioned DDL applied by Alembic.
4. `backend/app/core/database.py` opens sessions; services/repositories write rows inside transactions.
5. Audit rows are appended on every mutation and queried by `frontend/src/features/audit/`.
