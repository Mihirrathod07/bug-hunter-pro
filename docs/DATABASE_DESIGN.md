# Database Design — Logical Model, Extensions & Evolution (v2 §6 / v3 §17–§29)

## 1. Relationship to `database/DATABASE_DESIGN.md`

- **`database/DATABASE_DESIGN.md`** is the **authoritative, column-level specification** for the 24 core tables (`users` → `notifications`): exact column names, data types, PK/FK/unique constraints, and a "why it exists" note for every field, plus indexes, tenant-isolation rules, UUID/workspace ownership conventions, and separation of `scan_jobs` / `scan_results` / candidate findings / validated findings.
- **This document (`docs/DATABASE_DESIGN.md`)** defines the logical entity-relationship model, cross-phase extension entities required by v2.0/v3.0, query/retention/migration policy, and traceability requirements. The two documents must stay synchronized with `backend/app/models/*` and `backend/migrations/*`.

## 2. Global Rules (Inherited)

1. **UUID primary keys** on every table; stable `id`, `created_at`, `updated_at` (and `workspace_id` on every workspace-owned record).
2. **Tenant isolation:** RBAC + mandatory `workspace_id` filters in every repository/service query + optional PostgreSQL Row-Level Security (RLS) as defense in depth; no cross-workspace FK without explicit membership check.
3. **Deny by default:** unknown/expired authorization or scope blocks active jobs; policy snapshots are immutable (append-only with capture timestamp and content hash).
4. **Separation of concerns:** `scan_jobs` (execution), `scan_results` (normalized raw/candidate observations), `findings` (manually validated research cases), `evidence_files` / `finding_evidence` (redacted, hashed artifacts), `reports` (versioned deliverables), `audit_logs` (append-only security trail).
5. **No raw secrets:** credentials, cookies, tokens, and unnecessary PII are never stored in plain text; parameter **names** stored by default, not sensitive values.

## 3. Logical Entity-Relationship Model

```text
users ──< workspace_members >── workspaces
   │                                │
   │                                ├──< programs ──< program_policy_versions (immutable)
   │                                │        │
   │                                ├──< clients ──< projects ──< authorizations
   │                                │                 │
   │                                │                 ├──< scope_targets / excluded_targets
   │                                │                 ├──< assets ──< asset_relationships
   │                                │                 │         └──< endpoints ──< parameters
   │                                │                 ├──< scan_jobs ──< tool_runs
   │                                │                 │         └──< scan_results
   │                                │                 ├──< test_cases ──< coverage_records
   │                                │                 ├──< auth_profiles / test_identities
   │                                │                 ├──< workflow_recordings
   │                                │                 ├──< findings ──< finding_evidence >── evidence_files
   │                                │                 │         └──< retests
   │                                │                 ├──< reports
   │                                │                 └──< policy_decisions / asset_changes
   │                                ├──< integrations
   │                                └──< audit_logs / notifications / research_notes
```

**Core 24 table mapping** (see `database/DATABASE_DESIGN.md` §2): `users`, `user_sessions`, `mfa_settings`, `workspaces`, `workspace_members`, `programs`, `program_policy_versions`, `projects`, `authorizations`, `scope_targets`, `excluded_targets`, `assets`, `asset_relationships`, `scan_jobs`, `scan_results`, `findings`, `finding_evidence`, `evidence_files`, `research_notes`, `coverage_records`, `reports`, `integrations`, `audit_logs`, `notifications`.

## 4. v2 / v3 Extension Entities

The following entities are required by the v2/v3 specification in addition to the 24 core tables. They reuse the same UUID, `workspace_id`, `created_at`/`updated_at`, and RLS conventions and are added through Alembic migrations in the phases where their features land (never as silent manual schema edits).

| Extension Entity | Purpose | Key Fields / Links | Spec Reference |
|---|---|---|---|
| `clients` | Client organization or program owner separate from generic projects | `workspace_id`, `name`, `contact`, `metadata` | v2 §3.2 |
| `endpoints` | Discovered route, method, parameters (names only), content type, auth context label, discovery source, last seen | `asset_id`, `project_id`, `scheme`, `host`, `port`, `path`, `method`, `query_param_names`, `auth_context_label` | v2 §3.3, §6.1 |
| `tool_runs` | Tool version, exact allowlisted options, stdout/stderr/exit status, timestamps, output reference | `scan_job_id`, `integration_id`, `tool`, `version`, `command_args`, `exit_code`, `artifact_path` | v2 §3.12, §6 |
| `test_cases` | Catalogue test ID/version, family, CWE/OWASP refs, preconditions, safe/prohibited method, budget, side-effect risk, evidence & verification procedure, coverage status | `workspace_id`, `test_id`, `version`, `family`, `cwe`, `owasp`, `safe_method`, `budget` | v3 §20, §32 |
| `retests` | Original finding reference, tested version/date, retest steps, result, new evidence, reviewer | `finding_id`, `evidence_files`, `result`, `reviewer_id` | v2 §3.9, §6 |
| `auth_profiles` / `test_identities` | Named authorized identities, roles, tenants, permission levels; encrypted/OS-backed secret reference, expiry/rotation/revocation state | `project_id`, `role`, `tenant`, `secret_ref`, `expires_at`, `revoked_at` | v3 §19.1 |
| `workflow_recordings` | Approved browser journeys bound to project + scope snapshot, capture-time secret masking, replay approval state | `project_id`, `policy_snapshot_id`, `steps_json`, `approved_at` | v3 §19.3 |
| `policy_decisions` | Every allow/deny decision with reason, normalized target, actor, job/request ID, `policy_snapshot_id` | `project_id`, `outcome`, `reason`, `target`, `request_id` | v3 §18 |
| `asset_changes` | Historical inventory snapshots and change detection (new endpoints, changed responses, new parameters, technology/service changes) | `asset_id`, `endpoint_id`, `change_type`, `snapshot_hash` | v3 §21 |
| `lab_mode_records` | Isolated Research Academy progress, lab task completions, report-quality practice scores (never tied to engagement scope) | `user_id`, `lab_id`, `task_id`, `result` | v3 §27 |

## 5. Assessment Traceability Requirements (v2 §6.1)

The database must preserve enough detail to reproduce and review an assessment, not merely a final severity number:

- **Target / asset:** normalized value, type, source, first/last seen, DNS answers, scope decision, approval state, tags, notes.
- **Endpoint:** scheme, host, port, path, method, query parameter **names** (avoid sensitive values by default), content type, authentication context label, discovery source, last seen.
- **Test execution:** check/test-case ID, module and version, configuration, safe-test profile, scope snapshot, rate-limit profile, start/end timestamps, status, sanitized logs.
- **Observation:** exact check, affected asset/endpoint, observed behavior, confidence, v3 result classification, evidence pointers, verification status.
- **HTTP evidence:** sanitized request/response, status, selected headers, timing, redirect chain, account-role label, and redaction record. Never retain secrets unnecessarily.
- **Finding:** root cause, impact, preconditions, reproduction, CWE/OWASP mapping, CVSS version/vector/score, business severity, remediation, policy reportability status/reference (`Likely eligible`, `Likely excluded`, `Unclear`), reviewer, and lifecycle history.
- **Retest:** original finding reference, tested version/date, retest steps, result, new evidence, reviewer.
- **Report:** version, included findings, scope & policy snapshot, generated timestamp, template version, export hash, draft/review state.

## 6. Indexing and Query Patterns

Core indexes are enumerated in `database/DATABASE_DESIGN.md` §3. Extension tables must index: `(workspace_id, project_id)` on all owned records; `(program_id, captured_at)` on `program_policy_versions` (append-only); `(project_id, outcome, target)` on `policy_decisions`; `(finding_id, created_at)` on `retests`; `(asset_id, path, method)` on `endpoints`; `(job_id, tool, started_at)` on `tool_runs`; and a normalized fingerprint index on `findings` for duplicate detection. All queries use bound parameters and mandatory workspace scoping; list endpoints use keyset pagination on `(created_at, id)`.

## 7. Retention, Backup, Export and Deletion

- Configurable retention (`config/app.json`): raw artifacts (`artifacts/`) expire first; findings, evidence metadata, authorization proofs, coverage, policy snapshots, and audit logs are retained for the engagement/legal period and archived rather than deleted.
- Encrypted backups cover PostgreSQL, `vault/`, and `storage/`; restore procedures are verified by migration/backup/restore integration tests (`docs/TESTING_STRATEGY.md`).
- Project export packages contain sanitized findings, evidence, reports, history, and scope/policy snapshots; project deletion removes secrets first, honors retention holds, and writes an `audit_logs` deletion event.
- All evidence stores SHA-256 integrity hashes and redaction metadata (`docs/security/data-handling.md`); a hash mismatch blocks download and export.

## 8. Migration and Evolution Policy

1. All schema changes are generated and applied via **Alembic** (`backend/migrations/`); never hand-edit production schemas.
2. Every migration is reversible (`downgrade`) or documented as irreversible with an explicit backup check; never destructive-drop columns containing authorization/audit data without an archival step.
3. New entity tables follow global rules (UUID PK, `workspace_id`, timestamps, indexes, tenant isolation) and synchronize `database/DATABASE_DESIGN.md`, this document, `backend/app/models/*`, and `docs/API_DOCUMENTATION.md` in the same milestone.
4. Policy snapshot schemas are **additive only**; old snapshots must remain readable so historical jobs and findings stay reproducible.
