# BugHunter Pro — Database Design

## 1. Design Goals and Global Rules

PostgreSQL is the authoritative relational store for BugHunter Pro. SQLAlchemy ORM models live in `backend/app/models/*`, and executable schema changes live in Alembic revisions under `backend/migrations/`. This document is the canonical schema specification.

### Mandatory Design Rules
1. **UUID primary keys everywhere.** Every table uses `id UUID PRIMARY KEY DEFAULT gen_random_uuid()`. Sequential integer IDs are never exposed because they leak tenant scale and enable enumeration attacks.
2. **`workspace_id` on every workspace-owned record.** All engagement data (programs, projects, authorizations, scope, assets, scan jobs/results, findings, evidence, notes, coverage, reports, integrations, notifications) carries `workspace_id UUID NOT NULL REFERENCES workspaces(id) ON DELETE RESTRICT`. Every query must filter by the caller's authorized `workspace_id` (derived from JWT/session, never from user-supplied body alone).
3. **Enforce tenant isolation at multiple layers.** (a) `core/permissions.py` resolves allowed workspace IDs from the authenticated user; (b) repository/service layer always applies `workspace_id` predicates; (c) composite unique constraints `(workspace_id, id)` on parent tables enable composite foreign keys where child rows must be guaranteed to belong to the same tenant; (d) PostgreSQL Row-Level Security (RLS) policies keyed on `app.current_workspace_ids` are recommended for defense in depth in production.
4. **Separate raw scan machinery from triaged security knowledge.** `scan_jobs` (execution intent/lifecycle) and `scan_results` (raw/normalized tool output) are kept separate from `findings` (human-triageable security issues). Within `findings`, `status` distinguishes `CANDIDATE` (automated, unvalidated) from `VALIDATED` / `FALSE_POSITIVE` / `DUPLICATE` / `FIXED` (confirmed by a researcher). Reports include `VALIDATED` findings by default; no scan result is ever treated as a confirmed vulnerability automatically.
5. **Append-only audit trail.** `audit_logs` has no `UPDATE` or `DELETE` paths in application code; retention/archival is handled by controlled DBA operations with separate oversight.
6. **Timestamps and soft deletion.** Every table has `created_at TIMESTAMPTZ NOT NULL DEFAULT now()` and `updated_at TIMESTAMPTZ NOT NULL DEFAULT now()`. Security-relevant tables use `deleted_at TIMESTAMPTZ NULL` (soft delete) rather than physical deletion; `ON DELETE RESTRICT` protects findings, evidence, audit rows, and authorization proofs.
7. **No secrets in plaintext.** Password hashes, TOTP secrets, integration credentials, and evidence encryption key references are encrypted at rest; actual key material lives in `vault/` or environment, with only references (e.g., `secret_ref`, `key_id`) in PostgreSQL.
8. **Enum/check constraints.** Severity, status, role, module, and coverage state are constrained via `CHECK` or PostgreSQL enum types so invalid values cannot be persisted.

### Common Column Conventions
| Column | Type | Meaning |
|---|---|---|
| `id` | `UUID` | Primary key (`DEFAULT gen_random_uuid()`). |
| `workspace_id` | `UUID` | Tenant owner on all workspace-owned tables. |
| `created_at` | `TIMESTAMPTZ` | UTC creation time for auditing and ordering. |
| `updated_at` | `TIMESTAMPTZ` | UTC last-modification time. |
| `deleted_at` | `TIMESTAMPTZ` | Soft-delete marker where applicable. |
| `metadata` | `JSONB` | Flexible non-query-critical structured attributes, validated by Pydantic before write. |

---

## 2. Table Specifications

### 2.1 `users`
Identity and account state, independent of any single workspace.

| Column | Type | Key | Why it exists |
|---|---|---|---|
| `id` | `UUID` | PK | Stable, non-enumerable identity used across all actor references. |
| `email` | `CITEXT` | UNIQUE | Login identifier and verification/reset destination; case-insensitive uniqueness prevents duplicate accounts. |
| `full_name` | `VARCHAR(120)` | — | Display name in UI, reports, and audit attribution. |
| `password_hash` | `TEXT` | — | Argon2id/bcrypt hash; never plaintext. |
| `status` | `VARCHAR(20)` | CHECK in (`pending_verification`, `active`, `suspended`, `locked`) | Controls whether login is allowed and supports moderation/lockout. |
| `email_verified_at` | `TIMESTAMPTZ` | — | Proves email ownership before full access. |
| `failed_login_count` | `INTEGER DEFAULT 0` | — | Drives account lockout thresholds. |
| `locked_until` | `TIMESTAMPTZ` | — | Temporary lockout expiration after brute-force attempts. |
| `last_login_at` | `TIMESTAMPTZ` | — | Security visibility and stale-account reviews. |
| `timezone` | `VARCHAR(64) DEFAULT 'UTC'` | — | Renders timestamps consistently for the researcher. |
| `avatar_ref` | `TEXT` | — | Optional stored avatar path reference. |
| `created_at`, `updated_at`, `deleted_at` | `TIMESTAMPTZ` | — | Lifecycle and soft-delete tracking. |

---

### 2.2 `user_sessions`
Refresh-token/session lifecycle with rotation and revocation.

| Column | Type | Key | Why it exists |
|---|---|---|---|
| `id` | `UUID` | PK | Session identifier. |
| `user_id` | `UUID` | FK → `users(id)`, INDEX | Links session to account for revocation on password reset/suspension. |
| `refresh_token_hash` | `TEXT` | UNIQUE | SHA-256 of rotating refresh token; raw token never stored. |
| `access_jti` | `UUID` | INDEX | JWT ID of current access token for explicit revocation. |
| `ip_address` | `INET` | — | Anomalous-login detection and audit context. |
| `user_agent` | `TEXT` | — | Device/session identification in the UI. |
| `expires_at` | `TIMESTAMPTZ` | INDEX | Hard session expiry; expired sessions are rejected. |
| `revoked_at` | `TIMESTAMPTZ` | — | Supports logout and "revoke all sessions". |
| `rotated_from_id` | `UUID` | FK → `user_sessions(id)` NULL | Refresh-token rotation chain; enables reuse detection. |
| `created_at`, `updated_at` | `TIMESTAMPTZ` | — | Audit timestamps. |

---

### 2.3 `mfa_settings`
Per-user TOTP configuration and recovery material.

| Column | Type | Key | Why it exists |
|---|---|---|---|
| `id` | `UUID` | PK | Record identifier. |
| `user_id` | `UUID` | FK → `users(id)` UNIQUE | One MFA configuration per user. |
| `enabled` | `BOOLEAN DEFAULT FALSE` | — | Toggles MFA enforcement. |
| `totp_secret_enc` | `TEXT` | — | TOTP seed encrypted with `vault/` key; never plaintext. |
| `key_id` | `VARCHAR(64)` | — | Identifies encryption key for rotation/re-encryption. |
| `recovery_codes_hash` | `JSONB` | — | Hashed single-use recovery codes (plaintext shown only once at enrollment). |
| `enrolled_at`, `last_used_at`, `created_at`, `updated_at` | `TIMESTAMPTZ` | — | Enrollment proof and usage monitoring. |

---

### 2.4 `workspaces`
Top-level tenant boundary owning members, programs, and engagements.

| Column | Type | Key | Why it exists |
|---|---|---|---|
| `id` | `UUID` | PK | Tenant identifier referenced by every owned table. |
| `owner_id` | `UUID` | FK → `users(id)` | Account responsible for the workspace. |
| `name` | `VARCHAR(120)` | — | Human-readable tenant name. |
| `slug` | `VARCHAR(80)` | UNIQUE | URL-safe identifier and routing key. |
| `description` | `TEXT` | — | Purpose/engagement context. |
| `settings` | `JSONB` | — | Workspace defaults (rate-limit ceilings, retention, notification preferences). |
| `status` | `VARCHAR(20)` | CHECK in (`active`, `suspended`, `archived`) | Allows suspension/archival without destroying audit history. |
| `created_at`, `updated_at`, `deleted_at` | `TIMESTAMPTZ` | — | Lifecycle tracking. |
| `UNIQUE (id, workspace_id_alias)` | — | — | Not used; tenant isolation uses `id` directly as `workspace_id` in child tables. |

---

### 2.5 `workspace_members`
Role-based membership joining users to workspaces.

| Column | Type | Key | Why it exists |
|---|---|---|---|
| `id` | `UUID` | PK | Membership record identifier. |
| `workspace_id` | `UUID` | FK → `workspaces(id)` ON DELETE CASCADE | Tenant scope. |
| `user_id` | `UUID` | FK → `users(id)` | Member identity. |
| `role` | `VARCHAR(30)` | CHECK in (`owner`, `admin`, `lead`, `researcher`, `viewer`) | Drives RBAC in `core/permissions.py`. |
| `status` | `VARCHAR(20)` | CHECK in (`invited`, `active`, `suspended`) | Supports invitation workflow and suspension. |
| `invited_by` | `UUID` | FK → `users(id)` NULL | Attribution for membership creation. |
| `joined_at` | `TIMESTAMPTZ` | — | Membership start for audit correlation. |
| `created_at`, `updated_at` | `TIMESTAMPTZ` | — | Lifecycle timestamps. |
| `UNIQUE (workspace_id, user_id)` | — | UQ | Prevents duplicate memberships in one tenant. |

---

### 2.6 `programs`
Bug bounty program or internal VAPT engagement definition (HackerOne, Bugcrowd, Intigriti, private).

| Column | Type | Key | Why it exists |
|---|---|---|---|
| `id` | `UUID` | PK | Program identifier. |
| `workspace_id` | `UUID` | FK → `workspaces(id)` | Tenant ownership. |
| `name` | `VARCHAR(160)` | — | Program display name. |
| `platform` | `VARCHAR(40)` | CHECK in (`hackerone`, `bugcrowd`, `intigriti`, `internal`, `other`) | Platform-specific policy parsing and reporting conventions. |
| `external_reference` | `VARCHAR(160)` | — | Platform handle/URL/program ID for traceability to bounty program. |
| `policy_url` | `TEXT` | — | Canonical source policy link for researcher verification. |
| `policy_document_ref` | `TEXT` | — | Stored policy snapshot reference in `storage/` for historical comparison. |
| `status` | `VARCHAR(20)` | CHECK in (`draft`, `active`, `paused`, `archived`) | Prevents use of paused/archived programs for new scans. |
| `default_rate_limits` | `JSONB` | — | Program-specific ceilings parsed by `programs/policy_parser.py`. |
| `allowed_test_types` | `JSONB` | — | e.g. `["passive","active"]`; enforces Rule 6 (disruptive checks off by default). |
| `test_window` | `JSONB` | — | Permitted days/hours and timezone from program policy. |
| `notes` | `TEXT` | — | Researcher-facing operational notes. |
| `created_by` | `UUID` | FK → `users(id)` | Attribution. |
| `created_at`, `updated_at`, `deleted_at` | `TIMESTAMPTZ` | — | Lifecycle tracking. |

---

### 2.7 `program_policy_versions`
Immutable versioned snapshots of program policy text and parsed rules.

| Column | Type | Key | Why it exists |
|---|---|---|---|
| `id` | `UUID` | PK | Version identifier. |
| `workspace_id` | `UUID` | FK → `workspaces(id)` | Tenant ownership. |
| `program_id` | `UUID` | FK → `programs(id)` | Parent program. |
| `version` | `INTEGER` | — | Monotonic version number for policy changes. |
| `policy_hash` | `TEXT` | — | SHA-256 of source policy document; proves which rules applied during a scan. |
| `parsed_rules` | `JSONB` | — | Normalized inclusions, exclusions, rate limits, forbidden techniques produced by `policy_parser.py`. |
| `effective_from`, `effective_to` | `TIMESTAMPTZ` | — | Time range during which this version is authoritative for policy enforcement. |
| `is_active` | `BOOLEAN DEFAULT FALSE` | — | Marks the currently effective version. |
| `imported_by` | `UUID` | FK → `users(id)` | Attribution. |
| `created_at`, `updated_at` | `TIMESTAMPTZ` | — | Audit timestamps; rows are append-only in practice. |

---

### 2.8 `projects`
An individual authorized assessment/engagement within a workspace and program.

| Column | Type | Key | Why it exists |
|---|---|---|---|
| `id` | `UUID` | PK | Project identifier used across assets, scans, findings, coverage, and reports. |
| `workspace_id` | `UUID` | FK → `workspaces(id)` | Tenant ownership. |
| `program_id` | `UUID` | FK → `programs(id)` | Links engagement to program policy and scope. |
| `policy_version_id` | `UUID` | FK → `program_policy_versions(id)` | Pins exact policy version used by this engagement. |
| `name` | `VARCHAR(160)` | — | Engagement display name. |
| `description` | `TEXT` | — | Objectives and engagement context. |
| `status` | `VARCHAR(24)` | CHECK in (`draft`, `awaiting_authorization`, `active`, `paused`, `completed`, `archived`) | `lifecycle.py` only permits `active` with valid authorization proof. |
| `start_date`, `end_date` | `DATE` | — | Engagement timeframe; validates scan activity dates. |
| `lead_user_id` | `UUID` | FK → `users(id)` | Responsible team lead. |
| `settings` | `JSONB` | — | Project-specific scan profiles and safety flags. |
| `created_by` | `UUID` | FK → `users(id)` | Attribution. |
| `created_at`, `updated_at`, `deleted_at` | `TIMESTAMPTZ` | — | Lifecycle tracking. |

---

### 2.9 `authorizations`
Written/owned authorization proof records that gate active testing (Security Rule 1 and 3).

| Column | Type | Key | Why it exists |
|---|---|---|---|
| `id` | `UUID` | PK | Proof identifier referenced by `policies/authorization.py` decisions. |
| `workspace_id` | `UUID` | FK → `workspaces(id)` | Tenant ownership. |
| `project_id` | `UUID` | FK → `projects(id)` | Proof is bound to a specific engagement. |
| `type` | `VARCHAR(32)` | CHECK in (`ownership`, `signed_program_terms`, `written_authorization`, `internal_signoff`) | Distinguishes ownership from third-party/bounty permission. |
| `issuer` | `VARCHAR(160)` | — | Person/organization granting permission (evidence of authority). |
| `reference` | `VARCHAR(160)` | — | Ticket, contract, program ID, or authorization document number. |
| `file_ref` | `TEXT` | — | Encrypted signed document path in `storage/` or `vault/authorizations/`. |
| `file_hash` | `TEXT` | — | SHA-256 integrity hash of authorization document. |
| `allowed_test_types` | `JSONB` | — | e.g. `["passive","active"]`; `intrusive`/`destructive` must be explicitly listed. |
| `asset_coverage` | `JSONB` | — | Domains/CIDRs/patterns covered by the proof. |
| `valid_from`, `valid_to` | `TIMESTAMPTZ` | — | Proof validity window; expired proof always denies. |
| `revoked_at` | `TIMESTAMPTZ` | — | Immediate revocation without deleting historical record. |
| `verified_by` | `UUID` | FK → `users(id)` | Lead/admin who verified authenticity of proof. |
| `created_at`, `updated_at` | `TIMESTAMPTZ` | — | Audit timestamps. |

---

### 2.10 `scope_targets`
Explicit in-scope inclusion rules for a project (default-deny allowlist).

| Column | Type | Key | Why it exists |
|---|---|---|---|
| `id` | `UUID` | PK | Rule identifier returned in `scope_validator.py` decisions. |
| `workspace_id` | `UUID` | FK → `workspaces(id)` | Tenant ownership. |
| `project_id` | `UUID` | FK → `projects(id)` | Parent engagement. |
| `kind` | `VARCHAR(24)` | CHECK in (`exact_host`, `wildcard_domain`, `url_prefix`, `ip`, `cidr`, `ip_range`) | Determines matching algorithm in `scope_validator.py`. |
| `pattern` | `TEXT` | — | Normalized pattern, e.g. `*.acme.example`, `203.0.113.0/24`. |
| `schemes` | `JSONB` | — | Allowed schemes (e.g. `["https"]`); prevents unintended protocol testing. |
| `ports` | `JSONB` | — | Allowed ports; unspecified defaults to scheme default and refuses non-default ports. |
| `notes` | `TEXT` | — | Why the target is in scope (program listing reference). |
| `is_active` | `BOOLEAN DEFAULT TRUE` | — | Allows disabling a rule while retaining history. |
| `created_by`, `created_at`, `updated_at` | `UUID`, `TIMESTAMPTZ` | FK → `users(id)` | Attribution and lifecycle. |

---

### 2.11 `excluded_targets`
Explicit out-of-scope rules; **always override `scope_targets`** (exclusion precedence).

| Column | Type | Key | Why it exists |
|---|---|---|---|
| `id` | `UUID` | PK | Exclusion rule identifier. |
| `workspace_id` | `UUID` | FK → `workspaces(id)` | Tenant ownership. |
| `project_id` | `UUID` | FK → `projects(id)` | Parent engagement. |
| `kind` | `VARCHAR(24)` | CHECK in (`exact_host`, `wildcard_domain`, `url_prefix`, `cidr`, `ip`, `ip_range`, `cname`) | Supports host, network, path, and CDN/CNAME-based exclusions. |
| `pattern` | `TEXT` | — | Normalized exclusion pattern. |
| `reason` | `TEXT` | — | Recorded justification (third-party host, payment path, program exclusion). |
| `source` | `VARCHAR(24)` | CHECK in (`program_policy`, `workspace_override`, `manual`) | Shows whether exclusion came from program rules or operator action. |
| `is_active` | `BOOLEAN DEFAULT TRUE` | — | Disabling must be audit-logged and revalidated. |
| `created_by`, `created_at`, `updated_at` | `UUID`, `TIMESTAMPTZ` | FK → `users(id)` | Attribution and lifecycle. |

---

### 2.12 `assets`
Discovered and manually added in-scope assets (inventory).

| Column | Type | Key | Why it exists |
|---|---|---|---|
| `id` | `UUID` | PK | Asset identity independent of its string value. |
| `workspace_id` | `UUID` | FK → `workspaces(id)` | Tenant ownership. |
| `project_id` | `UUID` | FK → `projects(id)` | Engagement scope boundary. |
| `type` | `VARCHAR(24)` | CHECK in (`domain`, `subdomain`, `ip_address`, `url`, `endpoint`, `host`, `service`, `technology`) | Drives asset-specific views and scanner targeting. |
| `value` | `TEXT` | — | Canonical asset value (hostname, IP, URL, technology name). |
| `resolved_ips` | `JSONB` | — | Cached A/AAAA results from `target_resolver.py` for historical comparison. |
| `status` | `VARCHAR(20)` | CHECK in (`new`, `active`, `inactive`, `verified`, `archived`) | Asset lifecycle and freshness. |
| `source` | `VARCHAR(40)` | — | Discovery source (`manual`, `subdomain.py`, `dns.py`, `nmap`, `nuclei`, `import`). |
| `tags` | `JSONB` | — | Operator labels for grouping and filtering. |
| `technologies` | `JSONB` | — | Fingerprinted stack (framework, WAF, server) from `assets/technologies.py`. |
| `metadata` | `JSONB` | — | Extra structured data (ports, banners, TLS info). |
| `first_seen_at`, `last_seen_at` | `TIMESTAMPTZ` | — | Temporal asset history and stale-asset detection. |
| `created_at`, `updated_at`, `deleted_at` | `TIMESTAMPTZ` | — | Lifecycle tracking. |
| `UNIQUE (project_id, type, value)` | — | UQ | Prevents duplicate inventory rows per project. |

---

### 2.13 `asset_relationships`
Graph edges between assets (e.g., domain → subdomain, IP → host, host → technology).

| Column | Type | Key | Why it exists |
|---|---|---|---|
| `id` | `UUID` | PK | Edge identifier. |
| `workspace_id` | `UUID` | FK → `workspaces(id)` | Tenant ownership. |
| `parent_asset_id` | `UUID` | FK → `assets(id)` | Source asset in relationship. |
| `child_asset_id` | `UUID` | FK → `assets(id)` | Related/discovered asset. |
| `relationship_type` | `VARCHAR(32)` | CHECK in (`subdomain_of`, `resolves_to`, `hosts`, `uses_technology`, `redirects_to`, `related_to`) | Enables impact/attack-surface traversal in `assets/history.py` and UI. |
| `evidence_ref` | `TEXT` | — | Reference to the DNS record or scan artifact proving the edge. |
| `first_seen_at`, `last_seen_at`, `created_at` | `TIMESTAMPTZ` | — | Tracks relationship persistence over time. |
| `UNIQUE (parent_asset_id, child_asset_id, relationship_type)` | — | UQ | Idempotent discovery on repeated scans. |

---

### 2.14 `scan_jobs`
Execution intent and lifecycle for queued scans (separate from findings).

| Column | Type | Key | Why it exists |
|---|---|---|---|
| `id` | `UUID` | PK | Job ID used as Celery task ID and correlation key. |
| `workspace_id` | `UUID` | FK → `workspaces(id)` | Tenant ownership. |
| `project_id` | `UUID` | FK → `projects(id)` | Engagement context for scope/authorization checks. |
| `authorization_id` | `UUID` | FK → `authorizations(id)` | Pins the exact authorization proof that permitted this job. |
| `module` | `VARCHAR(32)` | CHECK in (`recon`, `web_vapt`, `api_vapt`, `network_vapt`, `workbench`, `report`) | Routes to queue/worker and UI view. |
| `check_type` | `VARCHAR(64)` | — | Specific scan (e.g. `xss`, `sqli`, `bola`, `ssl_tls`, `subdomain`). |
| `target` | `TEXT` | — | Validated target string/descriptor after policy approval. |
| `profile` | `VARCHAR(64)` | — | Safety-tiered configuration profile from `config/*`. |
| `request_payload` | `JSONB` | — | Original validated job parameters (no secrets). |
| `status` | `VARCHAR(24)` | CHECK in (`queued`, `running`, `completed`, `failed`, `cancelled`, `cancelled_policy`) | Drives UI progress and `jobs/job_status.py`. |
| `progress_pct` | `INTEGER DEFAULT 0` | — | Coarse progress for WebSocket updates. |
| `priority` | `INTEGER DEFAULT 0` | — | Queue ordering for scheduler. |
| `attempts` | `INTEGER DEFAULT 0` | — | Retry count with bounded backoff. |
| `celery_task_id` | `VARCHAR(64)` | INDEX | Links DB row to Redis/Celery task for cancellation. |
| `request_id` | `UUID` | INDEX | Correlates HTTP request → worker → logs → audit. |
| `error_summary` | `TEXT` | — | Sanitized failure reason (never secrets or raw stack traces). |
| `started_at`, `finished_at` | `TIMESTAMPTZ` | — | Runtime measurement and timeout enforcement. |
| `created_by` | `UUID` | FK → `users(id)` | Attribution of job submission. |
| `created_at`, `updated_at` | `TIMESTAMPTZ` | — | Lifecycle timestamps. |

---

### 2.15 `scan_results`
Raw and normalized outputs of a scan job; **candidate data, not confirmed findings**.

| Column | Type | Key | Why it exists |
|---|---|---|---|
| `id` | `UUID` | PK | Result record identifier. |
| `workspace_id` | `UUID` | FK → `workspaces(id)` | Tenant ownership. |
| `project_id` | `UUID` | FK → `projects(id)` | Engagement scope. |
| `job_id` | `UUID` | FK → `scan_jobs(id)` | Links result to exact execution. |
| `asset_id` | `UUID` | FK → `assets(id)` NULL | Affected asset when known. |
| `result_type` | `VARCHAR(32)` | CHECK in (`raw_output`, `normalized_candidate`, `asset_delta`, `check_status`, `error`) | Separates unparsed tool output from parsed candidates and per-check outcomes. |
| `check_name` | `VARCHAR(64)` | — | Specific check producing this row (e.g. `xss_reflected`, `jwt_alg_none`). |
| `raw_ref` | `TEXT` | — | Path in `artifacts/scans/<job_id>/` to raw Nmap/Nuclei/HTTP output. |
| `normalized_data` | `JSONB` | — | Candidate structure from `scanners/common/result_parser.py` (payload, parameter, response excerpt, confidence, CVSS/CWE hints). |
| `check_state` | `VARCHAR(24)` | CHECK in (`tested`, `inconclusive`, `not_applicable`, `failed`) | Feeds four-state `coverage/tracker.py`; prevents "no findings = secure". |
| `state_reason` | `TEXT` | — | Why a check was inconclusive or skipped (WAF block, timeout, excluded redirect, rate limit). |
| `confidence` | `NUMERIC(3,2)` | — | Scanner confidence 0.00–1.00 for triage prioritization. |
| `created_at`, `updated_at` | `TIMESTAMPTZ` | — | Audit timestamps. |

---

### 2.16 `findings`
Human-triageable security issues. Automated candidates and validated findings coexist here but are strictly separated by `status`; only `VALIDATED` rows enter default reports.

| Column | Type | Key | Why it exists |
|---|---|---|---|
| `id` | `UUID` | PK | Finding identifier used in reports and evidence links. |
| `workspace_id` | `UUID` | FK → `workspaces(id)` | Tenant ownership; isolation enforced on every query. |
| `project_id` | `UUID` | FK → `projects(id)` | Engagement context. |
| `asset_id` | `UUID` | FK → `assets(id)` NULL | Affected asset / target. |
| `job_id` | `UUID` | FK → `scan_jobs(id)` NULL | Scanner/manual origin; NULL for manually created findings. |
| `scan_result_id` | `UUID` | FK → `scan_results(id)` NULL | Traceability back to raw candidate output. |
| `title` | `VARCHAR(255)` | — | Concise finding headline required in reports and triage lists. |
| `vulnerability_type` | `VARCHAR(64)` | — | Classification (`xss_reflected`, `sqli_boolean`, `bola`, `tls_weak_cipher`, etc.) for charts/OWASP mapping. |
| `severity` | `VARCHAR(16)` | CHECK in (`critical`, `high`, `medium`, `low`, `informational`) | Triage sorting, dashboards, and executive summaries. |
| `cvss_score` | `NUMERIC(3,1)` | — | CVSS v3.1/v4.0 base score (provisional until validated). |
| `cvss_vector` | `VARCHAR(128)` | — | Reproducible CVSS vector string. |
| `cwe` | `VARCHAR(32)` | — | CWE identifier (e.g. `CWE-79`) for standardized remediation. |
| `description` | `TEXT` | — | Technical explanation of the flaw and root cause. |
| `steps_to_reproduce` | `TEXT` | — | Numbered reproduction steps required for actionable bug bounty reports. |
| `impact` | `TEXT` | — | Business/security consequence used in executive and technical reports. |
| `remediation` | `TEXT` | — | Concrete fix and verification guidance for engineering teams. |
| `status` | `VARCHAR(24)` | CHECK in (`candidate`, `new`, `triaged`, `validated`, `false_positive`, `duplicate`, `fixed`) | **Separates automated candidates from confirmed findings** per Security Rule 7. |
| `duplicate_of_id` | `UUID` | FK → `findings(id)` NULL | Link to canonical finding when deduplicated. |
| `fingerprint` | `TEXT` | INDEX | Hash of project + type + asset + parameter + evidence for `duplicate_detection.py`. |
| `confidence` | `NUMERIC(3,2)` | — | Scanner/manual confidence for triage ordering. |
| `discovered_by` | `UUID` | FK → `users(id)` | Researcher attribution used in reports and bounty submission records. |
| `discovered_at` | `TIMESTAMPTZ` | — | Discovery date printed in reports and used for program timelines. |
| `validated_by` | `UUID` | FK → `users(id)` NULL | Researcher who confirmed the issue (NULL for candidates). |
| `validated_at` | `TIMESTAMPTZ` | — | Validation timestamp for audit and report filtering. |
| `program_reference` | `VARCHAR(160)` | — | Program/platform report ID or submission reference (HackerOne/Bugcrowd/Intigriti/internal ticket). |
| `metadata` | `JSONB` | — | OWASP category, CVE, tags, payload metadata, triage notes. |
| `created_at`, `updated_at`, `deleted_at` | `TIMESTAMPTZ` | — | Lifecycle and soft delete. |

---

### 2.17 `finding_evidence`
Join table linking findings to redacted evidence files with per-finding context.

| Column | Type | Key | Why it exists |
|---|---|---|---|
| `id` | `UUID` | PK | Association identifier. |
| `workspace_id` | `UUID` | FK → `workspaces(id)` | Tenant ownership. |
| `finding_id` | `UUID` | FK → `findings(id)` | Finding supported by this evidence. |
| `evidence_file_id` | `UUID` | FK → `evidence_files(id)` | Actual stored artifact. |
| `evidence_type` | `VARCHAR(32)` | CHECK in (`request_response`, `screenshot`, `har`, `log`, `poc`, `other`) | Determines rendering in `EvidenceVault.tsx` and report templates. |
| `caption` | `TEXT` | — | Human explanation of what the proof demonstrates. |
| `is_redacted` | `BOOLEAN DEFAULT FALSE` | — | Gate for display/export; reports refuse unredacted evidence. |
| `sort_order` | `INTEGER DEFAULT 0` | — | Deterministic ordering in PDF/HTML reports. |
| `created_by`, `created_at`, `updated_at` | `UUID`, `TIMESTAMPTZ` | FK → `users(id)` | Attribution and lifecycle. |

---

### 2.18 `evidence_files`
Encrypted evidence artifacts in `storage/` with integrity verification (separate from join metadata).

| Column | Type | Key | Why it exists |
|---|---|---|---|
| `id` | `UUID` | PK | Evidence identifier; used in generated storage path. |
| `workspace_id` | `UUID` | FK → `workspaces(id)` | Tenant ownership. |
| `project_id` | `UUID` | FK → `projects(id)` | Engagement boundary for download RBAC. |
| `storage_path` | `TEXT` | — | Server-generated UUID path under `storage/evidence/<project_id>/`; never user-supplied. |
| `original_filename` | `VARCHAR(255)` | — | Display name, sanitized before any download header. |
| `content_type` | `VARCHAR(120)` | — | Validated MIME type (magic-byte checked by `evidence/upload.py`). |
| `size_bytes` | `BIGINT` | — | Enforces `config/app.json` upload ceilings. |
| `sha256_hash` | `TEXT` | — | Integrity hash verified by `evidence/integrity.py` before serving; mismatch blocks download. |
| `encryption_key_id` | `VARCHAR(64)` | — | References `vault/` key for encryption at rest and rotation. |
| `redaction_status` | `VARCHAR(20)` | CHECK in (`pending`, `redacted`, `no_sensitive_data`) | Prevents unredacted secrets/PII in exports. |
| `redaction_metadata` | `JSONB` | — | Rules/regions masked by `evidence/redaction.py` for reproducibility. |
| `uploaded_by` | `UUID` | FK → `users(id)` | Attribution and audit correlation. |
| `created_at`, `updated_at`, `deleted_at` | `TIMESTAMPTZ` | — | Lifecycle and soft delete. |

---

### 2.19 `research_notes`
Workbench/engagement notes written by researchers.

| Column | Type | Key | Why it exists |
|---|---|---|---|
| `id` | `UUID` | PK | Note identifier. |
| `workspace_id` | `UUID` | FK → `workspaces(id)` | Tenant ownership. |
| `project_id` | `UUID` | FK → `projects(id)` | Engagement context. |
| `asset_id` | `UUID` | FK → `assets(id)` NULL | Optional target association. |
| `finding_id` | `UUID` | FK → `findings(id)` NULL | Optional finding association. |
| `author_id` | `UUID` | FK → `users(id)` | Note ownership/edit permission. |
| `title` | `VARCHAR(200)` | — | Quick identification in `ResearchNotes.tsx`. |
| `content` | `TEXT` | — | Markdown/plain research observations (rendered safely, never raw HTML). |
| `pinned` | `BOOLEAN DEFAULT FALSE` | — | Highlights important hypotheses for the team. |
| `created_at`, `updated_at`, `deleted_at` | `TIMESTAMPTZ` | — | Version/audit context. |

---

### 2.20 `coverage_records`
Four-state test coverage per target/module/check (Security Rule 11).

| Column | Type | Key | Why it exists |
|---|---|---|---|
| `id` | `UUID` | PK | Coverage entry identifier. |
| `workspace_id` | `UUID` | FK → `workspaces(id)` | Tenant ownership. |
| `project_id` | `UUID` | FK → `projects(id)` | Engagement context. |
| `asset_id` | `UUID` | FK → `assets(id)` NULL | Covered target when asset-scoped. |
| `module` | `VARCHAR(32)` | — | `recon`, `web_vapt`, `api_vapt`, `network_vapt`, `workbench`. |
| `check_name` | `VARCHAR(64)` | — | Specific check (e.g. `xss_dom`, `jwt_alg_none`, `ssl_tls`). |
| `state` | `VARCHAR(24)` | CHECK in (`tested`, `not_tested`, `inconclusive`, `not_applicable`) | **Explicit four-state model**; "no findings" never implies "secure". |
| `reason` | `TEXT` | — | Why inconclusive/not-applicable (WAF, timeout, excluded, rate-limited). |
| `job_id` | `UUID` | FK → `scan_jobs(id)` NULL | Execution that produced this state. |
| `recorded_by` | `UUID` | FK → `users(id)` NULL | Researcher for manual coverage updates. |
| `evidence_ref` | `TEXT` | — | Link to `artifacts/` supporting the state. |
| `created_at`, `updated_at` | `TIMESTAMPTZ` | — | Freshness tracking; scope changes reset coverage to `not_tested`. |
| `UNIQUE (project_id, COALESCE(asset_id, '00000000-...'), module, check_name)` | — | UQ | One state per target/module/check (enforced via unique index expression). |

---

### 2.21 `reports`
Generated technical, executive, and per-finding report artifacts in `reports/`.

| Column | Type | Key | Why it exists |
|---|---|---|---|
| `id` | `UUID` | PK | Report identifier for download links and audit correlation. |
| `workspace_id` | `UUID` | FK → `workspaces(id)` | Tenant ownership. |
| `project_id` | `UUID` | FK → `projects(id)` | Engagement context. |
| `job_id` | `UUID` | FK → `scan_jobs(id)` NULL | Async generation job when queued. |
| `report_type` | `VARCHAR(24)` | CHECK in (`technical`, `executive`, `finding`, `coverage`) | Selects `full_report_template.html` or `finding_report_template.html`. |
| `format` | `VARCHAR(16)` | CHECK in (`pdf`, `html`) | Export format produced by `pdf_export.py` / `html_export.py` / `finding_pdf_export.py`. |
| `template_version` | `VARCHAR(32)` | — | Reproducibility of rendered layout and disclaimer text. |
| `filters` | `JSONB` | — | Date range, severities, findings included, include_redacted_evidence flag. |
| `storage_path` | `TEXT` | — | Server-generated path under `reports/`. |
| `sha256_hash` | `TEXT` | — | Integrity hash for downloaded artifact. |
| `status` | `VARCHAR(20)` | CHECK in (`queued`, `generating`, `ready`, `failed`) | UI download gating. |
| `generated_by` | `UUID` | FK → `users(id)` | Attribution for sensitive export audit. |
| `generated_at`, `created_at`, `updated_at` | `TIMESTAMPTZ` | — | Report date printed on cover page and retention. |

---

### 2.22 `integrations`
Configured external tool/API connections (secrets stored only as `vault/` references).

| Column | Type | Key | Why it exists |
|---|---|---|---|
| `id` | `UUID` | PK | Integration identifier. |
| `workspace_id` | `UUID` | FK → `workspaces(id)` | Tenant ownership. |
| `name` | `VARCHAR(40)` | CHECK in (`nmap`, `nuclei`, `burp`, `zap`, `custom`) | Selects adapter in `backend/app/integrations/*`. |
| `display_name` | `VARCHAR(120)` | — | Operator label in `IntegrationList.tsx`. |
| `endpoint_url` | `TEXT` | — | Tool service/API base URL (internal network). |
| `secret_ref` | `TEXT` | — | Reference to credential in `vault/`; no plaintext API keys. |
| `safe_profile` | `VARCHAR(64)` | — | Allowlisted Nmap/Nuclei/Burp/ZAP profile from `config/*`. |
| `config` | `JSONB` | — | Non-secret tool options (timeouts, template sets, concurrency). |
| `status` | `VARCHAR(20)` | CHECK in (`disconnected`, `connected`, `error`, `disabled`) | Connection health state. |
| `last_health_check_at` | `TIMESTAMPTZ` | — | Detects stale/broken tool connections. |
| `created_by` | `UUID` | FK → `users(id)` | Attribution. |
| `created_at`, `updated_at`, `deleted_at` | `TIMESTAMPTZ` | — | Lifecycle tracking. |
| `UNIQUE (workspace_id, name)` | — | UQ | One primary connection per tool per workspace. |

---

### 2.23 `audit_logs`
Append-only, security-relevant event trail (Security Rule 9).

| Column | Type | Key | Why it exists |
|---|---|---|---|
| `id` | `UUID` | PK | Event identifier; monotonic sequence can be added for tamper checks. |
| `workspace_id` | `UUID` | FK → `workspaces(id)` NULL | Tenant scope (NULL for pre-workspace auth events). |
| `actor_user_id` | `UUID` | FK → `users(id)` NULL | Who performed the action (NULL for system/worker events). |
| `action` | `VARCHAR(64)` | INDEX | Event type from `audit/events.py` (login, scope_denied, scan_started, finding_validated, report_exported, ...). |
| `entity_type`, `entity_id` | `VARCHAR(40)`, `UUID` | — | What object was acted upon. |
| `target` | `TEXT` | — | Target URL/host involved, when applicable. |
| `decision` | `VARCHAR(20)` | CHECK in (`allow`, `deny`, `info`) | Records policy allow/deny outcomes explicitly. |
| `denial_reason` | `VARCHAR(64)` | — | Code from `docs/SCOPE_VALIDATION.md` when denied. |
| `request_id`, `job_id` | `UUID` | INDEX | End-to-end correlation across `core/middleware.py`, `jobs/worker.py`, and `logs/`. |
| `ip_address` | `INET` | — | Source of operator action. |
| `metadata` | `JSONB` | — | Redacted structured detail (policy rule IDs, proof ID, payload count); **never secrets**. |
| `prev_hash`, `event_hash` | `TEXT` | — | Optional hash-chain for tamper evidence. |
| `created_at` | `TIMESTAMPTZ` | INDEX | When it happened; no `updated_at` or `deleted_at` (append-only). |

---

### 2.24 `notifications`
In-app notification records and delivery state.

| Column | Type | Key | Why it exists |
|---|---|---|---|
| `id` | `UUID` | PK | Notification identifier. |
| `workspace_id` | `UUID` | FK → `workspaces(id)` | Tenant ownership. |
| `user_id` | `UUID` | FK → `users(id)` | Recipient. |
| `event_type` | `VARCHAR(48)` | — | e.g. `scan_completed`, `scan_failed`, `authorization_expiring`, `finding_assigned`, `report_ready`. |
| `title` | `VARCHAR(200)` | — | Short in-app headline. |
| `body` | `TEXT` | — | Redacted human-readable detail. |
| `entity_type`, `entity_id` | `VARCHAR(40)`, `UUID` | — | Deep-link target in the frontend. |
| `channel` | `VARCHAR(20)` | CHECK in (`in_app`, `email`, `webhook`) | Delivery mechanism configured in `NotificationSettings.tsx`. |
| `delivery_status` | `VARCHAR(20)` | CHECK in (`pending`, `sent`, `failed`, `suppressed`) | Delivery tracking and retry. |
| `read_at` | `TIMESTAMPTZ` | — | Unread badge state. |
| `created_at`, `updated_at` | `TIMESTAMPTZ` | — | Lifecycle timestamps. |

---

## 3. Indexes and Constraints Summary

| Table | Recommended Indexes / Constraints |
|---|---|
| `users` | `UNIQUE(email)`, `CHECK(status)` |
| `user_sessions` | `(user_id, expires_at)`, `UNIQUE(refresh_token_hash)` |
| `workspace_members` | `UNIQUE(workspace_id, user_id)` |
| `program_policy_versions` | `(program_id, version)` unique, `(effective_from, effective_to)` |
| `projects` | `(workspace_id, status)`, `(program_id)` |
| `authorizations` | `(project_id, valid_to)`, `(workspace_id, revoked_at)` |
| `scope_targets`, `excluded_targets` | `(project_id, is_active)` |
| `assets` | `UNIQUE(project_id, type, value)`, `(workspace_id, status)`, GIN on `tags` |
| `scan_jobs` | `(workspace_id, status, created_at DESC)`, `(celery_task_id)`, `(request_id)` |
| `scan_results` | `(job_id, result_type)`, `(project_id, check_state)` |
| `findings` | `(project_id, status, severity)`, `(workspace_id, discovered_at DESC)`, `INDEX(fingerprint)`, `CHECK(status)`, `CHECK(severity)` |
| `finding_evidence` | `(finding_id, sort_order)` unique |
| `evidence_files` | `(workspace_id, project_id)`, `CHECK(redaction_status)` |
| `coverage_records` | unique expression index on `(project_id, COALESCE(asset_id, zero-uuid), module, check_name)` |
| `reports` | `(project_id, created_at DESC)`, `(generated_by)` |
| `audit_logs` | `(workspace_id, created_at DESC)`, `(action, created_at DESC)`, `(request_id)`, `(job_id)` |
| `notifications` | `(user_id, read_at, created_at DESC)` |

---

## 4. Tenant Isolation and Separation Rules (Summary)

1. **UUID PKs only**, generated server-side; clients never choose IDs.
2. **`workspace_id` on every workspace-owned table**, indexed, and always derived from the authenticated session/JWT — never trusted from client input without verifying membership in `workspace_members`.
3. **Repository invariant:** every SELECT/UPDATE/DELETE includes `WHERE workspace_id = :authorized_workspace_id`; cross-workspace foreign keys are prevented by service-level validation and (optionally) PostgreSQL RLS.
4. **Separation of concerns:** `scan_jobs` = execution intent/status; `scan_results` = raw and normalized candidate output/check states; `findings` = triageable security issues with `status` separating `candidate` from `validated`; `finding_evidence`/`evidence_files` = redacted encrypted proof; reports consume only validated findings by default.
5. **Audit immutability:** `audit_logs` has insert-only application access; secret values and raw unredacted payloads are never stored there.

---

## 5. Migration and Evolution Policy

- All schema changes go through Alembic revisions in `backend/migrations/` generated from `backend/app/models/*` and reviewed against this document.
- Migrations must be reversible (`downgrade`) where feasible and must not lock large tables during production hours; add nullable columns first, backfill, then add constraints.
- Policy/scope changes increment `program_policy_versions.version` rather than overwriting historical rules so past scan decisions remain provable.
- Retention: `scan_results.raw_ref` artifacts in `artifacts/` expire per `config/app.json`; `evidence_files`, `findings`, `authorizations`, `coverage_records`, and `audit_logs` are retained for the engagement/legal period and archived rather than deleted.
