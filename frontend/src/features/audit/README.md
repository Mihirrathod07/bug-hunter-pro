# Audit

## 1. PURPOSE

This feature folder provides the **immutable traceability layer** for BugHunter Pro: a tamper-evident record of every security-relevant user and system action across engagements. Because the platform performs authorized offensive testing, investigators and engagement leads must be able to prove who launched a scan or manual request, what scope was approved, when a finding was validated or downgraded, and when redacted evidence was exported.

The UI is read-only. Audit events are produced exclusively by backend services through `backend/app/audit/events.py` and `backend/app/audit/logger.py`, and are never editable or deletable from the frontend.

## 2. WHAT GOES HERE

- `README.md` — This architecture and implementation guide for the Audit feature.
- `AuditLogs.tsx` — Structured, filterable audit-log console: event ID, timestamp (UTC), actor (user/service/Celery worker), action type, resource type/ID, workspace/project, result (`SUCCESS`/`DENIED`/`ERROR`), source IP/session, policy decision details, integrity/hash-chain verification status, and read-only event detail drawer/export.
- `ActivityHistory.tsx` — Human-readable chronological activity timeline for a project, asset, finding, or user: grouped scan launches and cancellations, manual workbench sends (including preflight denials), finding state transitions and severity edits, evidence uploads/redaction approvals, report generation/downloads, integration changes, and settings/MFA updates.

## 3. CONCEPT/LOGIC

**Cross-cutting rules for every component in this folder:**
- **Input:** authenticated viewer with audit-read permission, filter set (workspace, project, actor, action category, resource ID, time range, result, policy-denial flag), and pagination cursor.
  - **Process:** UI queries `backend/app/api/routes/` audit endpoints backed by `backend/app/audit/logger.py` and `backend/app/audit/events.py`. Backend applies workspace-level authorization (`core/permissions.py`) before returning records and verifies the append-only integrity chain (hash/chaining or equivalent tamper-evidence metadata) where implemented.
  - **Output:** read-only event table, activity timeline, and sanitized audit exports.
  - **Validations / security rules:** **audit logs are immutable** — no edit, delete, or retroactive modification endpoints exist; writes are append-only from trusted backend code, ideally with hash chaining and optional external sink/WORM storage. The UI never bypasses backend scope checks or permission checks: users see only events for workspaces they are authorized to view. Log payloads are redacted via `backend/app/evidence/redaction.py` so tokens, cookies, raw credentials, and PII are never stored in or exported from audit records. Audit exports are sanitized and themselves logged as read-sensitive actions. Filtering is server-side to avoid client-side truncation hiding denied or suspicious events.

**Component-specific logic:**

- `AuditLogs.tsx` — **Input:** server-side filter parameters and paginated event rows.
  - **Process:** groups related events by correlation/job ID, highlights `DENIED` policy preflight decisions from `policies/authorization.py`, `scope_validator.py`, `exclusion_checker.py`, `redirect_validator.py`, and `rate_limits.py`, and displays integrity verification badges.
  - **Output:** compliance-ready audit view and sanitized CSV/JSON export.
  - **Validations:** immutable rows (no inline editing); export requires audit-export permission and logs the export event; sensitive fields masked before rendering.
- `ActivityHistory.tsx` — **Input:** resource-scoped event stream for a finding, project, asset, or user.
  - **Process:** translates raw event types into readable sentences (e.g., "alice moved finding #42 `NEW → TRIAGED → VALIDATED`", "Celery worker denied manual request to out-of-scope host"), linking to the target feature where permitted.
  - **Output:** contextual timeline embedded in `FindingDetails.tsx`, project views, and user activity.
  - **Validations:** does not expose events from unauthorized projects; denials and failed actions are shown rather than hidden; timestamps are normalized to UTC.

## 4. HOW IT CONNECTS

- `features/audit/AuditLogs.tsx` → `services/api.ts` → `backend/app/api/routes/` audit endpoints → `backend/app/audit/logger.py` + `backend/app/audit/events.py` → `backend/app/core/permissions.py` + `backend/app/evidence/redaction.py`.
- `features/audit/ActivityHistory.tsx` → same audit endpoints, filtered by `resource_type`/`resource_id`; embedded in `features/findings/FindingDetails.tsx`, `features/users/UserActivity.tsx`, and project/workspace views.
- Upstream emitters (all mutating or security-sensitive actions): `backend/app/api/routes/api_vapt.py`, `network_vapt.py`, `web_vapt.py`, `workbench/request_handler.py`, `workbench/notes.py`, `workbench/manual_tests.py`, `findings/service.py`, `findings/validation.py`, `findings/severity.py`, `findings/duplicate_detection.py`, `evidence/upload.py`, `evidence/redaction.py`, `reporting/report_generator.py`, `reporting/finding_pdf_export.py`, `integrations/integration_manager.py`, `policies/*`, and `auth/mfa.py` / `settings.py`.
- Policy denial path: `policies/authorization.py` / `scope_validator.py` / `exclusion_checker.py` / `rate_limits.py` → `audit/events.py` (result `DENIED`) → `audit/logger.py`.

## 5. EXAMPLE FLOW

1. A researcher sends a manual request in `features/workbench/RequestEditor.tsx`; `request_handler.py` runs full policy preflight and logs either the approved exchange or a `DENIED` event with the specific policy reason.
2. Every downstream action — starting a scan, creating a finding, changing CVSS/severity, moving `NEW → TRIAGED → VALIDATED`, approving evidence redaction, generating a sanitized report — calls `audit/events.py` → `audit/logger.py`.
3. `logger.py` writes an append-only, redacted event with actor, UTC timestamp, correlation ID, resource, result, and integrity metadata.
4. An engagement lead opens `AuditLogs.tsx`, filters by project and `DENIED` results, and checks the hash-chain verification status.
5. `ActivityHistory.tsx` renders the same events as a readable timeline inside the finding dossier, showing who validated the issue and when.
6. The lead exports a sanitized audit report; `evidence/redaction.py` masks any residual secrets and the export itself is recorded as a new audit event.
