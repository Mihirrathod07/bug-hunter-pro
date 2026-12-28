# Finding Services

## 1. PURPOSE

This folder holds **client-side service helpers for the Findings feature** — thin, typed wrappers around `frontend/src/services/api.ts` that keep UI components free of raw HTTP/export mechanics. Its primary responsibility is coordinating single-finding PDF export requests so that sanitization and file generation always happen on the backend rather than in the browser.

The browser must never assemble a PDF from raw, unredacted finding or evidence data; it only requests a job/file from the backend and handles the resulting download.

## 2. WHAT GOES HERE

- `README.md` — This architecture and implementation guide for client-side finding services.
- `findingPdf.service.ts` — Typed service for requesting, polling, and downloading an individual finding's PDF report. Key responsibilities:
  - Accepts `findingId`, optional `includeEvidence`, `includeRedactedProof`, and `template` options from the calling view.
  - Calls the findings/report export endpoint through `frontend/src/services/api.ts`, relying on the shared auth/CSRF headers and error interceptor.
  - Tracks export job status (or resolves a short-lived download URL) and triggers the browser download of the backend-generated sanitized PDF.
  - Normalizes backend error codes (`NOT_AUTHORIZED`, `EVIDENCE_NOT_REDACTED`, `PERMISSION_DENIED`, `RATE_LIMITED`) into UI-friendly messages without exposing raw finding content.
  - Performs **no** PDF rendering, evidence manipulation, or secret redaction client-side.

## 3. CONCEPT/LOGIC

- **Input:** `findingId`, user's auth session/CSRF header (handled by `services/api.ts`), export options (include redacted evidence, include remediation, template variant), and current `workspace_id` / `project_id` context.
  - **Process:**
  1. Validates that `findingId` is present and export options are well-formed for UX feedback (not a security boundary).
  2. Calls `POST /api/findings/{findingId}/export/pdf` (or the equivalent route exported by `backend/app/api/routes/findings.py` / `reports.py`) through `services/api.ts`.
  3. Backend `backend/app/reporting/finding_pdf_export.py` loads the canonical finding, verifies workspace permission (`core/permissions.py`), applies `backend/app/evidence/redaction.py` to all embedded request/response/evidence content, renders `backend/app/reporting/templates/finding_report_template.html` via `pdf_export.py`, and writes the sanitized artifact under `reports/`.
  4. The service either receives the sanitized file stream or polls the export status via `backend/app/jobs/job_status.py`, then initiates the download with a safe filename derived by the backend (never from unsanitized user input).
  - **Output:** a sanitized downloadable PDF, export status/error messages, and an audit record of the export action.
  - **Validations / security rules:** the UI **never bypasses backend scope or redaction checks**. Export requires authorization proof and active workspace membership; unvalidated or out-of-scope targets are excluded from the exported document; secrets, API keys, session cookies, JWTs, and PII are stripped by `evidence/redaction.py` before rendering. Download URLs are short-lived and scoped to the requesting user/project, and the filename is generated server-side so unsanitized target strings never reach the filesystem or `Content-Disposition`. Any export failure (missing redaction approval, locked finding, permission denied) is surfaced without leaking raw finding content. The service never constructs an export URL from user-supplied paths and never falls back to a client-side PDF generator when the backend refuses the request. Every export is logged by `backend/app/audit/logger.py` as a mutating/read-sensitive action.
- **Shared invariants with the parent Findings feature:** CVSS/CWE metadata comes from `backend/app/findings/severity.py`, validation state from `backend/app/findings/validation.py` (`NEW → TRIAGED → VALIDATED → FALSE_POSITIVE → FIXED`), and any proof attached to the PDF must be `REDACTED`/`APPROVED` in `backend/app/models/evidence.py`.

## 4. HOW IT CONNECTS

- `features/findings/services/findingPdf.service.ts` → `frontend/src/services/api.ts` → `backend/app/api/routes/findings.py` (and `backend/app/api/routes/reports.py` for status/download) → `backend/app/reporting/finding_pdf_export.py` → `backend/app/reporting/pdf_export.py` + `backend/app/reporting/templates/finding_report_template.html` → `reports/` output.
- Sanitization dependency chain: `finding_pdf_export.py` → `backend/app/evidence/redaction.py` → `backend/app/evidence/integrity.py` (attached evidence validation) → `backend/app/findings/service.py` (canonical finding data).
- Permission and audit chain: `backend/app/core/permissions.py` + `backend/app/policies/authorization.py` → `backend/app/audit/events.py` → `backend/app/audit/logger.py`.
- Called by: `features/findings/FindingDetails.tsx`, `features/findings/FindingList.tsx` (bulk/single export), and `features/reports/GenerateReport.tsx` for finding-level exports.

## 5. EXAMPLE FLOW

1. Researcher clicks "Export Finding PDF" in `FindingDetails.tsx` for a `VALIDATED` finding.
2. `findingPdf.service.ts` calls the export endpoint through `services/api.ts`, passing `findingId` and redaction/evidence options.
3. Backend verifies workspace permissions, loads the finding from `findings/service.py`, and ensures the target and authorization proof are still valid.
4. `finding_pdf_export.py` passes proof excerpts and evidence through `evidence/redaction.py`, removing tokens, cookies, and PII.
5. `pdf_export.py` renders `finding_report_template.html` and writes the sanitized PDF to `reports/`.
6. `findingPdf.service.ts` receives the download handle/URL and triggers the browser download; `audit/logger.py` records the export with actor, finding ID, and timestamp.
