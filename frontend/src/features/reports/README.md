# Reports

## 1. PURPOSE

This feature folder produces the **deliverables of a BugHunter Pro engagement**: sanitized technical vulnerability reports and executive risk summaries for clients or bug-bounty platforms. It aggregates validated findings, redacted evidence, scope/authorization metadata, coverage statistics, and remediation guidance into exportable PDF/HTML documents.

All rendering and sanitization happen in the backend (`backend/app/reporting/`), which writes final artifacts to `reports/`. The frontend selects content, previews sanitized output, and downloads files; it never builds reports from raw, unredacted finding or evidence data.

## 2. WHAT GOES HERE

- `README.md` — This architecture and implementation guide for the Reports feature.
- `ReportDashboard.tsx` — Report hub: list of generated reports, engagement/project selector, report status (`DRAFT`/`GENERATING`/`READY`/`FAILED`), format (PDF/HTML), template type, sanitization approval state, export history, and download actions.
- `GenerateReport.tsx` — Report creation wizard: choose Technical or Executive template, select projects/scopes and `VALIDATED` (or `FIXED`) findings, set inclusion options (redacted evidence, reproduction steps, CVSS tables, appendices, cover page/disclaimer), preview the sanitization checklist, and submit a generation job.
- `TechnicalReport.tsx` — Technical report preview/editor view: structured sections for executive summary of impact, scope and authorization reference, methodology, asset/coverage matrix, detailed finding cards (CVSS vector, CWE/OWASP mapping, affected endpoints, redacted request/response proof, reproduction steps, remediation), and appendices.
- `ExecutiveReport.tsx` — Executive-level preview: risk posture summary, severity distribution charts, business-impact narrative, remediation roadmap/prioritization, engagement scope boundaries, and confidentiality notice — deliberately omitting exploit steps and sensitive raw evidence.

## 3. CONCEPT/LOGIC

**Cross-cutting rules for every component in this folder:**
- **Input:** authenticated user with report/export permission, project/program/authorization proof, finding IDs (from `features/findings`), approved evidence IDs (from `features/evidence`), coverage data (from `features/coverage`), and template/export options.
  - **Process:** UI submits generation parameters via `frontend/src/services/api.ts` → `backend/app/api/routes/reports.py` → `backend/app/reporting/report_generator.py`. The generator re-checks scope/authorization, filters findings to eligible validation states, requires `REDACTED`/`APPROVED` evidence, applies `backend/app/evidence/redaction.py` to all embedded strings, renders `backend/app/reporting/templates/*` through `pdf_export.py` / `html_export.py`, and writes sanitized artifacts into `reports/`.
  - **Output:** downloadable PDF/HTML report files, generation job status, and audit events.
  - **Validations / security rules:** the UI **never bypasses backend scope or redaction checks**. Reports cannot include out-of-scope assets, expired/unauthorized engagements, unvalidated findings (unless explicitly marked draft/internal), or unredacted evidence. `GenerateReport.tsx` displays a client-side checklist, but `report_generator.py` is authoritative: residual secrets (tokens, cookies, API keys, JWTs, PII) block generation or are stripped before rendering. Download endpoints verify user permissions and issue short-lived access to `reports/`. Generating, re-generating, previewing sensitive sections, and downloading are all recorded in `backend/app/audit/logger.py`.

**Component-specific logic:**

- `ReportDashboard.tsx` — **Input:** report metadata from `api/routes/reports.py` and job state from `backend/app/jobs/job_status.py`.
  - **Process:** lists historical reports with author, template, finding count, sanitization approval, and file hash.
  - **Output:** report catalog with preview/download/re-generate actions.
  - **Validations:** reports tied to revoked authorization are marked restricted and cannot be downloaded until re-approved.
- `GenerateReport.tsx` — **Input:** template type, target scope, finding selection, evidence inclusion flags, and disclosure level.
  - **Process:** validates selections for UX, posts a report job to `report_generator.py` (Celery via `jobs/queue.py` for large reports), and shows progress.
  - **Output:** `job_id` and resulting report record.
  - **Validations:** requires at least one in-scope authorized project; unapproved evidence or unredacted finding proof triggers a blocking warning; destructive/exploit payload details are excluded from executive templates.
- `TechnicalReport.tsx` — **Input:** sanitized technical report payload or generated HTML preview.
  - **Process:** organizes CVSS/CWE-ranked findings, attaches approved redacted screenshots/traces, and links each finding back to `features/findings`.
  - **Output:** reviewable technical document ready for PDF/HTML export.
  - **Validations:** proof excerpts are rendered as escaped text; secret patterns are stripped by `evidence/redaction.py`; findings without `VALIDATED`/`FIXED` status are excluded from client-facing output.
- `ExecutiveReport.tsx` — **Input:** aggregated severity counts, business-impact summaries, coverage metrics, and remediation priorities.
  - **Process:** renders charts and narrative via `report_generator.py` with confidentiality and scope statements.
  - **Output:** non-technical risk report.
  - **Validations:** never includes raw exploit code, credentials, tokens, or unredacted evidence; all claims trace to backend-validated findings.

## 4. HOW IT CONNECTS

- `features/reports/ReportDashboard.tsx` → `services/api.ts` → `backend/app/api/routes/reports.py` → `backend/app/jobs/job_status.py` → `reports/` output; audit via `backend/app/audit/logger.py`.
- `features/reports/GenerateReport.tsx` → `api/routes/reports.py` → `backend/app/reporting/report_generator.py` → `policies/authorization.py` + `policies/scope_validator.py` + `backend/app/core/permissions.py` → `backend/app/jobs/queue.py` → `backend/app/jobs/worker.py`.
- `features/reports/TechnicalReport.tsx` → `reporting/report_generator.py` → `backend/app/findings/service.py` + `backend/app/findings/severity.py` + `backend/app/evidence/redaction.py` + `backend/app/evidence/integrity.py` → `reporting/pdf_export.py` + `reporting/html_export.py` → `reporting/templates/full_report_template.html` → `reports/`.
- `features/reports/ExecutiveReport.tsx` → `reporting/report_generator.py` → `backend/app/coverage/coverage_matrix.py` + `backend/app/api/routes/dashboard.py` → sanitized charts → `reports/`.
- Single-finding export path: `features/findings/services/findingPdf.service.ts` → `backend/app/reporting/finding_pdf_export.py` → `reporting/templates/finding_report_template.html` → `reports/`.
- Upstream inputs: `features/findings`, `features/evidence`, `features/coverage`, `features/scope`; every generation/download event appears in `features/audit`.

## 5. EXAMPLE FLOW

1. Researcher opens `GenerateReport.tsx`, selects an authorized engagement, the Technical template, and a set of `VALIDATED` findings from `features/findings`.
2. Backend `report_generator.py` re-verifies authorization proof, scope membership, and user permission; `VALIDATED` and approved redacted evidence IDs are filtered from the request.
3. `evidence/redaction.py` scans all included proof snippets and screenshots for tokens/PII; any unapproved artifact is excluded or blocks generation with a clear reason.
4. The generation job is queued via `jobs/queue.py`; `ReportDashboard.tsx` shows `GENERATING` status via `websocket.service.ts` or polling.
5. `pdf_export.py` renders `templates/full_report_template.html` with CVSS/CWE tables, redacted evidence, and coverage summary, writing the sanitized PDF to `reports/`.
6. `TechnicalReport.tsx` previews the sanitized document; `ExecutiveReport.tsx` provides the risk-only variant without exploit details.
7. Researcher downloads via `ReportDashboard.tsx`; `audit/logger.py` records generation and download with actor, report ID, and file hash.
