# Findings

## 1. PURPOSE

This feature folder is the **central vulnerability lifecycle cockpit** for BugHunter Pro. Every candidate issue produced by API VAPT, Web VAPT, Network VAPT, recon, or manual Workbench testing lands here, where researchers review evidence, calculate CVSS severity and CWE mapping, detect duplicates, triage/validate states, and hand approved findings to evidence vaulting and report generation.

The UI never decides severity or validity autonomously: canonical state, deduplication fingerprints, CVSS scores, and audit history are owned by `backend/app/findings/`. This folder provides the review, visualization, and action surface backed by that service layer.

## 2. WHAT GOES HERE

- `README.md` — This architecture and implementation guide for the Findings feature.
- `FindingList.tsx` — Searchable, filterable findings table: severity, status, target/asset, OWASP/CWE category, CVSS score, source scan, assignee, duplicate group, and bulk actions (triage, assign, export).
- `FindingDetails.tsx` — Single-finding dossier: description, affected endpoint/host, reproduction steps, sanitized request/response proof, linked redacted evidence, CVSS vector + CWE/OWASP mapping, remediation guidance, discussion, and full state/audit timeline.
- `SeverityManager.tsx` — CVSS v3.1/v4 base-vector editor and severity calculator (None/Low/Medium/High/Critical), CWE and OWASP category assignment, environmental/temporal overrides with justification, and severity distribution summary.
- `DuplicateDetection.tsx` — Duplicate/similarity review workspace: clustering of findings by normalized fingerprint (target + parameter + vulnerability class + sink), side-by-side comparison of candidate duplicates, merge/dismiss controls, and rationale capture.
- `FindingValidation.tsx` — Triage and validation workflow board driving the state machine `NEW → TRIAGED → VALIDATED → FALSE_POSITIVE → FIXED`, with verification checklists, retest evidence requirements, severity re-evaluation, and state-transition guardrails.
- `services/README.md` — Documentation for client-side finding services.
- `services/findingPdf.service.ts` — Client helper that requests a single-finding PDF export from the backend and initiates the sanitized file download (implementation detail documented in `services/README.md`).

## 3. CONCEPT/LOGIC

**Cross-cutting rules for every component in this folder:**
- **Input:** authenticated user with workspace role, project/program context, finding records from `backend/app/models/finding.py`, and linked evidence/workbench exchanges.
  - **Process:** UI reads findings via `backend/app/api/routes/findings.py` and submits transitions/score changes to `backend/app/findings/service.py`. Severity computation, deduplication, and state authorization are enforced server-side; the UI displays computed results.
  - **Output:** validated finding records, deduplication clusters, CVSS/CWE metadata, sanitized finding PDFs, and immutable audit events.
  - **Validations / security rules:** only users with appropriate workspace permissions (`backend/app/core/permissions.py`) may triage, merge, or delete findings. State transitions must follow the allowed graph and require justification for `FALSE_POSITIVE` or severity downgrades. Every linked evidence item must be redacted (`backend/app/evidence/redaction.py`); **report/PDF export requires sanitization** (`backend/app/reporting/finding_pdf_export.py`) and strips secrets, tokens, PII, and unauthorized scope details. All mutating actions (create, severity change, merge, state change, export) are written to `backend/app/audit/logger.py`.

**Component-specific logic:**

- `FindingList.tsx` — **Input:** filter set (project, severity, status, source module, asset, CWE, assignee, date range).
  - **Process:** paginated query through `api/routes/findings.py` with server-side filtering and sorting.
  - **Output:** findings table with severity badges, CVSS chips, status pills, duplicate markers.
  - **Validations:** unredacted proof snippets are never embedded in list rows; bulk actions re-check permissions on each ID server-side.
- `FindingDetails.tsx` — **Input:** `finding_id`.
  - **Process:** loads canonical finding plus `backend/app/findings/correlation.py` related findings, evidence references, and audit timeline; renders sanitized reproduction steps and request/response proof.
  - **Output:** full dossier with actions (edit, attach evidence, send to workbench, export PDF).
  - **Validations:** evidence previews served through `api/routes/evidence.py` only after redaction/integrity check (`evidence/integrity.py`); raw workbench exchanges cannot be pasted unredacted.
- `SeverityManager.tsx` — **Input:** CVSS vector string (e.g., `CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H`), CWE identifier, OWASP category, and optional environmental/temporal metrics.
  - **Process:** `backend/app/findings/severity.py` computes base/environmental score and maps to Critical (9.0–10.0), High (7.0–8.9), Medium (4.0–6.9), Low (0.1–3.9), None (0.0); `correlation.py` validates CWE/OWASP relationships.
  - **Output:** score, severity label, vector breakdown, and remediation priority.
  - **Validations:** malformed vectors rejected; manual overrides beyond scanner-suggested severity require written justification and are audit-logged.
- `DuplicateDetection.tsx` — **Input:** candidate findings and their normalized fingerprints from `backend/app/findings/duplicate_detection.py` (canonical target host/path, parameter name, vulnerability class/CWE, injection sink or object-ID pattern).
  - **Process:** groups near-duplicates and computes similarity score; researcher reviews side-by-side proof, chooses `MERGE` (keeping the strongest evidence/notes), `KEEP_SEPARATE` (distinct root cause or impact), or `MARK_DUPLICATE`.
  - **Output:** canonical finding plus merged evidence/notes and duplicate links.
  - **Validations:** merges are reversible only through audit history; cross-project or out-of-scope merges are blocked; all merge decisions logged.
- `FindingValidation.tsx` — **Input:** candidate finding, triage notes, validation checklist (reproduction confirmed, impact assessed, scope confirmed, evidence attached, false-positive reasoning), and optional retest exchange.
  - **Process:** enforces the state machine `NEW → TRIAGED → VALIDATED → FALSE_POSITIVE → FIXED` in `backend/app/findings/validation.py`: a `NEW` finding must be triaged before validation; `VALIDATED` requires reproducible redacted evidence; `FALSE_POSITIVE` requires documented rationale; `FIXED` requires retest confirmation (and can be reopened as needed under audit).
  - **Output:** updated status, validation metadata, coverage/audit updates.
  - **Validations:** illegal transitions rejected server-side; `VALIDATED` findings cannot be downgraded without justification; every transition recorded with actor and timestamp in `audit/logger.py`.
- `services/findingPdf.service.ts` — thin client wrapper that requests a sanitized single-finding PDF via `backend/app/reporting/finding_pdf_export.py` and downloads it from `reports/` output; see `services/README.md`.

## 4. HOW IT CONNECTS

- `features/findings/FindingList.tsx` → `services/api.ts` → `backend/app/api/routes/findings.py` → `backend/app/findings/service.py` → `backend/app/models/finding.py`; summaries feed `backend/app/api/routes/dashboard.py`.
- `features/findings/FindingDetails.tsx` → `api/routes/findings.py` → `findings/correlation.py` + `backend/app/api/routes/evidence.py` → `backend/app/evidence/integrity.py` + `backend/app/evidence/redaction.py`; "Send to Workbench" → `features/workbench` → `backend/app/workbench/request_handler.py`.
- `features/findings/SeverityManager.tsx` → `api/routes/findings.py` → `backend/app/findings/severity.py` → `backend/app/audit/logger.py`.
- `features/findings/DuplicateDetection.tsx` → `api/routes/findings.py` → `backend/app/findings/duplicate_detection.py` → `findings/service.py` → `audit/logger.py`.
- `features/findings/FindingValidation.tsx` → `api/routes/findings.py` → `backend/app/findings/validation.py` → `findings/service.py` → `backend/app/coverage/tracker.py` + `audit/logger.py`.
- `features/findings/services/findingPdf.service.ts` → `services/api.ts` → `backend/app/api/routes/findings.py` / `backend/app/api/routes/reports.py` → `backend/app/reporting/finding_pdf_export.py` → `reports/` output (sanitized).
- Upstream producers: `backend/app/scanners/api/*`, `backend/app/scanners/web/*`, `backend/app/scanners/network/*`, and `backend/app/workbench/request_handler.py` all submit candidates to `findings/service.py`; downstream consumers: `features/evidence`, `features/reports`, `features/coverage`.

## 5. EXAMPLE FLOW

1. `scanners/api/bola.py` detects a cross-account object access and submits a `NEW` candidate to `findings/service.py` with a normalized duplicate fingerprint and CVSS/CWE suggestion.
2. `FindingList.tsx` displays the new item; `DuplicateDetection.tsx` flags similarity to an older finding, and the researcher chooses `MERGE` after side-by-side review.
3. `FindingDetails.tsx` shows redacted request/response proof linked from `features/evidence` plus reproduction steps.
4. `SeverityManager.tsx` confirms the CVSS vector (`CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N`) and CWE-639 mapping; `findings/severity.py` computes High and `audit/logger.py` records the update.
5. In `FindingValidation.tsx`, the researcher attaches retest evidence and moves the finding `NEW → TRIAGED → VALIDATED`; illegal jumps are rejected by `findings/validation.py`.
6. After remediation, a retest in `features/workbench` passes policy preflight and `FindingValidation.tsx` moves the finding to `FIXED` with documented verification.
7. `services/findingPdf.service.ts` requests a sanitized PDF from `reporting/finding_pdf_export.py`; secrets and PII are stripped before the file is written to `reports/` and downloaded.
