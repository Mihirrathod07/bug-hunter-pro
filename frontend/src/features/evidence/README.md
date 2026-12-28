# Evidence

## 1. PURPOSE

This feature folder manages the **Evidence Vault** for BugHunter Pro: proof artifacts (screenshots, HTTP traces, logs, configuration snippets, files) that substantiate findings during triage, bug-bounty submission, and client reporting. It centralizes upload, cataloging, screenshot annotation, and mandatory redaction so no raw secret, session token, or PII leaves the platform in a report.

Evidence is bound to an authorized project/finding and verified by the backend (`backend/app/evidence/`) for integrity and redaction status before it can be attached to a validated finding or included in an export.

## 2. WHAT GOES HERE

- `README.md` — This architecture and implementation guide for the Evidence feature.
- `EvidenceVault.tsx` — Searchable artifact catalog for a project/finding: file type, size, SHA-256 integrity hash, uploader, timestamp, redaction status (`PENDING`/`REDACTED`/`APPROVED`), linked finding, and actions (preview, download sanitized copy, attach/detach, delete).
- `UploadEvidence.tsx` — Upload workflow: drag-and-drop/file picker for screenshots, HAR/HTTP traces, logs, or text snippets; target/finding association; automatic secret/PII pre-scan preview; size/type checks; and redaction-required acknowledgement before commit.
- `ScreenshotManager.tsx` — Screenshot organization and annotation view: crop/blur-region markers, captions, ordering, before/after proof grouping, and linking annotated images to reproduction steps while preserving the original hashed artifact.
- `EvidenceRedaction.tsx` — Redaction review workspace: highlights suspected tokens (`Authorization: Bearer ...`, cookies, API keys, JWTs), credentials, emails, phone numbers, and other PII; lets reviewers apply/approve backend redaction masks; shows redacted vs original (restricted) views and locks approval before export use.

## 3. CONCEPT/LOGIC

**Cross-cutting rules for every component in this folder:**
- **Input:** authenticated user, workspace/project, optional `finding_id`, file or text payload, and artifact metadata.
  - **Process:** uploads go through `frontend/src/services/api.ts` → `backend/app/api/routes/evidence.py` → `backend/app/evidence/upload.py` (type/size validation, malware/binary safety checks) → `backend/app/evidence/storage.py` (controlled `storage/` storage with SHA-256 from `backend/app/evidence/integrity.py`) → `backend/app/evidence/redaction.py` (pattern + manual redaction). Previews/downloads are served only through backend endpoints after permission and redaction checks.
  - **Output:** immutable stored artifact with integrity hash, redaction metadata, sanitized preview/download, and audit events.
  - **Validations / security rules:** the UI **never bypasses backend scope or redaction checks**. Uploads must be associated with an in-scope, authorized project; artifacts are not publicly accessible and are never rendered from arbitrary external URLs. **Evidence requires redaction before it can be attached to a `VALIDATED` finding or included in `features/reports` exports**; attempts to export unredacted evidence are rejected by `reporting/`. Original unredacted bytes remain access-controlled for internal verification only. Annotations are stored as non-destructive overlays so the original hash remains verifiable. All uploads, redaction approvals, attachments, downloads, and deletions are recorded in `backend/app/audit/logger.py`.

**Component-specific logic:**

- `EvidenceVault.tsx` — **Input:** project/finding filters and artifact list from `api/routes/evidence.py`.
  - **Process:** joins storage metadata, integrity status, and redaction state; verifies hash on download via `evidence/integrity.py`.
  - **Output:** catalog with sanitized thumbnails and integrity badges.
  - **Validations:** missing/tampered hashes are flagged and blocked from export; only authorized users can view restricted originals.
- `UploadEvidence.tsx` — **Input:** selected file(s) or pasted trace plus target/finding association.
  - **Process:** client-side size/type hinting is UX only; `evidence/upload.py` enforces allowed MIME types, max size, filename sanitization, and scope/finding linkage before writing to `storage/`.
  - **Output:** new evidence ID and initial redaction scan results.
  - **Validations:** executable/dangerous uploads rejected; evidence from out-of-scope targets rejected; user acknowledges that secrets/PII must be redacted before validation use.
- `ScreenshotManager.tsx` — **Input:** stored image artifacts from `EvidenceVault.tsx` plus annotation regions/captions.
  - **Process:** stores annotation metadata server-side (bound to the original artifact hash) and generates redacted/sanitized renders for reports.
  - **Output:** ordered screenshot set illustrating reproduction steps.
  - **Validations:** blur/box regions applied in reports via backend rendering rather than trusting client canvas output; original screenshot remains unmodified and hash-verified.
- `EvidenceRedaction.tsx` — **Input:** detected sensitive-span list from `backend/app/evidence/redaction.py` (regex/entropy/keyword detection for `Bearer` tokens, `Cookie`/`Set-Cookie`, `Authorization`, API keys, JWTs, passwords, emails, phone/ID numbers) plus reviewer-selected custom regions/strings.
  - **Process:** reviewer applies masks server-side; backend re-scans the redacted derivative, computes a new hash, and marks status `REDACTED`/`APPROVED`.
  - **Output:** sanitized artifact safe for `features/findings` and `features/reports`.
  - **Validations:** redaction approval requires a second authorized reviewer for sensitive engagements (configured in `settings/SecuritySettings.tsx`); residual secret hits block approval; every mask/approval is audit-logged.

## 4. HOW IT CONNECTS

- `features/evidence/EvidenceVault.tsx` → `services/api.ts` → `backend/app/api/routes/evidence.py` → `backend/app/evidence/storage.py` + `backend/app/evidence/integrity.py` → `storage/`.
- `features/evidence/UploadEvidence.tsx` → `api/routes/evidence.py` → `backend/app/evidence/upload.py` → `policies/scope_validator.py` + `policies/authorization.py` → `evidence/storage.py` → `evidence/redaction.py`.
- `features/evidence/ScreenshotManager.tsx` → `api/routes/evidence.py` → `evidence/integrity.py` + `evidence/redaction.py` (annotation overlays rendered for sanitized exports).
- `features/evidence/EvidenceRedaction.tsx` → `api/routes/evidence.py` → `evidence/redaction.py` → `backend/app/models/evidence.py` → `backend/app/audit/logger.py`.
- Linking chain: `features/findings/FindingDetails.tsx` and `features/workbench/ResponseViewer.tsx` → `api/routes/evidence.py` → `backend/app/findings/service.py`; export chain: `features/reports` / `features/findings/services/findingPdf.service.ts` → `backend/app/reporting/finding_pdf_export.py` + `report_generator.py` → `evidence/redaction.py` → `reports/`.

## 5. EXAMPLE FLOW

1. A researcher in `features/workbench` captures a response proving BOLA and clicks "Attach Evidence", opening `UploadEvidence.tsx`.
2. `evidence/upload.py` verifies the project is in scope and authorized, checks MIME/size, stores the file in `storage/`, and records its SHA-256 via `evidence/integrity.py`.
3. `evidence/redaction.py` flags an `Authorization: Bearer ...` header and an email in the trace; `EvidenceRedaction.tsx` presents the highlighted spans.
4. The researcher applies masks and an authorized reviewer approves the redacted derivative; `evidence/integrity.py` records the new hash and `audit/logger.py` logs the approval.
5. `ScreenshotManager.tsx` adds a blurred annotation over an account identifier in the accompanying screenshot without altering the original hash.
6. `EvidenceVault.tsx` now shows the artifact as `APPROVED`; it can be attached to the finding in `FindingDetails.tsx`.
7. `features/reports` includes only the redacted derivative; unredacted originals remain access-controlled and never appear in `reports/` output.
