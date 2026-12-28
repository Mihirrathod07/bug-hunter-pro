# Generated Reports

## PURPOSE
The `reports/` folder is the output location for final, shareable BugHunter Pro reports generated from validated findings, evidence, coverage data, and engagement metadata. It holds technical reports for engineering teams and executive reports for stakeholders, plus per-finding PDF exports. It is distinct from `storage/` (raw encrypted evidence) and `artifacts/` (intermediate scan output).

## WHAT GOES HERE
- `.gitkeep` — keeps the empty output folder tracked; generated reports are ignored by `.gitignore`.
- `README.md` — this document.
- Runtime outputs in later phases: `technical/<project_id>_technical_<date>.pdf`, `executive/<project_id>_executive_<date>.pdf`, and `findings/<finding_id>.pdf`, with corresponding manifest/hash metadata in PostgreSQL.

## CONCEPT/LOGIC
- **Input**: validated findings from `backend/app/findings/*`, redacted evidence from `backend/app/evidence/*` + `storage/`, scope/authorization metadata from `backend/app/programs/*` and `backend/app/policies/*`, coverage metrics from `backend/app/coverage/*`, and templates in `backend/app/reporting/templates/`.
- **Process**: `backend/app/reporting/report_generator.py` assembles a report payload with severity summaries, CVSS/CWE details, reproduction steps, redacted evidence, and remediation; `pdf_export.py`, `finding_pdf_export.py`, and `html_export.py` render it via templates; output files are written to safe UUID/project-scoped paths with generation metadata and integrity hashes.
- **Output**: downloadable PDF/HTML files returned via `backend/app/api/routes/reports.py` to `frontend/src/features/reports/*`, and persisted copies in `reports/` for operator retrieval.
- **Validations / security rules**: evidence must be redacted before inclusion; report access requires RBAC + workspace ownership and is audit-logged as an export event; no raw credentials, bearer tokens, or unredacted PII in exports; filenames are server-generated to prevent traversal; generated files expire per retention policy and are excluded from Git/Docker images.

## HOW IT CONNECTS
- Produced by `backend/app/reporting/*` using `backend/app/reporting/templates/*`.
- Triggered from `frontend/src/features/reports/GenerateReport.tsx`, `TechnicalReport.tsx`, `ExecutiveReport.tsx`, and `frontend/src/features/findings/services/findingPdf.service.ts`.
- Reads `backend/app/findings/*`, `backend/app/evidence/*`, `backend/app/coverage/*`, `backend/app/programs/*`; logs export events via `backend/app/audit/*`.
- `infra/docker-compose.yml` mounts a persistent `reports/` volume; `.gitignore` prevents committing generated documents.

## EXAMPLE FLOW
1. Researcher selects a project and report type in `GenerateReport.tsx` and requests generation.
2. `api/routes/reports.py` verifies RBAC and enqueues a report job via `jobs/queue.py`.
3. `reporting/report_generator.py` gathers validated findings, redacted evidence from `storage/`, coverage stats, and program scope.
4. `pdf_export.py` renders `full_report_template.html` into `reports/technical/<project>_<timestamp>.pdf` and records the hash.
5. `audit/logger.py` logs the export; the UI provides an authenticated download link to the generated report.
