# Artifacts

## PURPOSE
The `artifacts/` folder stores intermediate and reviewable outputs produced during scanning, analysis, builds, and report preparation. It is a scratch/audit-friendly area for raw tool output (Nmap XML, Nuclei JSONL, HAR captures, JS analysis dumps) before normalization into database records, plus build/test artifacts that should not pollute `reports/` or `storage/`.

## WHAT GOES HERE
- `README.md` — this document.
- Runtime subfolders created in later phases, e.g., `scans/<job_id>/` (raw scanner output), `parsed/` (normalized candidate findings), `builds/` (frontend bundles), `test-reports/` (pytest/Vitest outputs), and `imports/` (program scope/policy documents awaiting parsing).

## CONCEPT/LOGIC
- **Input**: raw results from `backend/app/scanners/*` and `backend/app/integrations/*`, CI build/test output, and uploaded program policy/scope documents.
- **Process**: `backend/app/scanners/common/result_parser.py` reads raw artifacts, normalizes them into asset/finding dictionaries, and passes them to `backend/app/findings/*` and `backend/app/assets/*`; `backend/app/programs/policy_parser.py` and `scope_parser.py` read imported documents to create program scope records. Artifacts are keyed by `job_id`/`project_id` for traceability and may be pruned by retention policy.
- **Output**: persisted database records, generated reports (copied to `reports/`), and reproducible raw evidence for debugging false positives or validator decisions.
- **Validations / security rules**: raw tool output may contain target secrets/tokens/PII — treat as sensitive, never commit to Git, never serve publicly from the frontend; sanitize paths to prevent directory traversal (`job_id` validated as UUID); size/age caps enforced to avoid disk exhaustion; file permissions restricted; raw artifacts are not shown to users without redaction via `backend/app/evidence/redaction.py`.

## HOW IT CONNECTS
- Written by `backend/app/jobs/worker.py`, `backend/app/scanners/common/*`, and `backend/app/integrations/*`.
- Read by `backend/app/scanners/common/result_parser.py`, `backend/app/programs/policy_parser.py`, and `backend/app/programs/scope_parser.py`.
- Normalized results flow to `backend/app/assets/*`, `backend/app/findings/*`, `backend/app/coverage/*`, and ultimately `frontend/src/features/*` UI views.
- `.gitignore` excludes generated artifact files from version control.

## EXAMPLE FLOW
1. A Celery worker runs a Nuclei/Nmap scan and writes raw JSON/XML into `artifacts/scans/<job_id>/`.
2. `result_parser.py` parses the raw file into normalized candidate findings with source metadata.
3. `findings/validation.py` + `duplicate_detection.py` filter false positives and duplicates; confirmed findings are saved to PostgreSQL.
4. `coverage/tracker.py` marks the target/module covered and `audit/logger.py` records completion.
5. Raw artifact remains available for investigator review (redacted) and is deleted after the retention window.
