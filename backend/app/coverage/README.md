# Coverage Module

## 1. Purpose
The `backend/app/coverage` module tracks what has been tested across the attack surface. It provides a module × target coverage matrix, identifies gaps, and records progress as jobs complete. This helps VAPT teams prove due diligence and avoid blind spots.

Coverage is derived from real job outcomes and registered test modules, not assumptions. It must be workspace/project scoped and auditable.

## 2. What Goes Here
- `README.md` — This documentation.
- `coverage_matrix.py` — Builds the coverage matrix (targets/assets vs. test modules/scanners) with status per cell.
- `gap_analysis.py` — Computes untested/partial/stale coverage gaps and prioritizes them based on risk/surface.
- `tracker.py` — Updates coverage records from job lifecycle events and finding results.

## 3. CONCEPT/LOGIC

### `coverage_matrix.py`
- **Input:** Project ID, asset/target list, enabled modules, job/finding/coverage records.
- **Process:** Build a matrix where rows are targets (or asset groups) and columns are modules (e.g., subdomain, nmap, nuclei, xss, sqli). Compute cell status: `not_run`, `queued`, `running`, `covered`, `failed`, `partial`, `stale`.
- **Output:** Matrix DTO for API/UI (cells, totals, percentages).
- **Validations / security rules:** Workspace/project scoping; only include in-scope targets; pagination/limits for large projects; do not expose other workspace data in aggregates.

### `tracker.py`
- **Input:** Job status events (from `jobs/job_status.py`), module name, target IDs, timestamps, result summary.
- **Process:** Upsert coverage cells on job start/completion/failure/cancellation; record last_run_at, last_job_id, result counts, evidence/finding references.
- **Output:** Updated coverage records.
- **Validations / security rules:** Idempotent updates (safe on retries); only trusted system/job actors can mark coverage as completed; status transitions must align with job states.

### `gap_analysis.py`
- **Input:** Coverage matrix/records, asset criticality, module applicability rules.
- **Process:** Identify missing cells (not run), stale cells (older than threshold), and failed cells needing rerun; prioritize by exposure/criticality.
- **Output:** Gap list with recommended next actions.
- **Validations / security rules:** Recommendations must not suggest scanning out-of-scope targets; include policy reminder/eligibility flag; scoped to project.

## 4. How It Connects
- **`app/models/` (coverage-related tables/models as added):** Persists coverage state.
- **`app/projects/`:** Projects define selected targets/modules.
- **`app/assets/`:** Asset inventory defines coverage surface.
- **`app/jobs/` (`job_status.py`, `worker.py`):** Job state transitions drive tracker updates.
- **`app/findings/`:** Finding outcomes can mark a module as exercised and inform gap priority.
- **`app/reporting/`:** Reports include coverage summaries and gap analysis.
- **`app/audit/events.py`:** Manual coverage overrides (if any) must be audited.

## 5. Example Flow
1. Project starts a nuclei scan job for selected in-scope assets.
2. `jobs/queue.py` creates a job; `tracker.py` marks corresponding matrix cells as `queued/running`.
3. Worker completes the job; `job_status.py` reports completion.
4. `tracker.py` updates cells to `covered` (or `failed/partial`) with timestamps and job ID.
5. `coverage_matrix.py` builds the project matrix for the UI/API.
6. `gap_analysis.py` highlights targets/modules not yet tested or stale, feeding the next planning/reporting cycle.
