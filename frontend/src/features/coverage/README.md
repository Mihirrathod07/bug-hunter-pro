# Coverage

## 1. PURPOSE

This feature folder answers **"what have we actually tested, and what is still missing?"** for an authorized engagement. It builds a coverage matrix across assets, modules (API VAPT, Web VAPT, Network VAPT, Recon, Workbench), and risk categories (OWASP API Top 10, OWASP Web Top 10, CVE classes), then highlights untested or blocked targets so researchers and engagement leads can close gaps before sign-off.

Coverage is derived from backend job results, policy-approved manual workbench exchanges, and finding/test records — never from unchecked client-side toggles.

## 2. WHAT GOES HERE

- `README.md` — This architecture and implementation guide for the Coverage feature.
- `CoverageDashboard.tsx` — Engagement coverage overview: overall percentage, module-by-module progress bars, asset/module heatmap, tested vs in-scope counts, timeline of coverage growth, and links to gap remediation.
- `TestedModules.tsx` — Detailed matrix of executed test modules per asset/endpoint: scan job IDs, test cases run, last tested timestamp, tester/system origin, findings produced, and coverage status (`TESTED`, `PARTIAL`, `BLOCKED`, `NOT_TESTED`).
- `CoverageGaps.tsx` — Gap analysis view: untested in-scope assets, skipped test categories, excluded-by-policy targets requiring approval, expired authorization blocks, and recommended next actions with direct launch links into the relevant feature module.

## 3. CONCEPT/LOGIC

**Cross-cutting rules for every component in this folder:**
- **Input:** workspace/project, authoritative in-scope asset/endpoint inventory from `backend/app/assets/inventory.py` and `backend/app/api/routes/scope.py`, completed scan jobs from `backend/app/jobs/job_status.py`, policy-approved manual exchanges from `backend/app/workbench/manual_tests.py`, and validation states from `backend/app/findings/service.py`.
  - **Process:** backend `backend/app/coverage/coverage_matrix.py` computes the matrix (rows = assets/endpoints, columns = test modules/categories) from recorded evidence of execution; `backend/app/coverage/gap_analysis.py` compares against the authorized scope and policy outcomes; `backend/app/coverage/tracker.py` persists snapshots and history.
  - **Output:** coverage percentages, module matrix, prioritized gap list, and coverage snapshots included in `features/reports`.
  - **Validations / security rules:** coverage is **only credited for policy-approved activity** — a scan job or manual request rejected by `policies/authorization.py`, `policies/scope_validator.py`, `policies/exclusion_checker.py`, or `policies/rate_limits.py` does not count as tested. Excluded targets are reported as `EXCLUDED` gaps, not silently omitted. Counts never disclose out-of-scope assets or unredacted target details. Any manual coverage override/confirmation requires authorization proof, justification, and an entry in `backend/app/audit/logger.py`.

**Component-specific logic:**

- `CoverageDashboard.tsx` — **Input:** `coverage_matrix.py` aggregates and historical `tracker.py` snapshots.
  - **Process:** computes weighted coverage (e.g., critical/high-value in-scope assets weighted higher), module completion, and trend deltas.
  - **Output:** KPI cards and heatmap.
  - **Validations:** percentages derive from authoritative scope only; stale snapshots are marked as such when scope changes.
- `TestedModules.tsx` — **Input:** asset × module matrix with job/test-case records.
  - **Process:** joins `jobs/job_status.py`, `scanners/common/result_parser.py`, and `workbench/manual_tests.py` to show what ran, when, and by whom.
  - **Output:** filterable matrix with drilldown into each job/request history.
  - **Validations:** `PARTIAL` status when a job failed or was cancelled mid-scope; `BLOCKED` status when policy preflight denied execution; no fabricated coverage for failed jobs.
- `CoverageGaps.tsx` — **Input:** `gap_analysis.py` output comparing required in-scope coverage to executed checks.
  - **Process:** ranks gaps by asset criticality, existing finding severity, and OWASP/CVE category risk; distinguishes `NOT_TESTED` (launchable), `POLICY_BLOCKED` (needs authorization/exclusion review in `features/scope`), and `AUTH_EXPIRED` (needs renewed proof).
  - **Output:** actionable gap queue with launch links to `features/api-vapt`, `features/network-vapt`, `features/web-vapt`, or `features/workbench`.
  - **Validations:** clicking through to a gap still requires full backend preflight; gap acknowledgements/waivers are justification-based and audit-logged.

## 4. HOW IT CONNECTS

- `features/coverage/CoverageDashboard.tsx` → `services/api.ts` → `backend/app/api/routes/coverage.py` → `backend/app/coverage/coverage_matrix.py` + `backend/app/coverage/tracker.py` → `backend/app/assets/inventory.py`.
- `features/coverage/TestedModules.tsx` → `api/routes/coverage.py` → `coverage_matrix.py` → `backend/app/jobs/job_status.py` + `backend/app/scanners/common/result_parser.py` + `backend/app/workbench/manual_tests.py`.
- `features/coverage/CoverageGaps.tsx` → `api/routes/coverage.py` → `backend/app/coverage/gap_analysis.py` → `backend/app/api/routes/scope.py` + `policies/scope_validator.py` + `policies/exclusion_checker.py` + `policies/authorization.py`; waiver actions → `backend/app/audit/logger.py`.
- Upstream emitters of coverage events: `backend/app/scanners/api/*`, `scanners/web/*`, `scanners/network/*`, `scanners/recon/*`, `workbench/request_handler.py`, and `findings/validation.py` → `coverage/tracker.py`.
- Downstream consumer: `features/reports/GenerateReport.tsx` → `backend/app/reporting/report_generator.py` embeds sanitized coverage matrices into technical/executive reports.

## 5. EXAMPLE FLOW

1. `assets/inventory.py` and `api/routes/scope.py` define the authorized in-scope asset set for a project.
2. Researchers run API VAPT and Network VAPT scans plus manual `features/workbench` tests; each completed, preflight-approved execution emits a coverage event to `coverage/tracker.py`.
3. `coverage_matrix.py` builds the asset × module matrix and `CoverageDashboard.tsx` renders overall and per-module completion percentages.
4. `TestedModules.tsx` shows that `/api/v1/orders` was tested for BOLA and JWT, but not rate limiting; the failed port-scan job is marked `PARTIAL`/`BLOCKED` rather than tested.
5. `gap_analysis.py` compares the matrix to scope, excludes policy-excluded hosts as `EXCLUDED`, and ranks remaining `NOT_TESTED` items in `CoverageGaps.tsx`.
6. Researcher launches rate-limit testing from a gap; `api_vapt.py` runs full policy preflight and the new approved job updates `coverage/tracker.py`.
7. A lead waives an intentionally untested excluded asset with a justification; `audit/logger.py` records the waiver and `features/reports` includes the final sanitized coverage summary.
