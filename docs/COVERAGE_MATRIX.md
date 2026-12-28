# Web VAPT Coverage Matrix & Test Catalogue (v3 §20)

## 1. Purpose

Coverage must show **what was actually tested, what was skipped and why, what needs manual reasoning, and what was blocked by policy** — never a misleading \"100% secure\" score. Any coverage percentage must disclose catalogue version, exclusions, unsupported cases, and manual-only checks.

## 2. Test Catalogue Metadata

Every test in `docs/WEB_VULNERABILITY_CATALOGUE.md` and `docs/ADVANCED_BUG_CLASS_SUPPLEMENT.md` has a unique ID and version plus:
vulnerability family; CWE/OWASP references; preconditions; required permissions/identity; applicable technologies; safe method; prohibited method; request budget; side-effect risk; evidence requirements; manual verification procedure; false-positive patterns; limitations; policy exclusions; last execution; result; confidence; reviewer.

Implemented via `backend/app/coverage/{tracker,coverage_matrix,gap_analysis}.py` and `frontend/src/features/coverage/*`.

## 3. Coverage States (v3)

| State | Meaning |
|---|---|
| `not_applicable` | Technology or feature not present / policy excludes it (reason recorded). |
| `not_tested` | Not yet executed. |
| `tested` | Executed with deterministic or bounded result (`tested_no_issue_observed` possible). |
| `potential` | Heuristic signal; needs review. |
| `confirmed` | Manually verified finding with redacted evidence. |
| `blocked_by_policy` | Denied by scope/exclusion/prohibited class/rate limit (reason + policy snapshot). |
| `needs_manual_review` | Requires human reasoning, business context, or another identity. |

Note: the earlier four-state model (`tested`, `not_tested`, `inconclusive`, `not_applicable`) maps into these v3 states; `inconclusive` maps to `needs_manual_review` or `blocked_by_policy` depending on cause. Dashboard and reports must keep showing `not_tested`, `inconclusive`/`needs_manual_review`, and `not_applicable` explicitly (`database/DATABASE_DESIGN.md` `coverage_records`).

## 4. Matrix Dimensions

For every **endpoint × role × vulnerability family**, display: what was tested, what was skipped and why, what requires authentication or another account, what requires manual reasoning, what was blocked, and whether each check is **heuristic** or **deterministic**. Test groups are small and reviewable; support individual test selection, dry-run request previews, deterministic IDs, duplicate-job prevention, pause/resume/cancel/retry, checkpoint recovery, and full recording of tool/ruleset versions, scope snapshot, request budget, and timestamps.

## 5. Honest Reporting

The coverage summary feeds `backend/app/reporting/report_generator.py` and `full_report_template.html`. A zero-finding result never equals \"secure\"; \"tested_no_issue_observed\" is distinct from \"not_tested\" and \"blocked_by_policy\". Every coverage figure displays the catalogue version and lists exclusions and manual-only checks.
