# Result Classification & Reportability Guardrail (v3 §16, §24, §26)

## 1. Product Promise and Limits

AutoVAPT is a **research workbench, not an oracle or a bounty-income guarantee**. It must never claim a target is secure because a scan found nothing, nor that an alert is a bounty-valid vulnerability. Programs differ in scope, exclusions, impact requirements, duplicate rules, and reward policies.

## 2. Mandatory Result Classification

Every test result or observation must carry exactly one classification:

| # | Classification | Meaning |
|---|---|---|
| 1 | `not_tested` | Check not executed (e.g., prerequisites unmet). |
| 2 | `tested_no_issue_observed` | Check completed within limits; no issue observed. **Not proof of absence.** |
| 3 | `potential_observation` | Automated/heuristic signal needing review. |
| 4 | `needs_manual_verification` | Requires researcher reasoning or manual reproduction. |
| 5 | `confirmed_finding` | Manually verified with reproducible evidence. |
| 6 | `not_reproducible_false_positive` | Disproved during verification. |
| 7 | `accepted_risk_informational` | Low/no demonstrated impact or accepted by owner. |
| 8 | `out_of_scope_prohibited` | Blocked by policy or program prohibition. |
| 9 | `duplicate_known_issue` | Matches an existing/root-cause finding. |
| 10 | Program outcome (researcher-maintained) | `submitted`, `triaged`, `accepted`, `resolved`, `paid`, `closed` — never inferred from tool output. |

The platform must never infer a reward, guarantee acceptance, or auto-update a program outcome from a scanner result.

## 3. Reportability Guardrail

Check the approved policy snapshot (`docs/PROGRAM_POLICY_REGISTRY.md`) and display guidance labels only: `Likely eligible`, `Likely excluded`, `Unclear` — always with reason and policy reference.

Common **non-reportable** items (keep as observations unless impact and program rules justify a vulnerability report): informational headers, best-practice gaps, version banners, theoretical issues, self-XSS, clickjacking without meaningful impact, rate-limit observations without demonstrated risk, and policy-excluded issues.

Every finding separates **confidence** (`suspected`, `needs verification`, `verified`, `false positive`) from **severity** (CVSS 4.0 vector/score/rationale + business severity). Human approval is required for final severity and reportability; never inflate impact or claim unobserved data access.

## 4. Report Quality Gate (Before Export)

`backend/app/reporting/report_generator.py` verifies:
- [ ] Scope checked against saved policy snapshot.
- [ ] Eligibility / exclusions evaluated and guidance recorded.
- [ ] Reproduction steps reproducible and sanitized.
- [ ] Demonstrated impact stated realistically (not theoretical).
- [ ] Secret/PII redaction complete (privacy scan passed).
- [ ] Screenshot quality and minimum proof sufficient.
- [ ] Duplicate checks completed.
- [ ] Title accuracy and severity rationale documented.
- [ ] Limitations disclaimer included (no guarantee of finding all vulnerabilities or a bounty).

Reports remain **drafts until manually reviewed**; the researcher submits through the program's official process — no automatic submission.

## 5. Storage and Code References
`database/DATABASE_DESIGN.md` (`findings.result_classification`, `reportability_status`, `program_outcome`, `coverage_records`), `backend/app/findings/{validation,severity,duplicate_detection,correlation}.py`, `backend/app/reporting/report_generator.py`, `frontend/src/features/findings/*`, `frontend/src/features/reports/*`.
