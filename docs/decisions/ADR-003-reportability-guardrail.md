# ADR-003: Reportability Guardrail and Result Classification

- **Status:** Accepted
- **Date:** 2026-12-22
- **Related:** `docs/RESULT_CLASSIFICATION.md`, `docs/WEB_VULNERABILITY_CATALOGUE.md` §N, `docs/RESEARCH_ACADEMY.md`

## Context
Automated scanners produce false positives, theoretical issues, and policy-excluded findings. Bug bounty programs have distinct eligibility rules, impact thresholds, duplicate policies, and disclosure rules. Treating alerts as bounty-ready findings damages researcher credibility and can violate program terms.

## Decision
1. Classify every result with the mandatory v3 taxonomy (`not_tested`, `tested_no_issue_observed`, `potential_observation`, `needs_manual_verification`, `confirmed_finding`, `not_reproducible_false_positive`, `accepted_risk_informational`, `out_of_scope_prohibited`, `duplicate_known_issue`, plus researcher-maintained program outcomes); never infer reward or acceptance.
2. Check each candidate against an **immutable approved policy snapshot** and show guidance labels only: `Likely eligible`, `Likely excluded`, or `Unclear`, with reason and policy reference.
3. Separate **confidence** from **severity**; require human approval for final severity/reportability; support CVSS 4.0 and program rubrics with rationale.
4. Keep informational headers, best-practice gaps, version banners, theoretical issues, self-XSS, impact-free clickjacking, and policy-excluded items as observations unless impact and policy justify a report.
5. Reports remain **drafts until manual review**, pass a report quality gate and privacy scan, and are submitted manually through the official program process.

## Consequences
- **Positive:** credible, reproducible reports; reduced false-positive noise; policy compliance; honest coverage.
- **Negative:** more researcher review steps; no automated submission or guaranteed bounty outcomes (intentional).

## Alternatives Considered
Auto-confirming scanner alerts and auto-submitting reports (rejected: unethical, inaccurate, and program-violating).

## Verification
Unit tests for classification transitions and policy eligibility labels; integration tests proving default reports exclude unvalidated candidates and unredacted evidence; UI shows limitations disclaimer and no guaranteed-outcome claims.
