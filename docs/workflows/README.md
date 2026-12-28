# Assessment Workflows (`docs/workflows`)

## 1. PURPOSE
This folder documents the end-to-end assessment lifecycle and the finding lifecycle that every phase (Web, API, Network) follows: Authorize → Scope → Discover → Assess → Verify → Document → Prioritize → Report → Retest.

## 2. WHAT GOES HERE
- `README.md` — this index.
- `assessment-workflow.md` — full v2.0/v3.0 assessment lifecycle, job statuses, coverage-aware planning, policy snapshots, and cross-phase release gates.
- `finding-lifecycle.md` — v2/v3 finding statuses, result classification, confidence vs. severity, CVSS 4.0 rationale, reportability guardrail, correlation/deduplication, and retest workflow.

## 3. CONCEPT/LOGIC
- **Input:** Authorized project, approved scope snapshot, policy snapshot, test identities, and selected safe test plan.
- **Process:** Gate every action through `backend/app/policies/*`; execute bounded jobs; normalize observations; manually verify; document redacted evidence; prioritize with CVSS/business impact; draft and quality-check reports; retest and close.
- **Output:** Reproducible assessment history with findings, evidence, coverage states, reports, and audit trail.
- **Validations / security rules:** Discovered assets are candidates until approved; automated output is never auto-confirmed; reports remain drafts until manual review; no automatic third-party submission.

## 4. HOW IT CONNECTS
- Upstream: `docs/PRODUCT_REQUIREMENTS.md`, `docs/SECURITY_MODEL.md`, `docs/PROGRAM_POLICY_REGISTRY.md`.
- Downstream: `docs/COVERAGE_MATRIX.md`, `docs/RESULT_CLASSIFICATION.md`, `docs/USER_GUIDE.md`, `backend/app/{policies,jobs,findings,evidence,reporting}/*`.

## 5. EXAMPLE FLOW
Researcher imports a program policy → approves scope → discovers assets → selects coverage-aware safe web checks → verifies an observation → records CVSS 4.0 and redacted evidence → passes report quality gate → exports draft PDF → retests after remediation and closes the finding.
