# End-to-End Assessment Workflow (v2.0 / v3.0)

## 1. Repeatable Lifecycle

```text
Create Workspace / Client / Program
          │
          ▼
Create Project → Record Authorization & Rules of Engagement
          │
          ▼
Define Scope + Exclusions + Conditional Rules + Rate Limits
          │
          ▼
Validate Scope, Policy Snapshot and Testing Window (fail closed)
          │
          ▼
Passive Discovery First → Candidate Assets → Researcher Approval
          │
          ▼
Select Coverage-Aware Assessment Modules & Safe Test Profiles
          │
          ▼
Review Target / Scope Summary / Test Plan / Budgets → Run Jobs
          │
          ▼
Normalize, Deduplicate & Correlate Observations
          │
          ▼
Manual Verification & Redacted Evidence Capture
          │
          ▼
Confidence, CVSS 4.0 Rationale, Reportability Check
          │
          ▼
Draft Technical / Executive Report → Quality Gate → Manual Export
          │
          ▼
Remediation Tracking → Retest → Close
```

A discovered subdomain, redirect destination, CNAME, or IP never becomes in-scope automatically; it is an **asset candidate** that must pass scope rules and explicit researcher approval (`docs/ASSET_GRAPH_AND_PRIORITIZATION.md`).

## 2. Step Details and Controls

| Step | UI Area | Backend / Policy Control | Stored Evidence |
|---|---|---|---|
| 1. Workspace & Client/Program | Workspaces, Programs | Auth/RBAC (`core/permissions.py`) | `workspaces`, `clients`, `programs` |
| 2. Project & Authorization | Projects | `projects/lifecycle.py` blocks `active` without valid proof | `projects`, `authorizations` |
| 3. Scope & Exclusions | Scope & Assets | `policies/{target_resolver,scope_validator,exclusion_checker}.py` default deny, deny wins | `scope_targets`, `excluded_targets`, `program_policy_versions` |
| 4. Policy Snapshot | Programs → Policy | Immutable snapshot + content hash; pause jobs on material change | `program_policy_versions`, `policy_decisions` |
| 5. Asset Discovery | Recon | Passive first; every child checked against scope immediately before a request | `assets`, `endpoints`, `asset_changes` |
| 6. Test Plan & Coverage | Web/API/Network VAPT, Coverage | `coverage/*` matrix + safe profiles + dry-run request preview | `test_cases`, `coverage_records` |
| 7. Job Execution | Scan History, ConsolePanel | `jobs/*` + central control plane on every outbound request/hop | `scan_jobs`, `tool_runs`, `scan_results` |
| 8. Normalization & Correlation | Findings | `scanners/common/result_parser.py`, `findings/duplicate_detection.py`, `correlation.py` | `scan_results`, `findings` |
| 9. Verification & Evidence | Findings, Evidence, Workbench | Manual validation; `evidence/redaction.py` + `integrity.py` | `finding_evidence`, `evidence_files` |
| 10. Severity & Reportability | Findings | CVSS 4.0 vector/score/rationale; policy eligibility guidance only | `findings` |
| 11. Reporting | Reports | Report quality gate + privacy scan; drafts until manual review | `reports` |
| 12. Retest & Close | Findings → Retest | Re-verify after remediation with before/after evidence | `retests`, `audit_logs` |

## 3. Job Status Workflow (v2 §9.1)

`draft` → `awaiting_scope_approval` → `queued` → `running` → `completed` | `completed_with_warnings` | `failed` | `cancelled` (plus `cancelled_policy` when revoked mid-run). Every job preserves configuration, scope snapshot, tool/ruleset versions, sanitized logs, timestamps, request budget, and output references.

Pause-on-error thresholds, circuit breakers, quiet hours, and an **emergency stop** halt active jobs without corrupting project data (`docs/SAFE_EXECUTION_BUDGETS.md`).

## 4. Asset Approval and Policy Changes

1. Imported or discovered targets are validated, sanitized, checked against scope, and marked `candidate` until a researcher approves them.
2. `programs/policy_parser.py` displays extracted rules beside source policy text; uncertain or conflicting rules require human review before activation.
3. After a material scope/policy change, `jobs/scheduler.py` pauses affected scheduled jobs and requires review before resuming; immutable policy snapshots let jobs record exactly which version applied.

## 5. Coverage-Aware Execution

Tests run in small reviewable groups with individual test selection, dry-run request previews, deterministic test IDs, duplicate-job prevention, pause/resume/cancel/retry, and checkpoint recovery. Coverage states (`not_applicable`, `not_tested`, `tested`, `potential`, `confirmed`, `blocked_by_policy`, `needs_manual_review`) are recorded per endpoint × role × vulnerability family (`docs/COVERAGE_MATRIX.md`).

## 6. Cross-Phase Release Gates

- No scanner or integration can bypass the central scope policy.
- Redirects, DNS changes, discovered children, and imported targets are re-evaluated against scope.
- Every job stores the exact scope snapshot and configuration used.
- Every finding retains source, test/check ID, timestamp, confidence, and evidence lineage.
- No raw secrets, passwords, session tokens, or unnecessary personal data in logs/reports.
- Tool failures, timeouts, and cancellation do not corrupt project data.
- Tests cover in-scope, out-of-scope, expired-scope, redirect, DNS-change, and ambiguous-scope cases.
- Documentation and user-facing coverage status are updated with every release.

## 7. Definition of Done (v2 §14 / v3 §33)

A feature is complete only when its purpose and limitations are documented; scope enforcement is integrated; positive and negative tests pass; evidence is reproducible and redacted; timeout/cancellation/failure are safe; uncertainty is visible; UI is accessible; no unresolved critical security issue remains; versions are traceable; and acceptance tests and user guidance exist. A release is meaningful when a researcher can create an authorized project, define scope, discover and review assets, run controlled jobs, verify observations, document findings with CVSS rationale and redacted evidence, track remediation/retest, generate matching reports, and reopen full history later.
