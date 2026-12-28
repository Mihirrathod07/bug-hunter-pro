# Finding Lifecycle, Classification & Reportability (v2 §3.9, §9.2 / v3 §16, §24, §26)

## 1. From Observation to Research Case

A finding is a **research case with evidence**, not an alert. Scanner or imported tool output starts as a `scan_results` candidate/observation; a researcher verifies it before it becomes a confirmed finding.

```text
Observation / candidate (automated or manual)
   → Needs verification → Confirmed (or False positive / Duplicate / Accepted risk)
   → Fix in progress → Retest required → Resolved → Closed
```

Statuses (v2 §9.2): `new`, `needs_verification`, `confirmed`, `false_positive`, `duplicate`, `accepted_risk`, `fix_in_progress`, `retest_required`, `resolved`, `closed`. Legacy scaffold statuses (`candidate`, `triaged`, `validated`, `fixed`) map onto this lifecycle; every status change records **who changed it, when, and why** in `audit_logs`. A scanner result never becomes `Confirmed` automatically unless a defined verification rule has been met.

## 2. v3 Result Classification (Mandatory Taxonomy)

Every test result is classified as one of:

1. `not_tested`
2. `tested_no_issue_observed`
3. `potential_observation`
4. `needs_manual_verification`
5. `confirmed_finding`
6. `not_reproducible_false_positive`
7. `accepted_risk_informational`
8. `out_of_scope_prohibited`
9. `duplicate_known_issue`
10. Researcher-maintained program outcome: `submitted`, `triaged`, `accepted`, `resolved`, `paid`, `closed`

The platform must **never** infer a reward, guarantee acceptance, or claim a target is secure because no issue was found.

## 3. Required Finding Fields

Unique ID; title and concise summary; project, client/program, asset, URL, endpoint, parameter, method, affected component; identity/role/tenant and ownership context; preconditions and required privileges; sanitized reproduction steps with expected vs. actual result; demonstrated technical and business impact; confidence; severity (with CVSS version, vector, score, rationale); CWE and OWASP Web/API mapping; policy eligibility status and reference; root-cause hypothesis; remediation guidance and references; researcher and reviewer; created/updated timestamps; status; test ID/source/version; evidence hash and redaction state; duplicate/related links; retest result and closure notes.

## 4. Confidence vs. Severity vs. Reportability

- **Confidence** (`suspected`, `needs verification`, `verified`, `false positive`): explain confidence factors and missing proof.
- **Severity:** CVSS 4.0 supported with documented manual override rationale. Default display bands: Critical 9.0–10.0, High 7.0–8.9, Medium 4.0–6.9, Low 0.1–3.9, Informational (no CVSS / observation). Store vector and CVSS version; severity is not the same as exploitability or business risk. Never inflate impact or claim unobserved data access.
- **Reportability:** check the approved policy snapshot for asset eligibility, vulnerability-class eligibility, exclusions, impact thresholds, account requirements, duplicate guidance, safe reproduction limits, and evidence rules. Display guidance labels only — **`Likely eligible`**, **`Likely excluded`**, or **`Unclear`** — with reason and policy reference (`docs/PROGRAM_POLICY_REGISTRY.md`).

**Reportability guardrail:** do not label every alert as a bounty bug. Informational headers, best-practice gaps, version banners, theoretical issues, self-XSS, clickjacking without meaningful impact, rate-limit observations without demonstrated risk, and policy-excluded issues remain observations or policy-excluded records unless impact and program rules justify a report.

## 5. Correlation and Duplicate Control

Normalize URLs, parameter names/order, stack traces, and response signatures to suggest duplicates. Group related endpoints by likely root cause while preserving all occurrences and provenance. Require researcher confirmation before merging or splitting findings. `findings/duplicate_detection.py` computes a fingerprint; `findings/correlation.py` suggests related cases; `findings/severity.py` provides provisional CVSS/CWE hints only.

## 6. Evidence and Retest

Attach redacted HTTP request/response pairs, screenshots, logs, and notes via `finding_evidence` → `evidence_files` (encrypted, SHA-256 hashed, privacy-scanned before export). A retest (`retests`) records the original finding, tested version/date, retest steps, result, new evidence, and reviewer. Before/after evidence is included in retest reports. Every transition and attachment emits an `audit_logs` event.

## 7. Report Quality Gate (v3 §26)

Before export, verify: scope against saved policy snapshot; eligibility/exclusions; reproducibility; demonstrated impact; secret/PII redaction; screenshot quality; minimum proof; duplicate checks; title accuracy; severity rationale. Reports remain **drafts until manually reviewed** and are submitted by the researcher through the program's official process — never automatically.
