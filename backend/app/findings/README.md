# Findings Module

## 1. Purpose
The `backend/app/findings` module is the system of record for vulnerability findings in BugHunter Pro. It accepts scanner and manual-testing results, normalizes them, calculates severity, validates legitimacy, deduplicates repeats, correlates related issues, and persists auditable finding records.

Findings drive reporting, coverage, and remediation tracking. Because false positives and duplicates are costly, this module enforces structured validation and fingerprinting.

## 2. What Goes Here
- `README.md` — This documentation.
- `correlation.py` — Groups related findings (same root cause/endpoint/asset/CVE pattern) and links supporting observations.
- `duplicate_detection.py` — Computes fingerprints and detects duplicates/near-duplicates before creating new findings.
- `service.py` — Orchestrates finding creation/update lifecycle: normalize input, score severity, validate, dedupe, correlate, persist, attach evidence references, emit audit events.
- `severity.py` — Severity scoring logic (CVSS v3.1/v4 inputs where available, CWE mapping, fallback heuristic) and normalized severity labels.
- `validation.py` — Finding validation rules (required evidence, reproducibility checks, confidence, false-positive marking, status transitions).

## 3. CONCEPT/LOGIC

### `severity.py`
- **Input:** Raw scanner severity, CVSS vector/score, CWE/CVE IDs, impact/context hints (auth required, exposure, asset criticality).
- **Process:** Prefer explicit CVSS when valid; otherwise map scanner/category heuristics to normalized severity; attach CWE/CVE metadata.
- **Output:** `{severity: critical|high|medium|low|info, score, vector, cwe, cve, rationale}`.
- **Validations / security rules:** Validate CVSS vector syntax; cap/normalize inconsistent inputs; never silently upgrade severity without rationale; keep original scanner severity for traceability.

### `duplicate_detection.py`
- **Input:** Candidate finding (project, asset, vulnerability type, location/parameter, canonical evidence markers).
- **Process:** Build deterministic fingerprint (e.g., hash of normalized vuln type + asset + endpoint + parameter + root cause key); query existing open findings by fingerprint.
- **Output:** `new`, `duplicate_of`, or `possible_duplicate` with confidence.
- **Validations / security rules:** Fingerprint normalization must be stable but not overly broad; workspace/project scoping required; duplicates link to canonical finding rather than overwriting evidence.

### `validation.py`
- **Input:** Finding record/candidate, evidence refs, actor action (confirm, mark false positive, reopen).
- **Process:** Enforce required fields by status (e.g., confirmed requires proof/evidence), validate state transitions, record validation rationale.
- **Output:** Validated finding state or validation errors.
- **Validations / security rules:** False-positive/confirmed actions require authorized role; rationale required for status changes; preserve immutable history.

### `correlation.py`
- **Input:** Finding record, existing findings in same project/asset.
- **Process:** Match by shared CWE/category/endpoint/root-cause indicators; create correlation links/groups.
- **Output:** Correlation IDs/links.
- **Validations / security rules:** Correlation is advisory (does not delete findings); scoped to workspace/project.

### `service.py`
- **Input:** Scanner/manual finding payload, workspace/project/asset context, actor/system identity.
- **Process:** Normalize payload -> severity scoring -> dedupe check -> validate -> persist model (`app/models/finding.py`) -> correlate -> attach evidence refs -> emit audit event.
- **Output:** Finding DTO (created/merged/updated).
- **Validations / security rules:** Reject findings for out-of-scope targets (defense-in-depth; origin should already be policy-checked); enforce RBAC for manual edits; every mutation emits `audit/events.py`; store raw tool output reference, not only normalized text.

## 4. How It Connects
- **`app/models/finding.py`:** Canonical persistence model.
- **`app/scanners/*` and `app/integrations/*`:** Produce candidate findings; integrations normalize tool output before calling service.
- **`app/evidence/`:** Evidence uploads/records are linked to findings; validation may require evidence.
- **`app/coverage/`:** Finding creation updates coverage/test outcomes.
- **`app/reporting/`:** Report generator reads findings, severity, status, and evidence links.
- **`app/audit/events.py`:** Emits `finding.created/updated/validated/merged/exported` events.
- **`app/workspaces/permissions.py`:** Gates status changes and exports.

## 5. Example Flow
1. A scanner emits a candidate XSS finding for a URL parameter.
2. `service.create_from_scan()` normalizes fields and calls `severity.py` to compute CVSS/CWE/severity.
3. `duplicate_detection.py` computes a fingerprint; if a matching open finding exists, the new observation is linked instead of creating a duplicate.
4. `validation.py` checks minimum evidence/confidence for the initial status.
5. `service` persists the finding (`models/finding.py`), links evidence, runs `correlation.py`, and emits an audit event.
6. Reporting/coverage modules read the canonical finding record.
