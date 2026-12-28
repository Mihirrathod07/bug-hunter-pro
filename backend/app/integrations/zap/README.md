# ZAP Integration

## 1. Purpose
The `backend/app/integrations/zap` folder adapts OWASP ZAP scan results (API/report exports) into BugHunter Pro. It supports importing ZAP alerts and optionally orchestrating ZAP-driven scans through controlled job execution.

ZAP interactions may involve active scanning and sensitive HTTP evidence. Policy enforcement, safe parsing, normalization, and auditing are mandatory.

## 2. What Goes Here
- `README.md` — This documentation.
- (Future implementation files, to be added when coding begins) e.g. `client.py` (ZAP API client), `importer.py` (report import), `parser.py`, `normalizer.py`, `schemas.py`.

> Note: This folder currently contains only this README. The file list above reflects the current state; new files should be added here and documented when implemented.

## 3. CONCEPT/LOGIC

### Importer/Parser (planned)
- **Input:** ZAP report (JSON/XML/HTML as supported) or ZAP API alert data, project/workspace context.
- **Process:** Parse alerts, instances, URLs, parameters, risk/confidence, evidence, and solution refs; map to canonical DTOs.
- **Output:** Normalized finding candidates, asset observations, evidence refs, import summary.
- **Validations / security rules:** Safe parser for XML/JSON; enforce size limits; sanitize alert descriptions/evidence; redact sensitive headers/tokens in stored requests; workspace RBAC required.

### Scan orchestration (planned)
- **Input:** Approved target URL, scan profile, API connection config.
- **Process:** Run ZAP scan via controlled client/worker; poll status through job system; fetch alerts; normalize results.
- **Output:** Job status and normalized findings/assets.
- **Validations / security rules:** Target must pass policies (scope/exclusion/authorization/rate limit); ZAP API endpoint/config must be trusted and secret-managed; no arbitrary scan config injection; timeouts and cancellation supported.

### Normalizer (planned)
- **Input:** ZAP alert/instance.
- **Process:** Map ZAP risk/confidence to internal severity/confidence; build fingerprints from alert/plugin + URL + parameter; attach CWE references when present.
- **Output:** `FindingCandidate` for findings service.
- **Validations / security rules:** Preserve original ZAP risk/confidence; avoid over-broad fingerprints; mark uncertain mappings for review.

## 4. How It Connects
- **`app/integrations/integration_manager.py`:** Registers ZAP import/run capabilities.
- **`app/jobs/`:** Background execution/import processing and status tracking.
- **`app/policies/`:** Mandatory gate for any active ZAP scan target.
- **`app/findings/service.py`:** Deduplication, validation, persistence of normalized alerts.
- **`app/assets/` & `app/evidence/`:** Asset linkage and evidence storage (raw reports, request/response samples).
- **`app/audit/events.py`:** Imports/scans audited.

## 5. Example Flow
1. User imports a ZAP JSON report (or launches a ZAP scan) for a project.
2. Integration manager validates permissions and, for active scans, policy eligibility.
3. Job/worker parses the ZAP data safely.
4. Normalizer converts alerts into finding candidates with fingerprints and CWE/severity mapping.
5. `findings/service.py` dedupes/persists findings; assets/evidence are linked.
6. Coverage and audit records are updated with the import/scan outcome.
