# Nuclei Integration

## 1. Purpose
The `backend/app/integrations/nuclei` folder adapts Nuclei template-based scanning into BugHunter Pro. Nuclei is used for automated detection of known vulnerability patterns and misconfigurations against approved web targets.

Nuclei can generate high-volume active traffic. Runs must be strictly scope-validated, rate-limited, authorized, and tracked as jobs.

## 2. What Goes Here
- `README.md` — This documentation.
- (Future implementation files, to be added when coding begins) e.g. `runner.py` (template/profile selection, safe command), `parser.py` (JSONL parsing), `normalizer.py` (finding candidates), `schemas.py`.

> Note: This folder currently contains only this README. The file list above reflects the current state; new files should be added here and documented when implemented.

## 3. CONCEPT/LOGIC

### Runner (planned)
- **Input:** Approved target URLs/hosts, template sets/tags, severity filters, rate-limit profile.
- **Process:** Build allowlisted Nuclei command/config; execute via worker; stream JSONL output; capture raw output artifact.
- **Output:** JSONL results + execution metadata.
- **Validations / security rules:** Policy checks before run; only approved template sources/profiles; enforce rate limits/concurrency/timeouts; no arbitrary command-line injection; block out-of-scope redirect targets during execution where controllable.

### Parser/Normalizer (planned)
- **Input:** Nuclei JSONL records.
- **Process:** Parse template ID, matched URL, type, severity, tags, request/response snippets, extracted metadata; map to `FindingCandidate` and related asset observations.
- **Output:** Normalized finding candidates + evidence references.
- **Validations / security rules:** Bound record size; sanitize text fields; normalize severity via `findings/severity.py` (do not blindly trust tool label); include fingerprint inputs (template + target + matcher); redact secrets in stored request/response snippets.

## 4. How It Connects
- **`app/integrations/integration_manager.py`:** Registers/dispatches Nuclei runs.
- **`app/jobs/`:** Queued execution and status/cancellation.
- **`app/policies/`:** Scope/exclusion/authorization/rate-limit enforcement.
- **`app/findings/service.py`:** Receives normalized finding candidates for dedupe/validation/persistence.
- **`app/evidence/`:** Stores raw JSONL and relevant request/response proof.
- **`app/coverage/tracker.py` & `app/audit/events.py`:** Coverage and audit updates.

## 5. Example Flow
1. User selects approved web targets and a safe Nuclei template profile.
2. Manager validates policy and enqueues a Nuclei job.
3. Worker runs Nuclei and captures JSONL output.
4. Parser normalizes each match into a finding candidate with template/URL metadata.
5. `findings/service.py` dedupes and persists findings; evidence stores raw output/snippets.
6. Job completes and coverage/audit are updated.
