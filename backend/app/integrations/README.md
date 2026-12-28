# Integrations Module

## 1. Purpose
The `backend/app/integrations` module contains adapters for external security tools and data sources (Nmap, Nuclei, Burp, ZAP). Integrations translate tool-specific inputs/outputs into BugHunter Pro's canonical assets/findings/evidence models.

Integrations can trigger active scanning or import sensitive scan data. Therefore they must obey policy/scope rules, run through jobs, and normalize outputs safely before persistence.

## 2. What Goes Here
- `README.md` — This documentation.
- `integration_manager.py` — Registry/orchestrator for available integrations (capabilities, config validation, dispatch, common execution interface).
- `nmap/` — Nmap adapter (XML parsing/output normalization). See `nmap/README.md`.
- `nuclei/` — Nuclei adapter (JSONL/template output normalization). See `nuclei/README.md`.
- `burp/` — Burp import/adapter (scan/export ingestion). See `burp/README.md`.
- `zap/` — OWASP ZAP adapter/importer (API/report ingestion). See `zap/README.md`.

## 3. CONCEPT/LOGIC

### `integration_manager.py`
- **Input:** Integration name, action (run/import), project/workspace context, config/options, target selection.
- **Process:** Resolve adapter by name; validate config; ensure targets are policy-approved; dispatch execution via `jobs` (for long-running tools) or controlled import path; collect normalized results.
- **Output:** Job reference or normalized import summary.
- **Validations / security rules:** Allowlist supported integrations; never pass unsanitized shell args; enforce workspace RBAC; require scope/authorization/rate-limit checks for active tools; audit invocation.

### Adapter contract (all subfolders)
- **Input:** Tool-native output (XML/JSON/JSONL/HTML/API objects) or run parameters.
- **Process:** Parse safely, normalize to internal DTOs (`AssetObservation`, `FindingCandidate`, `EvidenceArtifact`), map severity/confidence.
- **Output:** Normalized records for `assets/`, `findings/`, `evidence/`.
- **Validations / security rules:** Tolerate malformed tool output without crashing worker; bound file sizes; sanitize strings; preserve raw artifact as evidence when needed; do not auto-trust tool severity without normalization.

## 4. How It Connects
- **`app/policies/`:** Mandatory pre-run checks for active integrations; imported targets still validated before any follow-up probing.
- **`app/jobs/queue.py` & `worker.py`:** Long-running tool executions are queued jobs.
- **`app/assets/`, `app/findings/`, `app/evidence/`:** Normalized outputs are persisted through these modules.
- **`app/coverage/tracker.py`:** Integration job outcomes update coverage.
- **`app/audit/events.py`:** Integration runs/imports are audited.
- **`app/projects/`:** Project configuration determines which integrations are enabled.

## 5. Example Flow
1. User triggers a Nuclei scan from a project.
2. `integration_manager.py` validates the request and confirms policy eligibility for targets.
3. `jobs/queue.py` enqueues an integration job.
4. The Nuclei adapter runs and emits JSONL results.
5. Adapter normalizes results into finding/asset candidates; `findings/service.py` and `assets/*` persist them; raw output may be stored as evidence.
6. Coverage and audit records are updated.
