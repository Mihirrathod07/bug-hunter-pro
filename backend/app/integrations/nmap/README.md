# Nmap Integration

## 1. Purpose
The `backend/app/integrations/nmap` folder adapts Nmap scan execution/output into BugHunter Pro's asset and evidence model. Nmap is primarily used for host/port/service discovery and exposure mapping.

Because Nmap performs active network probing, every run must be policy-gated (scope, exclusions, authorization, rate limits) and executed as a tracked job.

## 2. What Goes Here
- `README.md` — This documentation.
- (Future implementation files, to be added when coding begins) e.g. `runner.py` (build safe Nmap command/profile), `parser.py` (parse XML output), `normalizer.py` (map to asset observations), `schemas.py` (DTOs).

> Note: This folder currently contains only this README. The file list above reflects the current state; new files should be added here and documented when implemented.

## 3. CONCEPT/LOGIC

### Runner (planned)
- **Input:** Approved target hosts/IPs/CIDRs, scan profile (safe defaults), project/workspace context.
- **Process:** Build a constrained Nmap command (no arbitrary args from user), execute via worker sandbox, capture XML output.
- **Output:** Raw XML artifact + execution metadata.
- **Validations / security rules:** Targets must pass `policies/target_resolver`, `scope_validator`, `exclusion_checker`, `authorization`; private/reserved ranges blocked unless explicitly authorized; rate/concurrency limits applied; command arguments allowlisted.

### Parser/Normalizer (planned)
- **Input:** Nmap XML output.
- **Process:** Parse hosts, ports, services, versions, OS hints; normalize into asset observations and optional exposure findings.
- **Output:** Asset upserts (IP/host/service/technology), evidence artifact refs.
- **Validations / security rules:** XML parsing must be safe (no XXE); tolerate partial/malformed output; do not treat service banners as trusted HTML; map confidence conservatively.

## 4. How It Connects
- **`app/integrations/integration_manager.py`:** Registers/dispatches the Nmap adapter.
- **`app/jobs/`:** Execution runs as a queued worker job with status tracking.
- **`app/policies/`:** Mandatory pre-run and runtime target validation.
- **`app/assets/`:** Normalized hosts/ports/services become asset records.
- **`app/evidence/`:** Raw XML output stored as evidence with hash.
- **`app/coverage/tracker.py` & `app/audit/events.py`:** Updates coverage and emits audit events.

## 5. Example Flow
1. Project requests an Nmap service-discovery scan for approved assets.
2. Integration manager validates config and policy eligibility; `jobs/queue.py` enqueues the job.
3. Worker runs Nmap with an allowlisted profile and stores raw XML as evidence.
4. Parser extracts hosts/ports/services and normalizes them into asset observations.
5. `assets/` upserts records; `coverage` marks the Nmap module as run; audit events record start/result.
