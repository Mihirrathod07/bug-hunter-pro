# Scanner Common (`backend/app/scanners/common/`)

## 1. PURPOSE
This folder provides the shared foundation used by **all** BugHunter Pro scanners (recon, web, API, network). It standardizes scanner lifecycle, job execution, result normalization, and runtime safety enforcement.

Its purpose is to prevent duplicated logic and, more importantly, to ensure every scanner follows the same **authorized-testing-only** safety contract: no probing before policy validation, consistent rate/stop controls, consistent parsing, and consistent reporting into findings/assets/evidence.

---

## 2. WHAT GOES HERE
| File | What it will contain |
|---|---|
| `README.md` | This documentation for the common scanner framework. |
| `base_scanner.py` | Abstract/base scanner class defining the canonical lifecycle and interface all scanners implement (e.g. `validate_target()`, `preflight()`, `setup()`, `run()`, `parse_results()`, `emit_finding()`, `teardown()`). Holds shared helpers for context, logging hooks, timing, and structured error handling. |
| `job_manager.py` | Celery/task integration layer: start/cancel/pause-resume (if supported), progress percentage, heartbeat, retry policy wiring, and status transitions (`queued -> running -> completed/failed/cancelled`). Bridges scanner execution to `jobs/*` and `backend/app/jobs/*` records. |
| `result_parser.py` | Normalizers that convert raw tool/scanner output (HTTP responses, nmap/nuclei JSON, DNS records, crawl results) into canonical asset/finding dicts/schemas. Handles field mapping, evidence attachment references, fingerprint/dedupe key generation, and safe truncation of large payloads. |
| `safety_checks.py` | Runtime guardrails invoked before and during scanning: scope re-check hook, target reachability/health probe, max-request/max-duration caps, error-rate circuit breaker, stop-on-cancel/kill-switch, and out-of-scope redirect block. Enforces "authorized testing only" at execution time. |

---

## 3. CONCEPT/LOGIC

### `base_scanner.py`
- **Input:** Scanner config/context object: `job_id`, `project_id`, target, scan options/profile, auth context, scope snapshot, rate-limit budget, logger/audit emitter.
- **Process:** Defines the enforced lifecycle:
  1. `validate_target()` — structural validation (URL/host/CIDR format, supported scheme).
  2. `preflight()` — calls policy checks (scope/exclusion/authorization/rate limits) and `safety_checks.py`.
  3. `setup()` — load payloads/templates, init HTTP/tool clients.
  4. `run()` — scanner-specific probing (implemented by subclass).
  5. `parse_results()` / `emit_finding()` — normalize and hand off to services.
  6. `teardown()` — close clients, flush metrics, final status.
- **Output:** A structured run result: counts (tested/found/errors), emitted finding IDs/refs, asset IDs/refs, and terminal status.
- **Validations / security rules:** Subclasses cannot bypass `preflight()`; base class rejects execution when policy context is missing. Enforces timeout defaults, max concurrency, and redaction of secrets in logs. All exceptions are caught and converted to safe job failure states (no crash-leak of sensitive data).

### `job_manager.py`
- **Input:** Job record/id, scanner class/path, serialized scan parameters, queue name/priority.
- **Process:** Creates/updates job state in DB via `jobs/service.py`; launches or tracks Celery task; streams progress updates (percent, current phase, counters); listens for cancellation; applies retry/backoff policy for transient infra errors (not for policy violations).
- **Output:** Job state transitions and progress events (DB + WebSocket/event bus) consumable by `frontend/src/features/workbench/*` and dashboard status widgets.
- **Validations / security rules:** Refuses to start jobs lacking authorization/scope references. Cancellation is cooperative but enforced at safe checkpoints; hard stop triggers scanner teardown. Ensures one active run per job id (idempotency guard).

### `result_parser.py`
- **Input:** Raw scanner observations: HTTP request/response pairs, DOM snippets, DNS answers, port/service banners, tool JSON (nmap/nuclei), timing metadata.
- **Process:** Maps raw data to canonical schemas:
  - Asset: type, value, host, port, technology, metadata.
  - Finding: title, category, severity, CVSS vector/score (if available), affected asset, description, payload, proof, evidence refs, remediation, confidence, fingerprint.
  Deduplicates by fingerprint (target + vuln class + location/parameter + proof signature). Normalizes severity to project scale.
- **Output:** Clean dicts/DTOs ready for `assets/inventory.py`, `findings/service.py`, and `evidence/storage.py`.
- **Validations / security rules:** Sanitizes/truncates oversized bodies; hashes evidence blobs; never stores raw secrets/tokens beyond what is needed for proof (and redacts where possible). Rejects malformed records rather than persisting partial-corrupt data.

### `safety_checks.py`
- **Input:** Resolved target, scope snapshot, scan profile, current request counters, elapsed time, last error/rate signals.
- **Process:** Performs preflight and in-loop checks: target in-scope now (defense against DNS rebinding / redirect drift), target health ping, request budget remaining, error-rate threshold (circuit breaker), global/project rate limit compliance, stop/kill flag check.
- **Output:** Allow/deny decision with reason code; or raises a typed safety exception to halt the scanner cleanly.
- **Validations / security rules:** Deny-by-default on missing scope context. Blocks private/metadata IP targets unless explicitly authorized in scope (SSRF/internal-scan safety). Enforces max payload count and max runtime. Any safety violation aborts the scan and is logged to `audit/*`.

---

## 4. HOW IT CONNECTS
- **Used by:** every module in `scanners/recon/*`, `scanners/web/*`, `scanners/api/*`, `scanners/network/*` (all concrete scanners subclass `base_scanner.py` and use `safety_checks.py` / `result_parser.py`).
- **Policies (mandatory):** `base_scanner.py` / `safety_checks.py` invoke `policies/scope_validator.py`, `policies/exclusion_checker.py`, `policies/authorization.py`, `policies/rate_limits.py`, and consult `policies/redirect_validator.py` / `policies/target_resolver.py` during execution.
- **Jobs/tasks:** `job_manager.py` integrates with `backend/app/jobs/*` and `backend/app/jobs/*` (Celery) and emits progress consumed by `api/routes/*` WebSocket/status endpoints.
- **Persistence:** `result_parser.py` outputs feed `backend/app/assets/inventory.py`, `backend/app/findings/service.py`, `backend/app/evidence/storage.py`, and `backend/app/coverage/*`.
- **Audit/config:** `backend/app/audit/*` receives start/stop/safety-violation events; `backend/app/config/*` provides limits/timeouts.
- **Frontend:** job progress and scanner state surface in `frontend/src/features/workbench/ScanWorkbench.tsx` (and related workbench components) and project dashboards; findings ultimately appear in domain views like `frontend/src/features/web-vapt/XSSAnalysis.tsx`.

**Required statement (example):** `scanners/web/xss.py` must call `policies/scope_validator.py` before sending any request to target, then `policies/exclusion_checker.py`, `policies/authorization.py`, `policies/rate_limits.py`, and `scanners/common/safety_checks.py`; results are parsed by `common/result_parser.py`, persisted through `findings/service.py` / evidence & asset services, and displayed by `frontend/src/features/web-vapt/XSSAnalysis.tsx`.

---

## 5. EXAMPLE FLOW
1. **Job dispatch:** `backend/app/jobs/*` hands a scan job to `job_manager.py` with target + scope context.
2. **Scanner init:** `job_manager.py` instantiates a concrete scanner (subclass of `base_scanner.py`) and marks the job `running`.
3. **Preflight:** `base_scanner.py.preflight()` resolves the target, calls `policies/scope_validator.py` → `exclusion_checker.py` → `authorization.py` → `rate_limits.py`, then `safety_checks.py` for a final runtime allow/deny.
4. **Run loop:** The scanner executes probes; before/throughout requests `safety_checks.py` enforces budgets, circuit breaker, and cancellation/kill-switch.
5. **Normalize:** Raw observations are passed to `result_parser.py` to produce canonical asset/finding records with fingerprints.
6. **Persist & report:** Findings/assets/evidence are saved via their services; coverage is updated; `job_manager.py` emits progress/completion events.
7. **Audit/UI:** `audit/*` logs the run; the frontend workbench/dashboard reflects status and new findings in the relevant feature view.