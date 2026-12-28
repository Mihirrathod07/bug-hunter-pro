# Scanners (`backend/app/scanners/`)

## 1. PURPOSE
This folder contains the scanning engine layer for BugHunter Pro. It is responsible for **authorized reconnaissance and vulnerability assessment testing (VAPT)** across recon, web, API, and network domains.

The code here defines how scan modules are structured, scheduled, guarded, normalized, and mapped to findings. All scanners in this tree are designed to run **only against explicitly authorized, in-scope targets** that have passed policy validation. This module is the execution core that turns a user-requested scan into controlled probe activity, structured evidence, and actionable findings.

---

## 2. WHAT GOES HERE
| Path | What it will contain |
|---|---|
| `README.md` | This documentation: scanner architecture, safety model, data flow, and submodule responsibilities. |
| `common/` | Shared scanner framework: abstract base class, Celery/job lifecycle management, raw-result parsing/normalization, and runtime safety guards used by every scanner. |
| `recon/` | Passive/active discovery scanners (subdomains, DNS, ports, endpoints, JS analysis, technology/WAF detection) that build the asset surface for later VAPT. |
| `web/` | Web application vulnerability scanners (XSS, SQLi, CSRF, SSRF, IDOR, auth/session issues, headers, configuration) that produce confirmed/likely web findings. |
| `api/` | API-focused scanners (endpoint/schema testing, authn/authz, BOLA, JWT, rate limits, OWASP API Top 10 mapping) for REST/GraphQL/OpenAPI targets. |
| `network/` | Network/infrastructure scanners (host discovery, port/service scan, vuln assessment, SSL/TLS, config audit) typically integrating tools like nmap/nuclei under strict scope controls. |

**What does NOT belong here:** HTTP route handlers (`backend/app/api/routes/*`), DB models (`*/models.py`), policy decision logic (`backend/app/policies/*`), payload wordlists (`payloads/*`), or UI code (`frontend/src/*`). Scanners orchestrate testing logic and delegate persistence, policy, and presentation to their owning modules.

---

## 3. CONCEPT/LOGIC

### Scanner architecture (applies to all subfolders)
- **Input (common contract):** A scan job payload containing `project_id`, `workspace_id` (if applicable), `target` (URL/host/CIDR/API base), scan profile/options, credentials/test accounts (when required), and resolved scope context (allowed hosts/CIDRs/ports/URL patterns, exclusions, rate limits, authorization proof reference).
- **Pre-run checks (mandatory, in order):**
  1. `policies/scope_validator.py` — confirms target is in approved scope.
  2. `policies/exclusion_checker.py` — blocks excluded paths/hosts/ports/keywords.
  3. `policies/authorization.py` — verifies the project has valid authorization/permission to test.
  4. `policies/rate_limits.py` — applies per-target/per-project request budgets and concurrency caps.
  5. `scanners/common/safety_checks.py` — final runtime guard (target health, max requests, stop conditions, kill switch).
- **Process:** `common/base_scanner.py` defines the lifecycle (`validate -> setup -> run -> parse -> report -> teardown`). `common/job_manager.py` binds execution to Celery tasks, tracks progress/cancellation, and emits status events. Each domain scanner performs domain-specific probes using payloads from `payloads/*` and/or integrations from `integrations/*`.
- **Output:** Normalized assets and findings passed to `common/result_parser.py`, then persisted via `assets/inventory.py` / `findings/service.py` (and `evidence/*` for request/response artifacts). Each finding includes severity, CVSS (when applicable), affected asset, payload/proof, evidence refs, remediation guidance, and dedupe fingerprint.
- **Validations / security rules:**
  - No scan executes without passing all policy + safety preflight checks.
  - Scanners must respect redirect boundaries (`policies/redirect_validator.py`) and never follow out-of-scope redirects.
  - Destructive/high-impact payloads are gated by scan profile and explicit opt-in.
  - All actions are auditable (`audit/*`); secrets/credentials are never logged in plaintext.
  - Rate limiting and backoff are enforced to avoid target disruption (authorized testing, not DoS).

### Domain responsibilities
- **`recon/`**: builds the attack surface (assets/endpoints/tech). Output feeds `assets/*`, `coverage/*`, and UI recon views.
- **`web/`**: validates exploitability of common web vulns with context-aware payloads and evidence capture.
- **`api/`**: validates API contract/authz weaknesses and maps to OWASP API Top 10.
- **`network/`**: identifies exposed services and misconfigurations; maps versions to known issues (CVE/NVT) with cautious, authorized probes.

---

## 4. HOW IT CONNECTS

### Upstream (inputs / control)
- **`backend/app/api/routes/*`** (e.g. scans/recon/web-vapt/api-vapt/network-vapt routes) receives user requests and enqueues jobs.
- **`backend/app/jobs/*`** + **`backend/app/jobs/*`** dispatch Celery work to scanner entrypoints.
- **`backend/app/policies/*`** (`scope_validator.py`, `exclusion_checker.py`, `authorization.py`, `rate_limits.py`, `redirect_validator.py`, `target_resolver.py`) provide mandatory preflight decisions.
- **`backend/app/config/*`** supplies tool paths, timeouts, concurrency, feature flags, and safe defaults.
- **`payloads/*`** supplies curated payload sets (e.g. `payloads/web/xss_payloads.json`, `payloads/web/sqli_payloads.json`).

### Downstream (outputs / consumers)
- **`backend/app/assets/*`** stores discovered hosts, ports, endpoints, technologies.
- **`backend/app/findings/*`** stores normalized findings, severity/CVSS, remediation, dedupe state.
- **`backend/app/evidence/*`** stores request/response captures, screenshots/artifacts, and hashes.
- **`backend/app/coverage/*`** tracks what was tested (surface coverage, scan completeness).
- **`backend/app/audit/*`** records who ran what, when, against which authorized target.
- **`backend/app/integrations/*`** (nmap, nuclei, httpx, dns resolvers, etc.) are invoked by scanners where appropriate.
- **Frontend display:** recon results render in `frontend/src/features/recon/*` (e.g. `SubdomainDiscovery.tsx`, `DNSEnumeration.tsx`); web findings in `frontend/src/features/web-vapt/*` (e.g. `XSSAnalysis.tsx`); API findings in `frontend/src/features/api-vapt/*` (e.g. `BOLA_IDOR.tsx`); network findings in `frontend/src/features/network-vapt/*` (e.g. `SSLTLSAnalysis.tsx`); cross-cutting status in `frontend/src/features/workbench/*` and dashboards.

**Required safety dependency (example):** a web scanner such as `scanners/web/xss.py` must call `policies/scope_validator.py` before sending any request to the target, then `policies/exclusion_checker.py`, `policies/authorization.py`, `policies/rate_limits.py`, and `scanners/common/safety_checks.py`; only then may it probe. Results are persisted through `findings/service.py` (and evidence/asset services) and displayed by `frontend/src/features/web-vapt/XSSAnalysis.tsx`.

---

## 5. EXAMPLE FLOW
1. **User action:** A user starts a web scan from the frontend (Workbench / Web VAPT view) for an authorized target URL.
2. **API + enqueue:** `api/routes/*` validates the request shape, creates a scan job record (`jobs/*`), and enqueues a Celery task (`backend/app/jobs/*`).
3. **Worker boot:** `common/job_manager.py` picks up the task, instantiates the concrete scanner (e.g. `web/xss.py`) which extends `common/base_scanner.py`.
4. **Preflight (mandatory):** Scanner resolves the target (`policies/target_resolver.py`) and passes checks: `scope_validator.py` → `exclusion_checker.py` → `authorization.py` → `rate_limits.py` → `common/safety_checks.py`.
5. **Execution:** Scanner loads payloads (e.g. `payloads/web/xss_payloads.json`), injects them at controlled rate, analyzes responses/DOM/context, and collects proof.
6. **Normalize & persist:** `common/result_parser.py` converts raw observations into normalized finding/asset dicts; `findings/service.py` dedupes and stores severity/CVSS/evidence refs; assets/coverage/evidence services write supporting records.
7. **Audit & notify:** `audit/*` records the action; job status/progress is pushed via WebSocket/events; the frontend updates `web-vapt/XSSAnalysis.tsx` and the Findings/Dashboard views. If any preflight fails or a stop condition triggers, the job is safely aborted and recorded.