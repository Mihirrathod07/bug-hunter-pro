# Recon

## 1. PURPOSE

`frontend/src/features/recon` is the reconnaissance workspace of BugHunter Pro. It lets authorized operators discover and inspect attack surface — subdomains, DNS records, open ports, live HTTP endpoints, JavaScript files/secrets hints, and technology fingerprints — before deeper web/API/network VAPT. Every recon view is a **request + result viewer**: no scan starts until the user has selected a target from approved scope and confirmed authorization, and the backend independently enforces all scope, exclusion, redirect, and rate-limit rules before dispatching Celery workers.

## 2. WHAT GOES HERE

All eight files in this folder:

- `README.md` — this specification of recon workflows, validation rules, backend connections, and example flows.
- `ReconDashboard.tsx` — overview of recon runs and aggregate discovery counts (subdomains, endpoints, ports, technologies), active/past job status, module launch cards, and links to tools plus `features/assets/*` and `features/findings/*`.
- `SubdomainDiscovery.tsx` — passive/active subdomain enumeration view: root domain input, source/method selection, job launch, resolved/wildcard/dead results with status code, IP, source, and scope flags.
- `DNSLookup.tsx` — DNS record inspection (A, AAAA, CNAME, MX, NS, TXT, SOA, SRV) with record table, authority/source, cache timestamp, and discrepancy/hijack hints.
- `PortDiscovery.tsx` — discovered open ports per host with port/protocol/service/state, banner summary, and links to `features/network-vapt/PortScanning.tsx` and `ServiceDetection.tsx`.
- `EndpointDiscovery.tsx` — crawled/discovered URLs and API paths with method, status code, content type, parameters, source (crawl/JS/robots/sitemap), and drill-down to `features/workbench/RequestEditor.tsx` or `features/api-vapt/*`.
- `JavaScriptAnalysis.tsx` — JS file inventory with size, source URL, parsed endpoints, hardcoded URL/path/token-pattern hints, library/version signals, and severity-tagged league; findings link to `features/findings/FindingDetails.tsx`.
- `TechnologyFingerprint.tsx` — detected technologies (framework, CMS, server, WAF, CDN, language) with version, confidence, evidence signal, and recommended follow-up modules.

## 3. CONCEPT/LOGIC

**Common recon workflow for every scanner view**
- **Input**: `projectId`/`programId`, target selected from `features/scope/AllowedTargets.tsx` (never free-text arbitrary host for active modules), module options (sources, wordlists, timeout/depth from `config/scanner-config.json`), explicit scope-confirmation checkbox, and filter/pagination state for results.
- **Process**: client validates target format and options -> user confirms scope -> `POST /api/v1/recon/{module}` via `frontend/src/services/api.ts` -> `backend/app/api/routes/recon.py` enforces `backend/app/core/permissions.py`, `backend/app/policies/scope_validator.py`, `exclusion_checker.py`, `authorization.py`, `redirect_validator.py`, `target_resolver.py`, `rate_limits.py` -> enqueues Celery job in `backend/app/jobs/queue.py` -> `backend/app/jobs/worker.py` invokes the matching `backend/app/scanners/recon/*.py` guarded by `backend/app/scanners/common/safety_checks.py` -> progress/results return over `frontend/src/services/websocket.service.ts` and `GET /api/v1/recon/{module}/results`.
- **Output**: paginated `DataTable.tsx` results, progress bar, severity/confidence badges, export/attach-evidence actions, and created findings/assets stored by `backend/app/findings/service.py` and `backend/app/assets/*`.
- **Validations / security rules**: job trigger disabled until `AuthorizationStatus` is `VALID` and confirmation checkbox is ticked; backend re-validates everything (UI gating is UX only); passive vs active module distinction shown; no raw payloads/responses injected as HTML (escaped `<code>` text only); no browser-side fetching of discovered URLs (prevents SSRF/CORS/CSRF issues); server-side pagination/filtering; loading, empty, partial-failure, and error/retry states; audit log via `backend/app/audit/logger.py`.

**ReconDashboard.tsx** — Input: workspace/project filters and live job events. Process: `GET /api/v1/recon/overview` plus WebSocket updates. Output: aggregate counts, charts (`SeverityChart.tsx`, `AssetChart.tsx`), launch cards, recent runs. Rules: read-only aggregation, RBAC-gated launch links.

**SubdomainDiscovery.tsx** — Input: approved root domain, source set, active/passive toggle. Process: `POST /api/v1/recon/subdomains` -> `backend/app/scanners/recon/subdomain.py`. Output: subdomain table with resolution, HTTP status, IP, source, in-scope/excluded flag. Rules: `scope_validator.py` validates root and each candidate before resolution; wildcards marked, out-of-scope matches excluded from storage/active follow-up.

**DNSLookup.tsx** — Input: in-scope domain/host, record types. Process: `POST /api/v1/recon/dns` -> `backend/app/scanners/recon/dns.py` and `backend/app/assets/dns.py`. Output: record-type grouped table with TTL and mismatch flags. Rules: passive DNS queries only through backend; TXT/CNAME values escaped (common XSS sink); no DNS exfiltration payloads.

**PortDiscovery.tsx** — Input: in-scope host/CIDR, port profile. Process: `POST /api/v1/recon/ports` -> `backend/app/scanners/recon/port_discovery.py` with `rate_limits.py` and `safety_checks.py`. Output: open/filtered port table with service/banner. Rules: active scanning requires explicit confirmation and rate-limited dispatch; CIDR must resolve entirely within scope via `target_resolver.py`.

**EndpointDiscovery.tsx** — Input: in-scope URL(s), crawl depth/limits, source filters. Process: `POST /api/v1/recon/endpoints` -> `backend/app/scanners/recon/endpoint_discovery.py`. Output: method/status/path/parameters table, filter by source and status. Rules: `redirect_validator.py` stops off-scope redirects; crawl depth caps from `config/scanner-config.json`; URLs rendered as text, never auto-navigated.

**JavaScriptAnalysis.tsx** — Input: discovered JS URL(s) from in-scope hosts. Process: `POST /api/v1/recon/js-analysis` -> `backend/app/scanners/recon/js_analysis.py`. Output: JS file list, parsed endpoints, secret/pattern hints as findings. Rules: no automatic execution of JS in browser; regex/pattern matches shown as escaped text; sensitive matches redacted per `backend/app/evidence/redaction.py`; confidence/severity from `backend/app/findings/severity.py`.

**TechnologyFingerprint.tsx** — Input: in-scope host/URL. Process: `POST /api/v1/recon/technologies` -> `backend/app/scanners/recon/technology_detection.py` and `backend/app/assets/technologies.py`. Output: technology/version/confidence/evidence table with next-step module suggestions. Rules: passive fingerprinting only; results are hints, never treated as confirmed vulnerabilities; escaped rendering.

## 4. HOW IT CONNECTS

- Routes/layout/state: `frontend/src/app/routes.tsx`, `frontend/src/components/layout/MainLayout.tsx`, `frontend/src/context/README.md`, `frontend/src/store/README.md`.
- Shared UI/clients: `frontend/src/components/common/DataTable.tsx`, `Button.tsx`, `Input.tsx`, `Modal.tsx`, `Loader.tsx`; `frontend/src/components/charts/AssetChart.tsx`, `SeverityChart.tsx`; `frontend/src/services/api.ts`, `frontend/src/services/websocket.service.ts`.
- Backend route: `backend/app/api/routes/recon.py` -> `backend/app/scanners/recon/subdomain.py`, `dns.py`, `port_discovery.py`, `endpoint_discovery.py`, `js_analysis.py`, `technology_detection.py`, plus `backend/app/scanners/common/base_scanner.py`, `job_manager.py`, `result_parser.py`, `safety_checks.py`.
- Enforcement: `backend/app/policies/scope_validator.py`, `backend/app/policies/authorization.py`, `backend/app/policies/exclusion_checker.py`, `backend/app/policies/redirect_validator.py`, `backend/app/policies/target_resolver.py`, `backend/app/policies/rate_limits.py`, `backend/app/core/permissions.py`; jobs in `backend/app/jobs/queue.py`, `backend/app/jobs/worker.py`, `backend/app/jobs/job_status.py` (Redis/Celery via `infra/docker-compose.worker-broker.yml`).
- Persistence/downstream: `backend/app/models/asset.py`, `finding.py`, `scan_job.py`; `backend/app/assets/*`, `backend/app/findings/service.py`, `severity.py`, `backend/app/audit/logger.py`; results feed `frontend/src/features/assets/*`, `features/scope/*`, `features/web-vapt/*`, `features/network-vapt/*`, `features/api-vapt/*`, `features/workbench/*`, `features/coverage/*`, `features/evidence/*`.
- Configuration: `config/scanner-config.json`, `config/app.json`.

## 5. EXAMPLE FLOW

1. Operator opens `/recon`, selects an `ACTIVE` project, and confirms `features/scope/AuthorizationStatus.tsx` shows `VALID`.
2. In `SubdomainDiscovery.tsx`, operator picks an allowed root domain from `ScopeManager.tsx`, selects passive sources, ticks the scope-confirmation checkbox, and clicks "Start".
3. `POST /api/v1/recon/subdomains` goes through `frontend/src/services/api.ts`; `backend/app/api/routes/recon.py` verifies RBAC (`backend/app/core/permissions.py`), `backend/app/policies/scope_validator.py`, `backend/app/policies/exclusion_checker.py`, `backend/app/policies/authorization.py`, and `backend/app/policies/rate_limits.py`, then enqueues a job via `backend/app/jobs/queue.py`.
4. `backend/app/jobs/worker.py` runs `backend/app/scanners/recon/subdomain.py` with `backend/app/scanners/common/safety_checks.py`; progress events stream over `frontend/src/services/websocket.service.ts` while `SubdomainDiscovery.tsx` shows a progress bar and loading state.
5. Results are parsed by `backend/app/scanners/common/result_parser.py`, saved as assets (`backend/app/models/asset.py`) and any findings (`backend/app/findings/service.py`, `backend/app/findings/severity.py`), and displayed in `DataTable.tsx` with pagination and scope badges.
6. Operator filters `EndpointDiscovery.tsx` or `JavaScriptAnalysis.tsx` results, attaches evidence via `features/evidence/UploadEvidence.tsx`, and feeds confirmed in-scope assets into `features/web-vapt/WebVaptDashboard.tsx` for the next testing phase.
