# Recon Scanners (`backend/app/scanners/recon/`)

## 1. PURPOSE
This folder contains reconnaissance modules that discover and profile the **authorized attack surface** before (and alongside) vulnerability scanning. Recon builds the asset inventory BugHunter Pro uses for web, API, and network VAPT: subdomains, DNS records, reachable ports, crawlable endpoints, JavaScript-exposed secrets/routes, and technology fingerprints.

All recon activity is **authorized testing only**. Modules must operate strictly within approved scope and rate limits; passive techniques are preferred where possible, and active probing (bruteforce, port checks) is gated by policy/profile.

---

## 2. WHAT GOES HERE
| File | What it will contain |
|---|---|
| `README.md` | This documentation for recon scanner modules and their data/safety flow. |
| `subdomain.py` | Subdomain enumeration: passive sources (certificate transparency/CT logs, public DNS datasets where integrated), DNS bruteforce with wordlists, permutation/mutation generation, and resolution/validation of candidates. |
| `dns.py` | DNS enumeration: A/AAAA/CNAME/MX/TXT/NS/SOA lookups, AXFR zone-transfer attempt (authorized/diagnostic), record diffing, and subdomain takeover fingerprint checks against known CNAME/provider signatures. |
| `port_discovery.py` | Lightweight port discovery for recon (top ports / profile-driven) to identify exposed services on in-scope hosts; feeds deeper network scanning. |
| `endpoint_discovery.py` | Web endpoint discovery: crawling, robots.txt/sitemap.xml parsing, JS route extraction (from discovered scripts), parameter hint collection, and in-scope URL normalization. |
| `js_analysis.py` | Static analysis of in-scope JavaScript files: extraction of endpoints/routes, API keys/secrets/tokens via regex/signature rules, and source-map hints; flags sensitive exposures as findings/assets. |
| `technology_detection.py` | Technology fingerprinting: HTTP headers, cookies, HTML/meta signatures, favicon hashes, TLS hints, and WAF/CDN detection; maps to known stacks for targeted scanning. |

> Note: `__init__.py` may exist to mark the package; it contains no scan logic.

---

## 3. CONCEPT/LOGIC

For **every** recon scanner below: **required input** includes `project_id`, target (domain/host/URL as applicable), scope context, and scan profile. **Pre-run checks (mandatory):** `policies/scope_validator.py` → `policies/exclusion_checker.py` → `policies/authorization.py` → `policies/rate_limits.py` → `scanners/common/safety_checks.py` (plus `policies/target_resolver.py` when resolving hosts). **Output** is persisted as assets/findings via `assets/inventory.py` / `findings/service.py` / `evidence/storage.py` and surfaced in recon UI.

### `subdomain.py` — Subdomain enumeration
- **Input:** Root domain, wordlist/permutation settings, resolver config, scope rules.
- **Process:** (1) Passive collection (CT logs/crt.sh-style sources via integrations where configured). (2) DNS bruteforce using payloads/wordlists. (3) Permutation/mutation of discovered labels. (4) Resolve candidates (A/AAAA/CNAME), de-duplicate, and confirm in-scope. (5) Optionally probe liveness (HTTP(S)) under rate limits.
- **Output:** Asset records of type `subdomain/host` (name, resolved IPs, source, first/last seen) saved to DB; optional informational findings for risky exposures. Displayed by `frontend/src/features/recon/SubdomainDiscovery.tsx`.
- **Validations / security rules:** Only enumerate within authorized root scope; drop out-of-scope/wildcard noise per policy; cap query rate and concurrency; no brute-force against domains not authorized.

### `dns.py` — DNS enumeration
- **Input:** Domain/hostname, record type set, resolver list, takeover signature rules.
- **Process:** Query A/AAAA/CNAME/MX/TXT/NS/SOA. Attempt AXFR only when explicitly allowed by profile/authorization. Compare CNAME targets against known takeover fingerprints (dangling cloud/service records). Capture evidence of responses.
- **Output:** DNS asset records and structured evidence; findings for zone transfer exposure or possible subdomain takeover (severity based on confidence) via `findings/service.py`. Displayed by `frontend/src/features/recon/DNSLookup.tsx`.
- **Validations / security rules:** AXFR is a controlled diagnostic action—never attempted without authorization flag; takeover reports require confidence labeling (potential vs confirmed) to avoid false positives; respect rate limits.

### `port_discovery.py` — Recon port discovery
- **Input:** In-scope host/IP list, port profile (top-N/custom), protocol (TCP/UDP as permitted).
- **Process:** Perform lightweight connect/SYN-style discovery (via integration such as nmap/httpx/socket as configured) limited to approved ports/rates. Identify open ports for handoff to network module.
- **Output:** Port/service asset records (host, port, proto, state) stored via `assets/inventory.py`. Displayed by `frontend/src/features/recon/PortDiscovery.tsx`.
- **Validations / security rules:** Scan only in-scope IPs/ports; enforce max host/port counts and timeouts; no aggressive UDP sweeps by default.

### `endpoint_discovery.py` — Endpoint discovery
- **Input:** Base URL(s), crawl depth/limits, include/exclude patterns, auth/session context if provided.
- **Process:** Crawl same-origin in-scope pages; parse `robots.txt` and `sitemap.xml`; extract links/forms; pull JS bundles and extract route patterns; normalize/dedupe URLs and parameters.
- **Output:** Endpoint/URL assets (method hints, params, source) persisted for coverage and later scanners. Displayed by `frontend/src/features/recon/EndpointDiscovery.tsx` and feeds `coverage/*`.
- **Validations / security rules:** Stay within scope and exclusion rules; obey rate limits; do not submit destructive forms; respect `robots` as a signal but defer to explicit authorization/scope policy (never crawl out-of-scope).

### `js_analysis.py` — JavaScript analysis
- **Input:** JS file URLs/content collected from in-scope targets, regex/signature ruleset, allowlist for known public keys.
- **Process:** Fetch (in-scope) JS assets; apply patterns to detect secrets (API keys, tokens, cloud creds), internal endpoints, and debug/dev artifacts; de-duplicate and score confidence.
- **Output:** Findings for exposed secrets/endpoints (severity by exposure type) and endpoint assets; evidence includes file URL + matched snippet (redacted). Displayed by `frontend/src/features/recon/JavaScriptAnalysis.tsx`.
- **Validations / security rules:** Only fetch in-scope JS; redact secret values in stored evidence/logs; mark confidence to reduce false positives; never use discovered secrets against third-party systems.

### `technology_detection.py` — Technology/WAF detection
- **Input:** Target URL/host responses, header/cookie/body samples, favicon.
- **Process:** Fingerprint technologies via headers (`Server`, `X-Powered-By`), cookies, HTML/meta patterns, favicon hash (e.g. mmh3-style where supported), and WAF/CDN signatures (behavioral/header clues).
- **Output:** Technology assets/tags (name, version when known, confidence) stored for targeting; informational WAF detection notes. Displayed by `frontend/src/features/recon/TechnologyFingerprint.tsx`.
- **Validations / security rules:** Passive/lightweight probes only by default; no exploitative WAF bypass attempts; version claims labeled by confidence.

---

## 4. HOW IT CONNECTS
- **Depends on (common):** `scanners/common/base_scanner.py`, `job_manager.py`, `result_parser.py`, `safety_checks.py`.
- **Policies (mandatory):** `policies/scope_validator.py`, `exclusion_checker.py`, `authorization.py`, `rate_limits.py`, `redirect_validator.py`, `target_resolver.py`.
- **Inputs/resources:** `payloads/recon/*` or configured wordlists (subdomain/dirs), `config/*` (resolvers, timeouts), `integrations/*` (DNS/HTTP/nmap wrappers as used).
- **Outputs/persistence:** `assets/inventory.py` (hosts, ports, endpoints, technologies), `findings/service.py` (takeover/secret exposure), `evidence/storage.py`, `coverage/*` (discovered surface), `audit/*` (scan events).
- **Downstream consumers:** web/API/network scanners consume recon assets to prioritize targets; `jobs/*`/`backend/app/jobs/*` orchestrate execution.
- **Frontend:** `frontend/src/features/recon/SubdomainDiscovery.tsx`, `DNSLookup.tsx`, `PortDiscovery.tsx`, `EndpointDiscovery.tsx`, `JavaScriptAnalysis.tsx`, `TechnologyFingerprint.tsx`.

**Required statement (example):** `scanners/recon/subdomain.py` must call `policies/scope_validator.py` before sending any request/probe to target, then `policies/exclusion_checker.py`, `policies/authorization.py`, `policies/rate_limits.py`, and `scanners/common/safety_checks.py`; results are persisted through `assets/inventory.py` / `findings/service.py` and displayed by `frontend/src/features/recon/SubdomainDiscovery.tsx`.

---

## 5. EXAMPLE FLOW
1. **Trigger:** User launches "Subdomain Discovery" from recon UI; API route creates a job and enqueues a Celery task.
2. **Preflight:** `subdomain.py` (via `base_scanner.py`) resolves the root domain and runs `scope_validator.py` → `exclusion_checker.py` → `authorization.py` → `rate_limits.py` → `common/safety_checks.py`.
3. **Enumerate:** Passive CT lookup and controlled DNS bruteforce/permutation run under rate limits; candidates are resolved.
4. **Validate & normalize:** In-scope filter is re-applied; `result_parser.py` normalizes host assets and any takeover-risk observations.
5. **Persist:** Assets saved via `assets/inventory.py`; notable issues saved via `findings/service.py` with evidence.
6. **Coverage/audit:** `coverage/*` updated with discovered surface; `audit/*` logs the scan.
7. **UI update:** WebSocket/job status pushes progress; `frontend/src/features/recon/SubdomainDiscovery.tsx` refreshes the asset list.