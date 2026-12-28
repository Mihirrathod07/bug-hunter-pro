# Network Scanners (`backend/app/scanners/network/`)

## 1. PURPOSE
This folder contains network and infrastructure scanning modules for BugHunter Pro. These scanners identify live hosts, exposed ports/services, weak TLS/configurations, and known-vulnerability indicators on **explicitly authorized** network targets.

Network scanning can be intrusive if unmanaged, so every module is designed for **authorized VAPT only** with strict scope, exclusion, rate, and safety controls. The intent is controlled exposure assessment and evidence-backed reporting, not disruption.

---

## 2. WHAT GOES HERE
| File | What it will contain |
|---|---|
| `README.md` | This documentation for network scanner modules, safety gates, and outputs. |
| `host_discovery.py` | Host discovery: ICMP/ARP/TCP ping-sweep style probes to identify live hosts within an authorized range. |
| `port_scan.py` | Port scanning: TCP SYN/connect and limited UDP scans (profile-driven) with service port state capture, typically via nmap integration. |
| `service_detection.py` | Service/version detection: banner grabbing and fingerprinting to identify running services and versions. |
| `vulnerability_assessment.py` | Vulnerability assessment: correlate discovered services/versions with known CVE/NVT findings using integrations (e.g., nmap NSE/nuclei) in safe check mode. |
| `ssl_tls.py` | SSL/TLS analysis: protocol versions, weak ciphers/suites, certificate chain/expiry/hostname issues, and HSTS-related observations. |
| `configuration_audit.py` | Network/service configuration audit: baseline misconfiguration checks for SMB/SNMP/SSH/HTTP and other exposed services (safe, non-exploitative). |

---

## 3. CONCEPT/LOGIC

### Common contract for ALL network scanners
- **Required input:** `project_id`, target host/IP/CIDR (authorized), port/profile selection, scan profile (safe/aggressive flags gated), scope context.
- **Pre-run checks (mandatory, before any probe):** `policies/scope_validator.py` → `policies/exclusion_checker.py` → `policies/authorization.py` → `policies/rate_limits.py` → `scanners/common/safety_checks.py`. Targets are resolved/normalized via `policies/target_resolver.py` (and redirect/DNS safeguards where applicable).
- **Process pattern:** subclass `common/base_scanner.py`; build tool command/profile; execute via integration wrapper (e.g. nmap/nuclei) with timeouts; capture raw output; normalize with `common/result_parser.py`.
- **Output format (DB):** asset records (host, port, service, version, TLS info) and finding records (title, category, severity, CVSS/CVE where known, affected host:port, evidence excerpt, remediation, fingerprint) persisted through `assets/inventory.py` / `findings/service.py` / `evidence/storage.py`.
- **Security rules:** scan only authorized ranges/ports; default to non-destructive profiles; cap concurrency/packet rate; no exploitation; stop on instability or safety violation.

### `host_discovery.py`
- **Input:** CIDR/range/host list, discovery profile (ICMP, ARP where local/lab-appropriate, TCP ping ports).
- **Process:** Perform ping sweep using approved techniques; collect live-host responses/latency; dedupe and normalize host records.
- **Output:** Live host assets (IP, hostname if resolved, discovery method) stored via `assets/inventory.py`. Displayed by `frontend/src/features/network-vapt/HostDiscovery.tsx`.
- **Validations / security rules:** Only in-scope ranges; block internet-broad scans; respect rate limits/timeouts; ARP used only in appropriate authorized network contexts.

### `port_scan.py`
- **Input:** Live hosts, port list/profile (top-N/full/custom), scan mode (TCP connect default; SYN/UDP only when permitted/profiled).
- **Process:** Run controlled port scan via nmap/integration; parse port states (open/closed/filtered), protocols, and basic service hints.
- **Output:** Port assets (`host`, `port`, `proto`, `state`, `service_hint`) persisted to DB. Displayed by `frontend/src/features/network-vapt/PortScanning.tsx`.
- **Validations / security rules:** No out-of-scope ports/hosts; SYN/UDP gated by authorization/profile; enforce max rate and host concurrency; avoid full 65535 UDP by default.

### `service_detection.py`
- **Input:** Open ports/hosts from assets or current scan, probe profile.
- **Process:** Banner grabbing and version fingerprinting (nmap service detection / safe probes). Normalize product/version/CPE-like hints where available.
- **Output:** Service/version assets and metadata for vulnerability correlation. Displayed by `frontend/src/features/network-vapt/PortScanning.tsx` / service detail views.
- **Validations / security rules:** Non-exploitative probes only; timeouts per host; redact sensitive banner content when necessary.

### `vulnerability_assessment.py`
- **Input:** Host/port/service inventory, enabled vuln profiles, tool outputs (nmap NSE, nuclei templates) mapped to safe checks.
- **Process:** Run approved vulnerability checks against discovered services; correlate versions/banners to CVEs/NVTs; collect proof/output; assign severity/CVSS from trusted sources where available.
- **Output:** Vulnerability findings with CVE/NVT IDs, affected service, evidence, remediation. Displayed by `frontend/src/features/network-vapt/` vulnerability views and global Findings.
- **Validations / security rules:** Safe-check templates only by default; no exploit payloads; explicit opt-in for intrusive checks; strict scope/rate enforcement; confidence labeling when version-based only.

### `ssl_tls.py`
- **Input:** Host:port targets supporting TLS (443, 8443, etc.), SNI/hostname.
- **Process:** Enumerate supported protocol versions (TLS 1.0/1.1/1.2/1.3, legacy SSL where detectable), cipher suites, cert chain validity/expiry/hostname match, weak key/signature indicators, and HSTS presence on HTTPS endpoints.
- **Output:** TLS findings (weak protocol/cipher, cert issues, missing HSTS) with evidence and remediation. Displayed by `frontend/src/features/network-vapt/SSLTLSAnalysis.tsx`.
- **Validations / security rules:** Read-only handshake/inspection; no downgrade attacks; handle self-signed/lab certs with clear context.

### `configuration_audit.py`
- **Input:** Discovered services (SMB, SNMP, SSH, HTTP, RDP/DB as in scope), safe audit rules.
- **Process:** Check baseline misconfigurations: anonymous/guest SMB shares, SNMP default/community exposure, weak SSH config indicators (old KEX/ciphers/auth settings as observed), default web admin panels, directory listing, verbose banners. Uses safe, non-exploitative checks.
- **Output:** Configuration findings with service, evidence, severity, and hardening remediation. Displayed by `frontend/src/features/network-vapt/` and Findings.
- **Validations / security rules:** No credential brute force; no write actions to shares/services; only authorized targets; redact any sensitive banner snippets.

---

## 4. HOW IT CONNECTS
- **Depends on (common):** `scanners/common/base_scanner.py`, `job_manager.py`, `result_parser.py`, `safety_checks.py`.
- **Policies (mandatory):** `policies/scope_validator.py`, `exclusion_checker.py`, `authorization.py`, `rate_limits.py`, `redirect_validator.py`, `target_resolver.py`.
- **Integrations:** `backend/app/integrations/*` (nmap, nuclei, TLS/HTTP probing wrappers) and system tool configs from `config/*`.
- **Inputs/resources:** `payloads/network/*` (if present), scan profiles, authorized target inventory from `assets/*` / `scope/*`.
- **Orchestration:** `api/routes/*` (network scan endpoints), `jobs/*`, `backend/app/jobs/*`.
- **Persistence:** `assets/inventory.py` (hosts/ports/services), `findings/service.py` (vulns/misconfigs), `evidence/storage.py` (raw tool output excerpts), `coverage/*`, `audit/*`.
- **Frontend mapping:**
  - `host_discovery.py` → `frontend/src/features/network-vapt/HostDiscovery.tsx`
  - `port_scan.py` / `service_detection.py` → `frontend/src/features/network-vapt/PortScanning.tsx`
  - `vulnerability_assessment.py` → `frontend/src/features/network-vapt/` vulnerability findings views and `frontend/src/features/findings/*`
  - `ssl_tls.py` → `frontend/src/features/network-vapt/SSLTLSAnalysis.tsx`
  - `configuration_audit.py` → `frontend/src/features/network-vapt/` configuration/audit views

**Required statement (explicit):** `scanners/network/ssl_tls.py` must call `policies/scope_validator.py` before sending any request/probe to target, then `policies/exclusion_checker.py`, `policies/authorization.py`, `policies/rate_limits.py`, and `scanners/common/safety_checks.py`; results are persisted through `findings/service.py` (and related asset/evidence services) and displayed by `frontend/src/features/network-vapt/SSLTLSAnalysis.tsx`. The same preflight and persistence pattern applies to every network scanner in this folder.

---

## 5. EXAMPLE FLOW (SSL/TLS scan)
1. **User action:** User selects an authorized host and launches SSL/TLS analysis from the Network VAPT UI.
2. **Route → job:** API route creates a scan job (`jobs/*`) and enqueues a Celery task (`backend/app/jobs/*`) with target/profile.
3. **Worker start:** `common/job_manager.py` instantiates `network/ssl_tls.py` (extends `common/base_scanner.py`).
4. **Preflight:** Target is resolved (`policies/target_resolver.py`) and checked via `scope_validator.py` → `exclusion_checker.py` → `authorization.py` → `rate_limits.py` → `common/safety_checks.py`.
5. **Scan execution:** Scanner performs TLS handshakes/cipher enumeration via integration/tooling, collects cert/protocol/cipher evidence under timeouts and rate caps.
6. **Normalize/dedupe:** `common/result_parser.py` converts observations into findings (e.g., TLS 1.0 enabled, weak cipher, expiring cert) with severity/CVSS/fingerprint.
7. **Persist:** Findings/evidence/assets saved via `findings/service.py`, `evidence/storage.py`, `assets/inventory.py`; coverage updated.
8. **Audit + UI:** `audit/*` records the action; job status updates stream to the UI; results render in `frontend/src/features/network-vapt/SSLTLSAnalysis.tsx`.