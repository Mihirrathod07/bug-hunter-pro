# Network VAPT

## 1. PURPOSE

This feature folder hosts the UI workflows for **Network Vulnerability Assessment & Penetration Testing** in BugHunter Pro: discovering live hosts inside an authorized network range, enumerating ports and services, mapping service/version data to known CVEs, auditing SSL/TLS configuration, and reviewing network device configuration. Like all active-testing modules, it is a control and visualization layer; the network traffic is generated only by backend scanners after full policy preflight.

Network scan results feed `features/assets` (host/service inventory), `features/findings` (CVE and misconfiguration findings), `features/evidence` (raw scan artifacts, redacted), `features/coverage`, and `features/audit`.

## 2. WHAT GOES HERE

- `README.md` — This architecture and implementation guide for the Network VAPT feature.
- `NetworkDashboard.tsx` — Assessment overview for network engagements: authorized CIDR blocks, host/port/service counts, scan job progress, severity and CVE summaries, SSL/TLS health, and launchers for each network test phase.
- `HostDiscovery.tsx` — Live-host discovery view: CIDR/host-list input, discovery technique selection (ICMP, ARP, TCP/UDP probes), alive/dead host table, latency, and scope/exclusion status per host.
- `PortScanning.tsx` — Port enumeration view: port ranges, TCP/UDP scan profiles, per-host open/filtered/closed port tables, banner/state changes over time, and job cancellation.
- `ServiceDetection.tsx` — Service and version fingerprinting view: port → service/protocol/version/product rows, confidence indicators, banner text (redacted), and links to CVE assessment and workbench verification.
- `VulnerabilityAssessment.tsx` — CVE and network-vulnerability view: service/version → CVE correlation, CVSS scores, exploitability/EPSS context where available, affected hosts, and one-click finding creation with deduplication review.
- `SSLTLSAnalysis.tsx` — TLS assessment view: certificate chain, issuer, SANs, expiry, protocol versions (SSLv3/TLS1.0–1.3), weak cipher suites, key exchange, OCSP/stapling, HSTS, and per-host grading with remediation notes.
- `NetworkConfiguration.tsx` — Configuration review view for routers, switches, firewalls, and network services: checked hardening rules (default credentials, SNMP community strings, management plane exposure, ACLs, logging), pass/fail evidence, and findings.

## 3. CONCEPT/LOGIC

**Cross-cutting rules for every component in this folder:**
- **Input:** authenticated user, `workspace_id`, `program_id`, authorized network scope (CIDRs/IP ranges/host lists), exclusion list, engagement authorization proof, and scan profile.
  - **Process:** UI builds a scan request and posts it through `frontend/src/services/api.ts`; backend validates scope/exclusions/authorization/rate limits, enqueues a Celery task, and returns a `job_id`. Results stream back via `services/websocket.service.ts` or polling.
  - **Output:** host/port/service/CVE/TLS records, artifacts in `storage/`, findings, coverage updates, and immutable audit events.
  - **Validations / security rules:** the UI **never bypasses backend scope checks**. Every probe requires authorization proof (`policies/authorization.py`), target validation against allowed CIDRs (`policies/scope_validator.py`, `policies/target_resolver.py`), exclusion matching (`policies/exclusion_checker.py`), and request/scan rate limits (`policies/rate_limits.py`). Scans must not target out-of-scope networks, production-critical exclusions, or broadcast/multicast ranges; banners and config dumps are redacted before storage/display. All scan launches, cancellations, and finding creations are written to `backend/app/audit/logger.py`.

**Component-specific logic:**

- `NetworkDashboard.tsx` — **Input:** aggregated `scan_job`, asset, and finding summaries.
  - **Process:** combines job state (`QUEUED`/`RUNNING`/`COMPLETED`/`FAILED`) with host/port counts and severity totals.
  - **Output:** KPI cards, scan timeline, top risks, phase shortcuts.
  - **Validations:** launch buttons disabled when authorization is expired or scope has no active CIDRs; only summary counts shown, no unredacted raw packets.
- `HostDiscovery.tsx` — **Input:** CIDR or host list plus technique/profile options.
  - **Process:** `backend/app/scanners/network/host_discovery.py` resolves targets via `target_resolver.py`, verifies each candidate against `scope_validator.py` and `exclusion_checker.py`, then performs bounded discovery probes.
  - **Output:** host table with `ALIVE`/`UNREACHABLE`/`EXCLUDED`, response latency, and asset link.
  - **Validations:** CIDR size capped by backend config (`config/network-vapt.json`), excluded IPs skipped silently in results but recorded in the job log, rate-limited probe pacing.
- `PortScanning.tsx` — **Input:** discovered in-scope hosts, TCP/UDP port ranges, scan profile (safe/default/aggressive), timing template.
  - **Process:** `backend/app/scanners/network/port_scan.py` executes controlled probes and normalizes `open`, `closed`, `filtered`, `open|filtered` states.
  - **Output:** per-host port matrix, port-change diff vs previous scan, and port-to-service drilldown.
  - **Validations:** timing/concurrency clamped server-side by `rate_limits.py`; no SYN floods or denial-of-service profiles; destructive or excluded ports blocked; cancellation stops worker gracefully.
- `ServiceDetection.tsx` — **Input:** open ports from `PortScanning.tsx`.
  - **Process:** `backend/app/scanners/network/service_detection.py` performs banner grabs and protocol fingerprints, derives `service`, `product`, `version`, `confidence`, and passes results to `assets/inventory.py`.
  - **Output:** service inventory table with version confidence and links to CVE checks.
  - **Validations:** banners are truncated and passed through `evidence/redaction.py` to strip credentials/tokens/PII; service probes obey the same scope + exclusion + rate-limit preflight.
- `VulnerabilityAssessment.tsx` — **Input:** service/version inventory and CVE/known-vulnerability feeds from `payloads/network/` and backend vulnerability data.
  - **Process:** `backend/app/scanners/network/vulnerability_assessment.py` correlates `product@version` to CVE IDs, computes CVSS-based severity and confidence, and groups affected hosts; `findings/duplicate_detection.py` checks for existing findings before creation.
  - **Output:** CVE list with affected hosts, CVSS, recommended fix, and finding draft.
  - **Validations:** version-based matches are labeled `UNVERIFIED` until confirmed via authenticated/manual testing; severity follows `findings/severity.py`; every creation is audit-logged.
- `SSLTLSAnalysis.tsx` — **Input:** in-scope TLS-enabled host:port pairs.
  - **Process:** `backend/app/scanners/network/ssl_tls.py` (guided by `payloads/network/ssl_checks.json`) inspects the presented certificate chain, validity window, SAN/hostname match, supported protocols and ciphers, weak keys/signatures, OCSP stapling, and HSTS.
  - **Output:** per-endpoint TLS grade, certificate details, vulnerable protocol/cipher list, and findings.
  - **Validations:** no weak-protocol negotiation that could disrupt services; certificate private keys are never requested or stored; results redacted if certificate fields contain sensitive identifiers.
- `NetworkConfiguration.tsx` — **Input:** authorized device/service configuration snapshots or credentials retrieved from the backend vault.
  - **Process:** `backend/app/scanners/network/configuration_audit.py` applies hardening rules to network device configs and management services.
  - **Output:** rule-by-rule pass/fail table with evidence snippets and finding drafts.
  - **Validations:** credentials never enter browser storage or URLs; config text is redacted for passwords, community strings, and keys before display or export; read-only checks only unless explicit engagement approval exists.

## 4. HOW IT CONNECTS

- `features/network-vapt/NetworkDashboard.tsx` → `services/api.ts` → `backend/app/api/routes/network_vapt.py` → `backend/app/api/routes/dashboard.py` + `backend/app/jobs/job_status.py`; live updates via `services/websocket.service.ts`.
- `features/network-vapt/HostDiscovery.tsx` → `backend/app/api/routes/network_vapt.py` → `policies/authorization.py` + `policies/target_resolver.py` + `policies/scope_validator.py` + `policies/exclusion_checker.py` + `policies/rate_limits.py` → `backend/app/scanners/common/safety_checks.py` → `backend/app/scanners/network/host_discovery.py` → `backend/app/models/asset.py`.
- `features/network-vapt/PortScanning.tsx` → `backend/app/api/routes/network_vapt.py` → `policies/*` → `backend/app/scanners/network/port_scan.py` → `backend/app/jobs/queue.py` → `backend/app/jobs/worker.py`.
- `features/network-vapt/ServiceDetection.tsx` → `backend/app/api/routes/network_vapt.py` → `policies/*` → `backend/app/scanners/network/service_detection.py` → `backend/app/assets/inventory.py` + `backend/app/evidence/redaction.py`.
- `features/network-vapt/VulnerabilityAssessment.tsx` → `backend/app/api/routes/network_vapt.py` → `backend/app/scanners/network/vulnerability_assessment.py` → `backend/app/findings/severity.py` + `backend/app/findings/duplicate_detection.py` → `backend/app/findings/service.py` → `frontend/src/features/findings`.
- `features/network-vapt/SSLTLSAnalysis.tsx` → `backend/app/api/routes/network_vapt.py` → `policies/*` → `backend/app/scanners/network/ssl_tls.py` + `payloads/network/ssl_checks.json` → `backend/app/findings/service.py`.
- `features/network-vapt/NetworkConfiguration.tsx` → `backend/app/api/routes/network_vapt.py` → `backend/app/scanners/network/configuration_audit.py` → `backend/app/evidence/redaction.py` → `backend/app/findings/service.py`.
- Job results update `backend/app/coverage/tracker.py` (`features/coverage`), artifacts go to `storage/` via `backend/app/evidence/storage.py`, and every launch/cancel/export is recorded in `backend/app/audit/events.py` → `backend/app/audit/logger.py`.

## 5. EXAMPLE FLOW

1. Researcher selects an authorized program in `NetworkDashboard.tsx`; backend returns allowed CIDRs, exclusions, and authorization expiry.
2. `HostDiscovery.tsx` submits a CIDR and discovery profile to `api/routes/network_vapt.py`; `target_resolver.py` expands the range and `scope_validator.py` + `exclusion_checker.py` filter every candidate IP.
3. `policies/authorization.py` confirms active authorization proof and `policies/rate_limits.py` allocates a probe budget before `jobs/queue.py` enqueues the scan.
4. Celery worker runs `scanners/network/host_discovery.py`, then `port_scan.py`, then `service_detection.py`; UI streams progress via `websocket.service.ts`.
5. `VulnerabilityAssessment.tsx` displays service/CVE correlations with CVSS; `SSLTLSAnalysis.tsx` displays certificate and protocol grades.
6. Researcher confirms a high-severity issue; `findings/duplicate_detection.py` checks fingerprint overlap, `findings/service.py` creates the finding, `audit/logger.py` records it.
7. Evidence snippets are redacted by `evidence/redaction.py` and attached in `features/evidence`; `features/coverage` reflects tested ports/hosts; `features/reports` can export the sanitized report.
