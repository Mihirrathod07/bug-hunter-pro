# Network Payloads

## PURPOSE
`payloads/network/` stores check definitions for network-layer and TLS/SSL assessments (initially `ssl_checks.json`). These are declarative rules/catalogs consumed by network scanners and external tool adapters rather than executable exploit code.

## WHAT GOES HERE
- `ssl_checks.json` — initially `[]`; later entries define protocol/cipher checks (SSLv2/v3, TLS 1.0/1.1, weak or NULL/EXPORT ciphers), certificate validation checks (expiry, self-signed, hostname mismatch, weak key size, missing chain, revoked via OCSP/CRL), extension/HSTS checks, and expected grading weights.
- `README.md` — this document.

## CONCEPT/LOGIC
- **Input**: host/port list from `backend/app/assets/ip_addresses.py` / `backend/app/scanners/network/host_discovery.py` and `port_scan.py`, restricted to authorized scope.
- **Process**: `backend/app/scanners/network/ssl_tls.py` loads `ssl_checks.json`, performs handshake inspection and certificate chain parsing on in-scope TLS services under rate limits, evaluates each rule, and computes an SSL/TLS grade with matched evidence (protocol, cipher suite, cert fields).
- **Output**: finding records via `backend/app/findings/service.py` (e.g., deprecated TLS, weak cipher, invalid cert), asset technology/tls metadata updates in `backend/app/assets/technologies.py`, and evidence stored via `backend/app/evidence/storage.py`.
- **Validations / security rules**: strictly passive/banner-level checks only — no aggressive or disruptive protocol fuzzing; every connection requires `policies/scope_validator.py`, `exclusion_checker.py`, `authorization.py`, `rate_limits.py`, and `scanners/common/safety_checks.py`; connection timeouts are bounded by `config/network-vapt.json`; certificate/private-key material from targets is never copied into `vault/` or logs.

## HOW IT CONNECTS
- Consumed by `backend/app/scanners/network/ssl_tls.py` and `backend/app/scanners/network/vulnerability_assessment.py`, configured by `config/network-vapt.json`.
- Results surface in `frontend/src/features/network-vapt/SSLTLSAnalysis.tsx` and `VulnerabilityAssessment.tsx`, plus `findings/FindingDetails.tsx`.

## EXAMPLE FLOW
1. Authorized host/port list identifies `203.0.113.10:443` as an in-scope TLS service.
2. `ssl_tls.py` loads `ssl_checks.json`, passes scope/exclusion/rate-limit/safety checks, and performs a bounded handshake.
3. Rules detect TLS 1.0 support and an expired certificate; evidence records protocol, cipher, and cert validity window.
4. `findings/service.py` saves two findings with CVSS/severity and remediation; `assets/technologies.py` records TLS metadata.
5. `SSLTLSAnalysis.tsx` renders the grade and per-check results for the researcher.
