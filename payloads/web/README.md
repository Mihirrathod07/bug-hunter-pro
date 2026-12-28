# Web Payloads

## PURPOSE
`payloads/web/` contains detection payload catalogs for Web VAPT scanners: XSS and SQL injection first, extensible to CSRF/SSRF/IDOR/auth probes. Each catalog is JSON data (initially empty/placeholder arrays) structured so `backend/app/scanners/web/*` can select payloads by injection context, detection signature, and safety tier.

## WHAT GOES HERE
- `xss_payloads.json` — initially `[]`; later entries describe reflected, stored, and DOM-based XSS probes tagged with context (`html`, `attribute`, `script`, `url`, `dom-sink`), encoding, `expected_signature`, `severity_hint`, and `safety_tier` (passive/normal/aggressive).
- `sqli_payloads.json` — initially `[]`; later entries describe error-based, union-based, boolean-blind, and time-blind SQLi probes tagged with DBMS hints (`mysql`, `postgresql`, `mssql`, `oracle`, `sqlite`), `expected_signature` (SQL error regex / timing delta), and `safety_tier`.
- `README.md` — this document.

## CONCEPT/LOGIC
- **Input**: context metadata from target discovery (`backend/app/assets/*`, `backend/app/scanners/recon/endpoint_discovery.py`) such as URL, HTTP method, parameter name, Content-Type, and observed reflection points.
- **Process**: `backend/app/scanners/web/xss.py` selects context-appropriate entries from `xss_payloads.json`, URL/HTML-encodes them, injects one probe at a time under `policies/rate_limits.py`, and analyzes response reflection/escaping; `sqli.py` selects DBMS-relevant entries from `sqli_payloads.json`, compares baseline vs error/time responses, and requires multiple corroborating signals before confirming a finding.
- **Output**: confirmed candidate findings (payload string, parameter, request/response excerpt, CWE/CVSS hint) forwarded to `backend/app/scanners/common/result_parser.py` and `backend/app/findings/service.py`.
- **Validations / security rules**: payloads are read-only data and must never be eval'd locally; destructive payloads (`DROP`, `SLEEP` high duration, file writes) are disallowed by default and gated behind explicit authorization + admin config; every injection is preceded by `policies/scope_validator.py`, `exclusion_checker.py`, `authorization.py`, `rate_limits.py`, and `scanners/common/safety_checks.py`; findings require validation (`findings/validation.py`) to suppress false positives from WAF decoy responses.

## HOW IT CONNECTS
- Loaded by `backend/app/scanners/web/xss.py` and `backend/app/scanners/web/sqli.py`, configured via `config/web-vapt.json`.
- Results render in `frontend/src/features/web-vapt/XSSAnalysis.tsx` and `SQLInjectionAnalysis.tsx`, with evidence in `frontend/src/features/evidence/` and finding details in `frontend/src/features/findings/FindingDetails.tsx`.

## EXAMPLE FLOW
1. Recon supplies an authorized in-scope URL with a reflected `q` parameter.
2. `xss.py` filters `xss_payloads.json` to HTML-context payloads and checks scope/rate limits before each send.
3. A payload reflects unescaped into the HTML body; `expected_signature` matches and the response is captured as evidence.
4. `result_parser.py` normalizes the candidate and `findings/service.py` persists a finding with payload, CWE-79, and CVSS hint.
5. UI shows the payload and sanitized response excerpt in `XSSAnalysis.tsx` / `FindingDetails.tsx`.
