# Payloads

## PURPOSE
The `payloads/` folder stores curated, versioned payload datasets used by BugHunter Pro's scanners during authorized testing. Separating payloads from scanner code lets contributors extend detection coverage without modifying Python logic, and lets deployments pin/approve specific payload sets via `config/scanner-config.json` and module configs. Every payload is metadata-tagged (category, context, severity hint, expected-detection signature, safe-rate flag) so scanners can pick context-appropriate probes and avoid disruptive payloads.

## WHAT GOES HERE
- `web/` — payload catalogs for web application testing (`xss_payloads.json`, `sqli_payloads.json`).
- `api/` — API-specific catalogs (`jwt_payloads.json`, extensible to BOLA/GraphQL/etc.).
- `network/` — network/SSL check definitions (`ssl_checks.json`).
- `README.md` — this document covering payload schema, safety classification, and loading rules.

## CONCEPT/LOGIC
- **Input**: JSON arrays of payload records loaded by `backend/app/scanners/*` according to enabled families in `config/web-vapt.json`, `config/api-vapt.json`, `config/network-vapt.json`.
- **Process**: for each authorized in-scope target, a scanner filters payloads by context (e.g., HTML body vs attribute vs JS string for XSS; error-based vs boolean-blind vs time-blind for SQLi), applies encoding, injects under `policies/rate_limits.py` caps, and compares responses against `expected_signature` / heuristics. Destructive or high-load payloads are excluded unless explicitly enabled by an admin policy.
- **Output**: matched payload + raw request/response excerpt → normalized candidate finding via `backend/app/scanners/common/result_parser.py` → validated/stored by `backend/app/findings/*` with payload and evidence attached.
- **Validations / security rules**: every payload use still requires `policies/scope_validator.py`, `exclusion_checker.py`, `authorization.py`, `rate_limits.py`, and `scanners/common/safety_checks.py` beforehand; payloads must be non-destructive by default (no data deletion, no DoS, no reverse shells); payload strings are stored as data (JSON-escaped) and never executed locally; payload files are read-only at runtime and validated for JSON schema on load; no real credentials or victim data in payload examples.

## HOW IT CONNECTS
- Consumed by `backend/app/scanners/web/*` (`xss.py` → `xss_payloads.json`, `sqli.py` → `sqli_payloads.json`), `backend/app/scanners/api/jwt.py` → `api/jwt_payloads.json`, and `backend/app/scanners/network/ssl_tls.py` → `network/ssl_checks.json`.
- Selected via `config/web-vapt.json`, `config/api-vapt.json`, `config/network-vapt.json`; rate/request caps from `config/scanner-config.json`.
- Findings/payload evidence flow into `backend/app/findings/service.py` and `backend/app/evidence/*`, then render in `frontend/src/features/web-vapt/*`, `api-vapt/*`, `network-vapt/*`, and `findings/FindingDetails.tsx`.

## EXAMPLE FLOW
1. A web XSS job loads `payloads/web/xss_payloads.json` and filters to HTML-context, non-disruptive entries per `config/web-vapt.json`.
2. `scanners/common/safety_checks.py` confirms scope, authorization, and request budget before the first injection.
3. `scanners/web/xss.py` injects a payload into an in-scope parameter and checks whether it reflects unescaped into the response DOM context.
4. A confirmed match is parsed by `result_parser.py`, severity assigned by `findings/severity.py`, and stored with the exact payload and response excerpt by `findings/service.py`.
5. `frontend/src/features/web-vapt/XSSAnalysis.tsx` and `findings/FindingDetails.tsx` display the payload, evidence, and remediation guidance.
