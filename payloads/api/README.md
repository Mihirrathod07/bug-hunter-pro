# API Payloads

## PURPOSE
`payloads/api/` stores API-focused test payloads used by API VAPT scanners, starting with JWT attack candidates. Catalogs are JSON data so signature checks and test cases can be extended without editing scanner code.

## WHAT GOES HERE
- `jwt_payloads.json` — initially `[]`; later entries cover JWT negative tests: `alg: none`, RS256→HS256 algorithm confusion tokens, weak/signing-key test vectors, missing/expired `exp` or `nbf`, `iss`/`aud` substitution, `jku`/`x5u` header manipulation, and signature stripping. Includes `expected_signature` and `safety_tier`.
- `README.md` — this document.

## CONCEPT/LOGIC
- **Input**: a captured JWT from an authorized in-scope API response (via `backend/app/scanners/api/authentication.py` or workbench), plus endpoint/auth configuration from `config/api-vapt.json`.
- **Process**: `backend/app/scanners/api/jwt.py` parses header/payload, enumerates applicable negative-test vectors from `jwt_payloads.json`, sends them against the in-scope endpoint under rate limits, and detects successful acceptance (HTTP 200/201, protected data returned, or changed auth state) versus rejection (401/403).
- **Output**: normalized findings (CWE-347 / OWASP API2:2023 Broken Authentication, severity, token sample redacted, request/response evidence) saved via `backend/app/findings/service.py`; evidence secrets are redacted by `backend/app/evidence/redaction.py`.
- **Validations / security rules**: JWT payloads are test vectors only and must never be used to forge production sessions outside the authorized engagement; all requests require `policies/scope_validator.py`, `exclusion_checker.py`, `authorization.py`, `rate_limits.py`, and `scanners/common/safety_checks.py`; captured bearer tokens are encrypted/redacted in evidence and never logged in plaintext; mutations on state-changing endpoints are minimized and capped.

## HOW IT CONNECTS
- Loaded by `backend/app/scanners/api/jwt.py` and referenced by `config/api-vapt.json`.
- Findings display in `frontend/src/features/api-vapt/JWTAnalysis.tsx` and `frontend/src/features/findings/FindingDetails.tsx`; OWASP mapping appears in `OWASPApiTop10.tsx`.

## EXAMPLE FLOW
1. An authorized API login returns a JWT captured by `frontend/src/features/workbench/` or `scanners/api/authentication.py`.
2. `jwt.py` inspects the header (`alg`, `kid`, `jku`) and selects relevant vectors from `jwt_payloads.json`.
3. After scope/exclusion/rate-limit/safety checks, each test token is replayed to an in-scope protected endpoint.
4. If an `alg: none` token is accepted, `result_parser.py` + `findings/service.py` store a high/critical finding with a redacted token sample.
5. `JWTAnalysis.tsx` renders the vulnerability, test vector category, and remediation guidance.
