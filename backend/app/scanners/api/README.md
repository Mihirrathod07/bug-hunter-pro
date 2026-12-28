# API Scanners (`backend/app/scanners/api/`)

## 1. PURPOSE
This folder contains API security scanners for BugHunter Pro. These modules test REST/JSON/GraphQL-style APIs (including OpenAPI-described surfaces) for authentication, authorization, object-level access control, JWT weaknesses, rate-limit gaps, and broader OWASP API Top 10 risks.

All API testing here is **authorized VAPT only**. Scanners must operate on explicitly approved API bases/endpoints, use approved test identities, respect scope/exclusions/rate limits, and avoid destructive or high-volume abuse.

---

## 2. WHAT GOES HERE
| File | What it will contain |
|---|---|
| `README.md` | This documentation for API scanner modules, safety gates, and OWASP API mapping. |
| `endpoint_testing.py` | Endpoint/schema-driven testing: parse OpenAPI/endpoint inventory, fuzz parameters/headers/bodies within safe bounds, validate input handling, and surface unexpected behaviors. |
| `authentication.py` | API authentication checks: API key/JWT/OAuth token handling, missing-auth on protected endpoints, token leakage, and weak auth enforcement. |
| `authorization.py` | Authorization checks: function-level and object-level access control gaps, role/privilege enforcement, and field-level overexposure indicators. |
| `bola.py` | BOLA/IDOR-focused tests: object identifier swapping across two authorized accounts and across HTTP verbs/methods to detect broken object level authorization. |
| `jwt.py` | JWT security tests: `alg=none`, RS256→HS256 key-confusion conditions, weak secret indicators, and claim validation (`exp`, `nbf`, `iss`, `aud`) issues. |
| `rate_limit.py` | Rate limiting/throttling checks: threshold behavior, 429/Retry-After handling, and presence/consistency of rate-limit headers. |
| `owasp_api_top10.py` | Mapping/orchestration layer that correlates scanner outputs to OWASP API Security Top 10 categories (API1–API10) and produces normalized categorized findings/summaries. |

---

## 3. CONCEPT/LOGIC

### Common contract for ALL API scanners
- **Required input:** `project_id`, API base URL, endpoint spec (OpenAPI path/op or discovered endpoint), methods, headers/auth context, test accounts/tokens (when needed), scope context.
- **Pre-run checks (mandatory, before any request):** `policies/scope_validator.py` → `policies/exclusion_checker.py` → `policies/authorization.py` → `policies/rate_limits.py` → `scanners/common/safety_checks.py`. Redirects/hosts validated via `policies/redirect_validator.py` and `policies/target_resolver.py`.
- **Process pattern:** subclass `common/base_scanner.py`; load schema/payloads; execute bounded probes; normalize with `common/result_parser.py`.
- **Output format (DB):** finding record with severity, CVSS (where applicable), endpoint/method/parameter, payload/request sample, evidence (redacted request/response), remediation, OWASP API category, confidence, fingerprint — persisted via `findings/service.py` with evidence/assets.
- **Security rules:** authorized identities only; no mass data exfiltration; no destructive writes unless explicitly allowed by profile; redact tokens/secrets; enforce tight rate/request caps.

### `endpoint_testing.py`
- **Input:** OpenAPI spec or endpoint inventory, example values, parameter schemas/types, auth headers.
- **Process:** Enumerate operations; generate safe-boundary fuzz values (type mismatch, boundary, missing/extra fields) from schema; send requests under rate limits; observe status codes, validation errors, schema drift, and error leakage. Flag endpoints lacking expected validation.
- **Output:** Findings for weak validation/error leakage/unexpected method behavior and asset records for discovered operations. Displayed by `frontend/src/features/api-vapt/EndpointDiscovery.tsx` / `frontend/src/features/api-vapt/APIFuzzing.tsx`.
- **Validations / security rules:** Schema-driven bounded fuzzing only (no infinite fuzz loops); skip destructive operations unless explicitly opted in; respect exclusions.

### `authentication.py`
- **Input:** Protected/public endpoint map, API keys/JWT/OAuth tokens (valid/invalid/missing), expected auth matrix.
- **Process:** Compare responses with valid vs missing vs invalid credentials; detect endpoints accepting unauthenticated access; check token transport (header vs query), leakage in URLs/loggable locations, and weak challenge behavior.
- **Output:** Authn findings (missing auth, weak token handling) with request/response evidence. Displayed by `frontend/src/features/api-vapt/` (auth-related panels) and Findings view.
- **Validations / security rules:** Use only issued test tokens; never brute-force credentials; redact token values in evidence.

### `authorization.py`
- **Input:** Role matrix (admin/user/unauth), endpoint-function mapping, field-level sensitivity hints.
- **Process:** Test function-level authorization by calling privileged actions with low-priv tokens; test object-level access patterns in coordination with BOLA checks; inspect responses for excessive data exposure (sensitive fields returned beyond role need).
- **Output:** Authz findings (BFLA/privilege escalation/excessive data exposure) mapped to OWASP API categories. Displayed by `frontend/src/features/api-vapt/BOLA_IDOR.tsx` and Findings.
- **Validations / security rules:** Only authorized test roles; minimal sampling; no modification of real user data.

### `bola.py` (BOLA/IDOR)
- **Input:** Two authorized test accounts (A/B), object identifiers (IDs/UUIDs/slugs), target endpoints, allowed HTTP verbs.
- **Process:** Baseline: A accesses own object. Test: B attempts A's object ID across GET/PUT/PATCH/DELETE (as safely permitted). Detect unauthorized access by status/body/field comparison. Also test verb tampering and ID location variants (path/query/body).
- **Output:** BOLA finding with side-by-side evidence (actor, object, verb, response delta), severity by data/action sensitivity. Displayed by `frontend/src/features/api-vapt/BOLA_IDOR.tsx`.
- **Validations / security rules:** Mandatory two-account authorized setup; never enumerate beyond small, controlled ID set; avoid destructive verbs unless profile allows and target is disposable.

### `jwt.py`
- **Input:** JWT token samples (authorized test tokens), JWKS/issuer config if available, endpoints accepting JWT.
- **Process:** Analyze token header/payload claims; test `alg=none` acceptance; evaluate RS256→HS256 confusion risk when key material/verification behavior indicates; check weak HMAC secret susceptibility only via safe offline/controlled checks where applicable; validate enforcement of `exp`, `nbf`, `iss`, `aud`.
- **Output:** JWT findings with claim/header evidence (token redacted) and remediation (strict alg allowlist, key separation, claim validation). Displayed by `frontend/src/features/api-vapt/JWTAnalysis.tsx`.
- **Validations / security rules:** Never log full live tokens; do not forge tokens for third-party systems; tests run only against authorized target validation behavior.

### `rate_limit.py`
- **Input:** Target endpoint(s), safe request budget, expected threshold/profile.
- **Process:** Send controlled burst/steady sequences within authorized limits; observe 429 responses, `Retry-After`, `X-RateLimit-*` headers, and lockout/throttle consistency across tokens/IPs as allowed.
- **Output:** Rate-limit finding (missing/weak/inconsistent) with timing and header evidence. Displayed by `frontend/src/features/api-vapt/RateLimitTesting.tsx`.
- **Validations / security rules:** Hard ceiling below disruptive volume; coordinate with `policies/rate_limits.py`; abort on service degradation (safety circuit breaker).

### `owasp_api_top10.py`
- **Input:** Normalized findings/observations from other API scanners, endpoint inventory, auth context.
- **Process:** Map each finding to OWASP API Security Top 10 (API1: Broken Object Level Authorization, API2: Broken Authentication, API3: Broken Object Property Level Authorization, API4: Unrestricted Resource Consumption, API5: Broken Function Level Authorization, API6: Unrestricted Access to Sensitive Business Flows, API7: SSRF, API8: Security Misconfiguration, API9: Improper Inventory Management, API10: Unsafe Consumption of APIs). Deduplicate overlapping findings and produce category coverage summary.
- **Output:** Tagged findings and category summary records used by reports/dashboards. Displayed by `frontend/src/features/api-vapt/` overview and `frontend/src/features/reports/*` / `frontend/src/features/findings/*`.
- **Validations / security rules:** Mapping must not inflate severity without evidence; preserves original evidence/fingerprint; read-only aggregation over stored/parsed results.

---

## 4. HOW IT CONNECTS
- **Depends on (common):** `scanners/common/base_scanner.py`, `job_manager.py`, `result_parser.py`, `safety_checks.py`.
- **Policies (mandatory):** `policies/scope_validator.py`, `exclusion_checker.py`, `authorization.py`, `rate_limits.py`, `redirect_validator.py`, `target_resolver.py`.
- **Inputs/resources:** `payloads/api/*` (where defined), OpenAPI specs/artifacts stored by project, `config/*`, `integrations/*` (HTTP clients/OOB where used).
- **Orchestration:** `backend/app/api/routes/*` (API VAPT endpoints), `jobs/*`, `backend/app/jobs/*`.
- **Persistence/consumers:** `assets/inventory.py` (API endpoints), `findings/service.py`, `evidence/storage.py`, `coverage/*`, `audit/*`, `reports/*`.
- **Frontend mapping:**
  - `endpoint_testing.py` → `frontend/src/features/api-vapt/EndpointTesting.tsx` and `ApiDocumentation.tsx`
  - `authentication.py` → `frontend/src/features/api-vapt/AuthenticationTesting.tsx`
  - `authorization.py` → `frontend/src/features/api-vapt/AuthorizationTesting.tsx`
  - `bola.py` → `frontend/src/features/api-vapt/BOLA_IDOR.tsx`
  - `jwt.py` → `frontend/src/features/api-vapt/JWTAnalysis.tsx`
  - `rate_limit.py` → `frontend/src/features/api-vapt/RateLimitTesting.tsx`
  - `owasp_api_top10.py` → `frontend/src/features/api-vapt/` overview + findings/reports

**Required statement (explicit):** `scanners/api/bola.py` must call `policies/scope_validator.py` before sending any request to target, then `policies/exclusion_checker.py`, `policies/authorization.py`, `policies/rate_limits.py`, and `scanners/common/safety_checks.py`; results are persisted through `findings/service.py` and displayed by `frontend/src/features/api-vapt/BOLA_IDOR.tsx`. The same preflight and persistence pattern applies to every API scanner in this folder.

---

## 5. EXAMPLE FLOW (BOLA/IDOR)
1. **User action:** User configures two authorized test accounts and launches BOLA testing from the API VAPT UI.
2. **Route → job:** API route validates input, creates a job (`jobs/*`), and enqueues a Celery task (`backend/app/jobs/*`).
3. **Worker start:** `common/job_manager.py` starts `api/bola.py` (extends `common/base_scanner.py`).
4. **Preflight:** `scope_validator.py` → `exclusion_checker.py` → `authorization.py` → `rate_limits.py` → `common/safety_checks.py` confirm the API target and accounts are authorized and in scope.
5. **Controlled test:** Scanner fetches object as Account A (baseline), then replays object ID as Account B across allowed verbs, comparing responses.
6. **Normalize/map:** `common/result_parser.py` normalizes evidence; `owasp_api_top10.py` maps to API1 (BOLA) as appropriate; severity/CVSS assigned.
7. **Persist:** Finding and redacted evidence saved via `findings/service.py` / `evidence/storage.py`; coverage updated.
8. **Audit + UI:** `audit/*` logs the run; progress/finding appears in `frontend/src/features/api-vapt/BOLA_IDOR.tsx` and the global findings dashboard.