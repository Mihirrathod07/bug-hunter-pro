# API VAPT

## 1. PURPOSE

This feature folder is the UI control and reporting surface for **API Vulnerability Assessment & Penetration Testing** within BugHunter Pro. It turns an authorized, in-scope API surface (endpoints, parameters, auth schemes, schemas) into structured security tests covering authentication, authorization, object-level access control, JWT handling, throttling, and the **OWASP API Security Top 10 (2023)**.

BugHunter Pro treats the browser as an untrusted client: these components never issue test traffic directly to target systems and never decide whether a host is authorized. All test execution is dispatched through `frontend/src/services/api.ts` to FastAPI, where `policies/` enforces scope, exclusions, authorization proof, and rate limits before any scanner or workbench request leaves the backend. Findings produced here flow into `features/findings`, evidence into `features/evidence`, and progress into `features/coverage`.

## 2. WHAT GOES HERE

- `README.md` — This architecture and implementation guide for the API VAPT feature.
- `ApiVaptDashboard.tsx` — Top-level API assessment overview: selected program/project, target API base URLs, active scan jobs, test-suite completion counters, OWASP API Top 10 risk distribution, latest findings, and quick-launch controls for each test category.
- `ApiDocumentation.tsx` — Inventory and viewer for imported OpenAPI/Swagger, GraphQL SDL, and discovered endpoint specifications: base paths, methods, parameters, request/response schemas, auth schemes, and per-endpoint scope badges.
- `EndpointTesting.tsx` — Interactive test matrix for in-scope endpoints: method/parameter fuzzing selections, schema-conformance checks, HTTP verb tampering, status-code/response-diff tables, and "send to workbench / create finding" actions.
- `AuthenticationTesting.tsx` — Auth weakness test views: missing authentication, credential stuffing policy limits, token expiry/revocation, logout invalidation, session fixation, and login/brute-force throttling results.
- `AuthorizationTesting.tsx` — Function-level authorization matrix (role A vs role B vs anonymous vs admin) showing allowed/denied calls, privilege escalation attempts, and vertical/horizontal access-control gaps.
- `BOLA_IDOR.tsx` — Broken Object Level Authorization / IDOR test workspace: object-ID sets collected from one identity, cross-identity replay results, comparison table of expected vs actual responses, and confidence/confirmation workflow.
- `RateLimitTesting.tsx` — Throttling and anti-automation test view: per-endpoint/per-token threshold probes, burst-size configuration bounded by backend limits, status-code timelines, `429` responses, `Retry-After` / `X-RateLimit-*` header charts, and bypass observations.
- `JWTAnalysis.tsx` — JWT inspection and attack-result view: decoded header/payload/signature metadata, algorithm and claim checks (`alg=none`, `RS256`→`HS256` confusion, `exp`/`nbf`/`iat`, `kid`, `jku`), and remediation guidance.
- `OWASPApiTop10.tsx` — Coverage and findings map for `API1:2023` through `API10:2023`, linking each category to executed test cases, detected findings, and untested endpoints.

## 3. CONCEPT/LOGIC

**Cross-cutting rules for every component in this folder:**
- **Input:** authenticated user session, `workspace_id`, `program_id`, `project_id`, selected in-scope API asset, authorization proof (`authorization_status`, signed scope/engagement reference), and test configuration.
  - **Process:** UI collects parameters, validates them for display only, and submits a job/request to `frontend/src/services/api.ts`. The backend re-validates everything; the UI renders returned job status via polling or `websocket.service.ts`.
  - **Output:** job records, test-case results, response artifacts, findings, coverage updates, and audit events.
  - **Validations / security rules:** the UI **never bypasses backend scope checks**. Every active request requires authorization proof (`policies/authorization.py`), target membership in allowed scope (`policies/scope_validator.py`), exclusion check (`policies/exclusion_checker.py`), redirect safety (`policies/redirect_validator.py`), and a token-bucket budget (`policies/rate_limits.py`). Mutating actions (start/cancel scan, create finding, export) are written to `backend/app/audit/logger.py`.

**Component-specific logic:**

- `ApiVaptDashboard.tsx` — **Input:** aggregated API scan and finding summaries.
  - **Process:** joins scan-job states (`QUEUED`/`RUNNING`/`COMPLETED`/`FAILED`) with OWASP category counts and scope health from `features/scope`.
  - **Output:** status cards, risk distribution charts, and launch links.
  - **Validations:** hides or disables launch controls when authorization is expired or no in-scope API asset exists; never caches target credentials locally.
- `ApiDocumentation.tsx` — **Input:** uploaded OpenAPI/GraphQL specs plus recon-discovered endpoints from `backend/app/scanners/recon/endpoint_discovery.py`.
  - **Process:** normalizes paths, methods, parameter types, and auth requirements; marks each endpoint as `IN_SCOPE`, `EXCLUDED`, or `UNVERIFIED`.
  - **Output:** searchable endpoint catalog used as input by all other API test views.
  - **Validations:** excluded endpoints cannot be selected for active testing; spec files containing embedded secrets are flagged for redaction before storage.
- `EndpointTesting.tsx` — **Input:** endpoint catalog row, selected HTTP methods/parameters, and safe payload profiles from `payloads/api/`.
  - **Process:** submits a scoped test job to `backend/app/scanners/api/endpoint_testing.py`, which varies parameters and compares status codes, bodies, timing, and headers against a baseline.
  - **Output:** anomaly table with response diffs and candidate findings.
  - **Validations:** maximum request count and concurrency are enforced server-side; destructive methods (`DELETE`, `PATCH`, `PUT`) require explicit written engagement permission and never run against exclusion patterns.
- `AuthenticationTesting.tsx` — **Input:** login/token endpoints and auth configuration.
  - **Process:** orchestrates `backend/app/scanners/api/authentication.py` checks for unauthenticated access, invalid/expired token handling, logout revocation, and brute-force protections.
  - **Output:** per-check pass/fail matrix and `findings/service.py` records.
  - **Validations:** credential lists are supplied only through the backend vault; no real customer passwords are accepted in the browser; rate-limit caps prevent account lockout or denial of service.
- `AuthorizationTesting.tsx` — **Input:** two or more test identities (e.g., `user_a`, `user_b`, `admin`) and an endpoint/role map.
  - **Process:** replays identical calls with each identity and builds an expected-access matrix (anonymous, low-privilege, peer, admin).
  - **Output:** role × endpoint grid highlighting unexpected `200/201` on privileged operations.
  - **Validations:** test identities must be officially provisioned for the engagement; `policies/authorization.py` verifies role and scope before each replay.
- `BOLA_IDOR.tsx` — **Input:** resource paths with object identifiers (e.g., `/api/v1/orders/{id}`, `/users/{uid}/documents`) captured under identity A, plus identity B's credentials/token.
  - **Process:** `backend/app/scanners/api/bola.py` enumerates A's object IDs, then sends cross-identity requests substituting B's auth for A's object IDs and compares against A's baseline response and B's own authorized objects. A **positive BOLA signal** is a `2xx` response whose body/ETag matches A's resource (or reveals fields belonging to A) while B should receive `403`/`404`; horizontal vs vertical escalation and predictable/sequential vs UUID identifiers are classified separately.
  - **Output:** per-object comparison table (owner ID, requested ID, status, body similarity %, confidence), reproducible request trace, and a draft finding with CVSS/CWE-639/CWE-285 references.
  - **Validations:** only in-scope object collections may be probed; object count and request rate are capped; responses containing PII are passed through `backend/app/evidence/redaction.py` before being displayed or attached; false positives (shared public objects) are marked for triage rather than auto-accepted.
- `RateLimitTesting.tsx` — **Input:** target endpoint, auth context, probe burst size, and interval.
  - **Process:** `backend/app/scanners/api/rate_limit.py` sends controlled escalating bursts and records status codes, latency, and `429`/`Retry-After`/`X-RateLimit-Limit|Remaining|Reset` headers.
  - **Output:** threshold visualization (requests sent vs first `429`, recovery time, per-IP/per-token/per-endpoint differences) and evidence of missing or bypassable limits.
  - **Validations:** probe size never exceeds the backend's configured ceiling in `config/api-vapt.json` and `policies/rate_limits.py`; the engine stops immediately on `429` or error spikes to avoid impacting production availability.
- `JWTAnalysis.tsx` — **Input:** captured JWT strings from authorized traffic (no secret cracking against third-party systems).
  - **Process:** `backend/app/scanners/api/jwt.py` base64url-decodes header/payload **for inspection only**, checks `alg=none`, `RS256`→`HS256` algorithm confusion, weak/signing-key reuse, `exp`/`nbf`/`iat` validity and clock skew, missing `iss`/`aud`, `kid` injection, and `jku`/`x5u` remote-key risks; displays redacted token previews.
  - **Output:** per-check findings with severity and remediation.
  - **Validations:** tokens and PII claims are masked in storage and UI; signature verification/attack attempts run only in the backend policy preflight; never trusts client-side decoded claims for auth decisions.
- `OWASPApiTop10.tsx` — **Input:** test-case results from all `scanners/api/*` modules mapped to `API1:2023` (BOLA) through `API10:2023` (Improper Assets Management).
  - **Process:** aggregates covered vs uncovered checks per category and links confirmed findings.
  - **Output:** Top 10 heatmap, coverage percentage, and gap list feeding `features/coverage`.
  - **Validations:** categories are computed from backend results only; manual status overrides are audit-logged.

## 4. HOW IT CONNECTS

- `features/api-vapt/ApiVaptDashboard.tsx` → `services/api.ts` → `backend/app/api/routes/api_vapt.py` → `backend/app/jobs/queue.py` (Celery/Redis) → `backend/app/jobs/worker.py` → `backend/app/scanners/common/safety_checks.py`; status via `services/websocket.service.ts` and `backend/app/jobs/job_status.py`.
- `features/api-vapt/ApiDocumentation.tsx` → `backend/app/api/routes/api_vapt.py` → `backend/app/api/routes/recon.py` → `backend/app/scanners/recon/endpoint_discovery.py` and `backend/app/assets/inventory.py`; scope badges from `backend/app/api/routes/scope.py` → `policies/scope_validator.py`.
- `features/api-vapt/EndpointTesting.tsx` → `backend/app/api/routes/api_vapt.py` → `policies/authorization.py` + `policies/scope_validator.py` + `policies/exclusion_checker.py` + `policies/rate_limits.py` → `backend/app/scanners/api/endpoint_testing.py` → `backend/app/findings/service.py`.
- `features/api-vapt/AuthenticationTesting.tsx` → `backend/app/api/routes/api_vapt.py` → `policies/*` → `backend/app/scanners/api/authentication.py` → `backend/app/audit/logger.py`.
- `features/api-vapt/AuthorizationTesting.tsx` → `backend/app/api/routes/api_vapt.py` → `policies/authorization.py` + `policies/rate_limits.py` → `backend/app/scanners/api/authorization.py` → `backend/app/findings/service.py`.
- `features/api-vapt/BOLA_IDOR.tsx` → `services/api.ts` → `backend/app/api/routes/api_vapt.py` → `policies/scope_validator.py` + `policies/exclusion_checker.py` + `policies/rate_limits.py` → `backend/app/scanners/api/bola.py` → `backend/app/evidence/redaction.py` → `backend/app/findings/service.py` → `backend/app/audit/logger.py`.
- `features/api-vapt/RateLimitTesting.tsx` → `backend/app/api/routes/api_vapt.py` → `policies/rate_limits.py` + `backend/app/scanners/api/rate_limit.py` → `config/api-vapt.json` → `backend/app/findings/service.py`.
- `features/api-vapt/JWTAnalysis.tsx` → `backend/app/api/routes/api_vapt.py` → `policies/*` → `backend/app/scanners/api/jwt.py` → `payloads/api/jwt_payloads.json` → `backend/app/evidence/redaction.py` → `backend/app/findings/service.py`.
- `features/api-vapt/OWASPApiTop10.tsx` → `backend/app/api/routes/api_vapt.py` → `backend/app/scanners/api/owasp_api_top10.py` → `backend/app/coverage/coverage_matrix.py` + `backend/app/coverage/gap_analysis.py` → `frontend/src/features/coverage`.
- Confirmed findings and attachments continue to `features/findings` / `features/findings/services/findingPdf.service.ts` and `features/evidence`; every state change is recorded in `backend/app/audit/events.py` → `backend/app/audit/logger.py`.

## 5. EXAMPLE FLOW

1. Researcher opens `ApiVaptDashboard.tsx` for an authorized project; `api_vapt.py` returns scope status and test-suite counts.
2. `ApiDocumentation.tsx` loads in-scope endpoints from `endpoint_discovery.py`; excluded hosts are filtered by `scope_validator.py`.
3. Researcher launches BOLA testing in `BOLA_IDOR.tsx`, supplying identity A/B tokens stored server-side and object-ID patterns; UI posts a job request to `api_vapt.py`.
4. Backend runs `authorization.py` (proof + engagement status), `scope_validator.py`, `exclusion_checker.py`, and `rate_limits.py`; the job is queued via `jobs/queue.py`.
5. Celery worker executes `scanners/api/bola.py`, compares A-vs-B object responses, masks secrets/PII via `evidence/redaction.py`, and submits candidate findings to `findings/service.py`.
6. UI polls/streams progress (`websocket.service.ts`) and renders the object comparison table with confidence scores.
7. Researcher confirms the finding in `features/findings/FindingValidation.tsx`; `audit/logger.py` records the scan, confirmation, and state transition.
8. `OWASPApiTop10.tsx` and `features/coverage` update `API1:2023` coverage; evidence is available for redacted export in `features/reports`.
