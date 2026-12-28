# Web Scanners (`backend/app/scanners/web/`)

## 1. PURPOSE
This folder contains web application vulnerability scanners for BugHunter Pro. Each module targets a specific web risk class (XSS, SQLi, CSRF, SSRF, IDOR, auth/session weaknesses, security headers, and misconfiguration) and produces evidence-backed findings.

These scanners perform **authorized, controlled VAPT only**. They must never run against out-of-scope targets, must respect exclusions and rate limits, and must use non-destructive verification by default. The goal is reliable detection with reproducible proof, not disruption.

---

## 2. WHAT GOES HERE
| File | What it will contain |
|---|---|
| `README.md` | This documentation for web scanner modules, safety gates, and result mapping. |
| `xss.py` | Cross-Site Scripting scanner: reflected, stored (where safe workflow exists), and DOM-based detection with context-aware payload selection and response/DOM context analysis. |
| `sqli.py` | SQL Injection scanner: error-based, boolean-blind, time-blind, and UNION-based techniques with response diffing and timing statistics. |
| `csrf.py` | CSRF scanner: anti-CSRF token presence/entropy/binding checks, SameSite evaluation, Origin/Referer enforcement, and safe state-changing request replay tests. |
| `ssrf.py` | SSRF scanner: controlled internal-address/metadata probes and out-of-band (OOB) callback correlation, including redirect-bypass variants, with strict target-safety guards. |
| `idor.py` | IDOR / access-control scanner: object ID/parameter swapping across two authorized test accounts to detect horizontal/vertical privilege escalation. |
| `authentication.py` | Authentication weakness checks: weak password policy signals, lockout/rate-limit behavior, credential-stuffing resilience indicators, MFA/login flow gaps (non-destructive). |
| `session.py` | Session management checks: cookie flags (Secure/HttpOnly/SameSite), session fixation, expiration/timeout, rotation on login, and logout invalidation. |
| `headers.py` | Security header analysis: CSP, HSTS, X-Content-Type-Options, X-Frame-Options, Referrer-Policy, Permissions-Policy, and related misconfigurations. |
| `configuration.py` | Web configuration checks: debug modes, directory listing, verbose errors/stack traces, default credentials indicators, unsafe HTTP methods, and CORS misconfiguration. |

---

## 3. CONCEPT/LOGIC

### Common contract for ALL web scanners
- **Required input:** `project_id`, target base URL/endpoint, HTTP method/params/body context, auth/session material (if needed), scan profile, and scope context snapshot.
- **Pre-run checks (mandatory, before any request/payload):** `policies/scope_validator.py` → `policies/exclusion_checker.py` → `policies/authorization.py` → `policies/rate_limits.py` → `scanners/common/safety_checks.py`. Redirects are validated via `policies/redirect_validator.py`; targets resolved via `policies/target_resolver.py`.
- **Process pattern:** extend `common/base_scanner.py`; load payloads/templates; send controlled probes through a rate-limited client; analyze responses; normalize via `common/result_parser.py`; persist via services.
- **Output format (DB):** finding record with `title`, `category`, `severity`, `cvss_score/vector` (when applicable), `affected_asset/endpoint`, `parameter`, `payload`, `evidence` (request/response excerpt, screenshot/DOM proof ref), `impact`, `remediation`, `confidence`, `fingerprint` — written through `findings/service.py` (plus `evidence/storage.py` / `assets/inventory.py`).
- **Security rules:** no out-of-scope requests; no destructive payloads by default; redact credentials/tokens in logs; honor max requests/time; stop on safety-check failure.

### `xss.py`
- **Input:** In-scope URL(s), injectable parameters (query/body/path/fragment), page context, payload set from `payloads/web/xss_payloads.json`.
- **Process:** Baseline response capture; inject context-aware payloads (HTML text, attribute, JS string, URL, DOM sink contexts). Detect reflection/execution markers, DOM sink/source patterns, encoding behavior, and stored reflection on safe revisit. Confirm context breakouts with minimal proof payloads.
- **Output:** XSS finding (reflected/stored/DOM) with payload, context, and evidence snippet; severity by impact/context. Displayed by `frontend/src/features/web-vapt/XSSAnalysis.tsx`.
- **Validations / security rules:** Use non-weaponized proof payloads; avoid persistent defacement; mark stored-XSS only with verified re-render evidence; enforce rate limits.

### `sqli.py`
- **Input:** Endpoint + parameters, DB-error signatures, timing baseline, payloads from `payloads/web/sqli_payloads.json`.
- **Process:** Error-based probes (look for SQL/driver errors); boolean-blind (true/false diff on content/length/status); time-blind (statistically significant delay vs baseline, low iteration count); UNION-based column/count probing where safe. Correlate multiple signals before confirming.
- **Output:** SQLi finding with technique type, payload, response/timing evidence, confidence. Displayed by `frontend/src/features/web-vapt/SQLInjectionAnalysis.tsx`.
- **Validations / security rules:** No destructive queries (`DROP/UPDATE/DELETE`); strict cap on time-delay probes to avoid DoS; require corroborating evidence for blind findings; stop on instability.

### `csrf.py`
- **Input:** Authenticated session context (authorized test account), state-changing endpoints (POST/PUT/PATCH/DELETE), forms/API actions.
- **Process:** Check for anti-CSRF token presence, unpredictability/binding to session; evaluate cookie SameSite; test Origin/Referer enforcement; attempt safe replay without/with altered token and cross-origin simulation logic.
- **Output:** CSRF finding with missing/weak control details and proof of accepted forged request (safe action only). Displayed by `frontend/src/features/web-vapt/CSRFAnalysis.tsx`.
- **Validations / security rules:** Only test state-changing actions explicitly allowed by profile; never perform harmful business actions; use disposable/test data where possible.

### `ssrf.py`
- **Input:** Parameters/headers/URL-fetch features, allowlisted OOB callback endpoint (if configured), internal/metadata target canary list.
- **Process:** Inject URL payloads pointing to OOB collaborator and controlled canaries; test redirect bypasses (302 chains), alternate schemes/encodings; confirm via OOB hit or deterministic response behavior. For cloud metadata probes use benign, read-only markers only when explicitly authorized.
- **Output:** SSRF finding with payload, interaction evidence (OOB id/timestamp) or response proof. Displayed by `frontend/src/features/web-vapt/SSRFAnalysis.tsx`.
- **Validations / security rules:** Block scanning of real internal ranges unless explicitly in-scope/authorized; never exfiltrate sensitive metadata; use dedicated OOB infrastructure; strict redirect validation.

### `idor.py`
- **Input:** Two authorized test identities (low-priv/user A, user B / higher-priv), object IDs/endpoints, role map.
- **Process:** Capture baseline authorized response for user A; replay same object reference as user B (horizontal) and/or lower-priv to higher-priv resource (vertical) across relevant HTTP verbs. Compare status/body/fields for unauthorized access.
- **Output:** IDOR/BOLA-style web finding with compared evidence (A vs B), affected object/endpoint, severity by data sensitivity. Displayed by `frontend/src/features/web-vapt/IDORAnalysis.tsx`.
- **Validations / security rules:** Requires two explicitly provisioned authorized accounts; no access attempts outside test project data; avoid mass enumeration—sample minimally.

### `authentication.py`
- **Input:** Login endpoints, credential policy context, authorized test account, rate/lockout thresholds.
- **Process:** Evaluate password policy signals, login error uniformity (user enumeration hints), lockout/rate-limiting behavior with bounded attempts, session issuance on login, MFA presence indicators. Credential-stuffing simulation is **guarded** (very low volume, synthetic/authorized only) to observe defenses, not to abuse.
- **Output:** Auth weakness findings (weak lockout, enumeration, weak policy) with evidence. Displayed by `frontend/src/features/web-vapt/AuthenticationTesting.tsx`.
- **Validations / security rules:** Hard cap on login attempts; never perform real credential stuffing; no account takeover actions; coordinate with `rate_limits.py`.

### `session.py`
- **Input:** Authenticated session cookies/tokens, login/logout flows, timeout settings.
- **Process:** Inspect Set-Cookie flags (Secure, HttpOnly, SameSite, Path/Domain); test session fixation (pre/post-login token change), expiration/idle timeout behavior, logout invalidation, and token reuse after logout.
- **Output:** Session management findings with cookie/header evidence and reproduction steps. Displayed by `frontend/src/features/web-vapt/SessionTesting.tsx` and summarized in `WebVaptDashboard.tsx`.
- **Validations / security rules:** Use only authorized test sessions; do not hijack real user sessions; minimize token exposure in evidence.

### `headers.py`
- **Input:** Target URLs (HTTP/HTTPS), response headers.
- **Process:** Fetch responses and evaluate CSP, HSTS (max-age/includeSubDomains/preload), X-Content-Type-Options, X-Frame-Options/frame-ancestors, Referrer-Policy, Permissions-Policy, COOP/COEP where relevant. Flag missing/misconfigured directives.
- **Output:** Header misconfiguration findings (usually Low/Medium/Info by risk) with observed header values. Displayed by `frontend/src/features/web-vapt/SecurityHeaders.tsx`.
- **Validations / security rules:** Read-only checks; no intrusive behavior.

### `configuration.py`
- **Input:** Target URLs, common sensitive paths (from safe built-in list), CORS probe origins.
- **Process:** Detect debug/error leakage, directory listing, default pages/credentials indicators, verbose stack traces, unsafe methods (OPTIONS/TRACE) where safe, and CORS misconfig (reflected Origin + credentials, null origin). Use minimal, non-destructive probes.
- **Output:** Misconfiguration findings with evidence and remediation. Displayed by `frontend/src/features/web-vapt/` configuration-related views (and Findings).
- **Validations / security rules:** No brute-force of credentials; no exploitation of debug interfaces; respect exclusions and rate limits.

---

## 4. HOW IT CONNECTS
- **Depends on (common):** `scanners/common/base_scanner.py`, `job_manager.py`, `result_parser.py`, `safety_checks.py`.
- **Policies (mandatory):** `policies/scope_validator.py`, `exclusion_checker.py`, `authorization.py`, `rate_limits.py`, `redirect_validator.py`, `target_resolver.py`. **Every scanner must pass these before sending any request.**
- **Payloads:** `payloads/web/xss_payloads.json`, `payloads/web/sqli_payloads.json` (and related web payload lists) loaded at runtime.
- **Jobs/orchestration:** `backend/app/jobs/*`, `backend/app/api/routes/web_vapt.py` (web scan endpoints).
- **Persistence:** `findings/service.py` (primary), `evidence/storage.py` (request/response/proof), `assets/inventory.py` (endpoints), `coverage/*` (tested parameters/endpoints), `audit/*` (actions).
- **Frontend mapping:**
  - `xss.py` → `frontend/src/features/web-vapt/XSSAnalysis.tsx`
  - `sqli.py` → `frontend/src/features/web-vapt/SQLInjectionAnalysis.tsx`
  - `csrf.py` → `frontend/src/features/web-vapt/CSRFAnalysis.tsx`
  - `ssrf.py` → `frontend/src/features/web-vapt/SSRFAnalysis.tsx`
  - `idor.py` → `frontend/src/features/web-vapt/IDORAnalysis.tsx`
  - `authentication.py` → `frontend/src/features/web-vapt/AuthenticationTesting.tsx`
  - `session.py` → `frontend/src/features/web-vapt/SessionTesting.tsx`
  - `configuration.py` → `frontend/src/features/web-vapt/ConfigurationReview.tsx`
  - `headers.py` → `frontend/src/features/web-vapt/SecurityHeaders.tsx`
  - Cross-module findings and evidence → `frontend/src/features/findings/*` and `frontend/src/features/evidence/*`

**Required statement (explicit):** `scanners/web/xss.py` must call `policies/scope_validator.py` before sending any request to target, then `policies/exclusion_checker.py`, `policies/authorization.py`, `policies/rate_limits.py`, and `scanners/common/safety_checks.py`; results are persisted through `findings/service.py` and displayed by `frontend/src/features/web-vapt/XSSAnalysis.tsx`. The same preflight and persistence pattern applies to every other web scanner in this folder.

---

## 5. EXAMPLE FLOW (XSS scan)
1. **User action:** User selects a target and starts an XSS scan in the Web VAPT UI.
2. **Route → job:** `api/routes/*` creates a scan job and enqueues a Celery task (`jobs/*`, `backend/app/jobs/*`).
3. **Worker start:** `common/job_manager.py` instantiates `web/xss.py` (extends `common/base_scanner.py`) and marks job running.
4. **Preflight policy checks:** `xss.py` resolves target and runs `policies/scope_validator.py` → `policies/exclusion_checker.py` → `policies/authorization.py` → `policies/rate_limits.py` → `scanners/common/safety_checks.py`. Failure aborts safely with audit log.
5. **Payload injection & analysis:** Scanner loads `payloads/web/xss_payloads.json`, injects context-aware payloads at bounded rate, analyzes reflections/DOM context, and captures minimal proof.
6. **Normalize/dedupe/severity:** `common/result_parser.py` builds a normalized finding (severity/CVSS/confidence/fingerprint).
7. **Persist:** `findings/service.py` saves the finding; `evidence/storage.py` stores request/response proof; `coverage/*` marks parameter tested.
8. **Audit + UI update:** `audit/*` records the scan; job progress is pushed via WebSocket; `frontend/src/features/web-vapt/XSSAnalysis.tsx` displays the finding.

---

## 6. Advanced OWASP & Full Bug-Class Coverage Reference

The authoritative Web VAPT engine design lives in **`docs/WEB_VAPT_ENGINE.md`**: complete OWASP Top 10:2025 (A01–A10) and Top 10:2021 (A01–A10) mappings, the full bug-class-to-detector matrix (families A–N), step-by-step detection methodology (preflight → baseline → dry-run → safe probe → oracle → corroboration → minimal proof → classification → coverage/audit), false-positive filtering, and acceptance gates. The master taxonomy is `docs/WEB_VULNERABILITY_CATALOGUE.md`; build order is `docs/STEP_BY_STEP_BUILD_GUIDE.md` Step 6B; coverage states are `docs/COVERAGE_MATRIX.md`.