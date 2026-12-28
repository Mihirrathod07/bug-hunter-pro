# Advanced Web VAPT Engine — OWASP Top 10 & Complete Bug-Class Detection Design

> **Scope:** Phase 1 (deepest) of AutoVAPT Professional / BugHunter Pro. This document specifies *how* the Web VAPT engine finds vulnerabilities — exact OWASP Top 10 (2025 and 2021) mapping, complete bug-class detector matrix, safe detection methodology, correlation/false-positive control, evidence, severity, and coverage. Implementation order is in `docs/STEP_BY_STEP_BUILD_GUIDE.md` Step 6B; the master bug taxonomy is `docs/WEB_VULNERABILITY_CATALOGUE.md` (families A–N); safety budgets are `docs/SAFE_EXECUTION_BUDGETS.md`.
>
> **Honest limitation:** This is a coverage plan and detection architecture, **not a guarantee** that every vulnerability is automatically discoverable or bounty-eligible. Automated results start as `potential_observation` / `needs_manual_verification` and require human validation and program-policy review (`docs/RESULT_CLASSIFICATION.md`, `docs/decisions/ADR-003-reportability-guardrail.md`).

---

## 1. Detection Engine Architecture

```text
In-Scope Asset / Endpoint / Parameter / Identity Context
                │
                ▼
   [0] Control Plane (MANDATORY, every outbound request)
       target_resolver → scope_validator → exclusion_checker → authorization
       → rate_limits → redirect_validator (every hop + IP pin) → safety_checks
                │ ALLOW (logged with policy_snapshot_id)   │ DENY → 0 traffic + audit
                ▼
   [1] Passive Intelligence (no intrusive probes)
       headers/config/CSP/CORS/cookies/TLS, JS & source maps, HTML/forms,
       response fingerprints, OpenAPI/GraphQL/Postman, parameter & sink inventory
                │
                ▼
   [2] Safe Active Probes (bounded, profile-gated, dry-run preview)
       context-aware payload sets (versioned) + differential/statistical oracles
                │
                ▼
   [3] Identity & Workflow Comparison (Playwright + authorized test accounts)
       anonymous / low-priv / high-priv / tenant A vs B / object ownership matrix
                │
                ▼
   [4] Signal Correlation & False-Positive Filtering
       baseline diff, multi-signal corroboration, reproducibility re-check,
       false-positive pattern library, fingerprint dedupe, root-cause grouping
                │
                ▼
   [5] Classification & Quality Gates
       v3 result classification, confidence (separate from severity),
       CVSS 4.0 vector/score/rationale + business impact, CWE/OWASP,
       policy reportability guidance (Likely eligible / Likely excluded / Unclear),
       redacted request/response + screenshot + hash, coverage state update
                │
                ▼
   [6] Findings / Evidence Vault / Coverage Matrix / Reports / Retests
```

### Core implementation contracts
- **Base class:** every detector extends `backend/app/scanners/common/base_scanner.py`, implements `test_id` (e.g. `WEB-A05-01`), `version`, `family`, `cwe`, `owasp_2021`, `owasp_2025`, `safe_method`, `prohibited_method`, `request_budget`, `side_effect_risk`, `evidence_requirements`, `manual_verification_steps`, `false_positive_patterns`, `limitations`.
- **Preflight chain:** no request leaves the worker without `policies/*` + `scanners/common/safety_checks.py` (`ADR-001`). Imported targets are never auto-replayed.
- **Normalization:** `scanners/common/result_parser.py` produces the standard observation → `findings/service.py`, `severity.py`, `validation.py`, `duplicate_detection.py`, `correlation.py`; evidence via `evidence/{redaction,storage,integrity}.py`; coverage via `coverage/tracker.py`.
- **Frontend presentation:** `frontend/src/features/web-vapt/*` (10 views) + `features/workbench/*` + `features/coverage/*`; all payload/response text rendered escaped as inert text, never `innerHTML`; stored-XSS proof never auto-executed in operator's browser.
- **Payload management:** versioned `payloads/web/*` (`xss_payloads.json`, `sqli_payloads.json`, plus categorized sets for injections, traversal, XXE, SSTI, CRLF, open redirect, CORS, upload, business logic) with `payload_set_version`, safety tier (`passive`, `low_impact`, `authenticated`, `manual_only`), and non-weaponized proof markers.

---

## 2. OWASP Top 10:2025 — Complete Mapping (Official A01–A10)

Source: https://owasp.org/Top10/2025/. Every 2025 risk is mapped to catalogue families, detector modules, methods, and coverage states.

| OWASP 2025 | Category | Catalogue Families | Detection Modules & Method | Safe Validation / Evidence | Coverage Status |
|---|---|---|---|---|---|
| **A01:2025** | Broken Access Control | D, K, G | `scanners/web/idor.py`, `scanners/api/{authorization,bola}.py`, `workbench/*`; actor × role × tenant × object ownership × action matrix, horizontal/vertical/BFLA, hidden routes, method/content-type bypass, mass assignment, workflow step skipping | Two+ explicitly authorized test identities and researcher-supplied test objects only; status/body/field diff with masked secrets; minimal sampling | `implemented` (core IDOR/BOLA), `manual_workflow` (complex state/business rules) |
| **A02:2025** | Security Misconfiguration | H, C, M | `headers.py`, `configuration.py`, `scanners/network/ssl_tls.py`; CSP/HSTS/X-Content-Type-Options/X-Frame-Options/Referrer-Policy/Permissions-Policy/COOP-COEP, CORS, debug/default pages, directory listing, unsafe methods, TLS, host-header trust, exposed management endpoints | Read-only header/config check + minimal safe probes; capture response headers, TLS metadata, config excerpts | `implemented` |
| **A03:2025** | Software Supply Chain Failures | J, H | `integrations/*` SBOM/CVE/dependency-version correlation, exposed manifests/lockfiles/build metadata/version banners, `scanners/web/configuration.py` | Passive fingerprinting + SBOM/SARIF import; version-based suspicion labeled with confidence, never auto-claimed exploitable | `implemented` (passive/import), `manual_workflow` (exploitability validation) |
| **A04:2025** | Cryptographic Failures | H, I, C | `headers.py` (HSTS), `scanners/network/ssl_tls.py` (ciphers/protocols/certs), `session.py` (cookie Secure/SameSite), passive inspection of tokens/JWT/crypto parameters (`scanners/api/jwt.py`), sensitive data in transit/storage observations | Passive/TLS metadata only; no decryption of real user data or private keys | `implemented` (TLS/headers/cookies), `manual_workflow` (crypto design review) |
| **A05:2025** | Injection | A, B, E, F | `sqli.py` (error/boolean/time/UNION), `xss.py` (reflected/stored/DOM/mutation), `payloads/web/*`; SSTI, NoSQL, LDAP, XPath, XXE, OS command indicators, CRLF/header injection, HPP, expression-language injection via controlled canary/probe workflows | Non-weaponized proof payloads, controlled canary fixtures, statistically corroborated blind oracles, no destructive SQL/commands, no external payload fetch | `implemented` (SQLi/XSS), `low_impact_validation` + `manual_workflow` (SSTI/XXE/CMDi/NoSQL/etc.) |
| **A06:2025** | Insecure Design | G, D, C | Business-logic & workflow test-case workspace (`workbench/*`, `coverage/*`), threat-model/rate-limit/quota/entitlement/state-transition reasoning, race-condition planning with controlled low-volume validation | Researcher-authored test cases with expected decisions; **no real transactions, no destructive writes**; controlled low-volume only | `manual_workflow` |
| **A07:2025** | Authentication Failures | C | `authentication.py`, `session.py`, `scanners/api/{authentication,jwt}.py`; login/logout, MFA enrollment/reset/downgrade, password reset, account recovery, session fixation/rotation/expiry, username enumeration where policy allows, JWT/OAuth/OIDC/SAML review | Bounded conservative attempts, hard login-attempt cap, no credential stuffing/password spraying, redact all secrets | `implemented` (flow/cookie/session checks), `manual_workflow` (OAuth/SAML/MFA logic) |
| **A08:2025** | Software or Data Integrity Failures | E, F, G, J | `configuration.py`, `workbench/*`; unsigned/weak webhook signatures, deserialization risk indicators, unsafe archive extraction (Zip Slip), CI/CD or update-channel exposure where authorized, mass assignment / trust-boundary review | Safe review only; controlled canary archives; no arbitrary code execution or persistence | `manual_workflow` + `low_impact_validation` |
| **A09:2025** | Security Logging and Alerting Failures | H, I | Passive observation of verbose errors/stack traces, debug logs, exposed log files, missing security-event visibility notes (researcher-entered), privacy leakage in responses | Passive; no log tampering | `manual_workflow` (mostly policy/observation-dependent) |
| **A10:2025** | Mishandling of Exceptional Conditions | H, L, G | `configuration.py`, `sqli.py`, `ssti`/parser error handling; fail-open auth on errors, verbose stack traces, unhandled exception state, error-based oracle leakage, resource/timeouts, rate-limit error paths | Bounded error-triggering inputs only; circuit breakers and pause-on-error thresholds; no DoS/stress | `implemented` (error leakage), `manual_workflow` (fail-open logic) |

---

## 3. OWASP Top 10:2021 — Complete Mapping (Backward Compatibility)

Source: https://owasp.org/Top10/2021/. Programs and clients still reference 2021 categories; both versions are stored on findings (`owasp_2021`, `owasp_2025`).

| OWASP 2021 | Category | Catalogue Families | Modules / Detection | Coverage Status |
|---|---|---|---|---|
| **A01:2021** | Broken Access Control | D, G, K | `idor.py`, `api/{authorization,bola}.py`, `workbench/*`, multi-account matrix | `implemented` / `manual_workflow` |
| **A02:2021** | Cryptographic Failures | H, I, C | `headers.py`, `session.py`, `network/ssl_tls.py`, `api/jwt.py` | `implemented` / `manual_workflow` |
| **A03:2021** | Injection | A, B, E | `sqli.py`, `xss.py`, SSTI/NoSQL/LDAP/XPath/XXE/CRLF/HPP canary workflows | `implemented` / `low_impact_validation` |
| **A04:2021** | Insecure Design | G, D, C | Business-logic test cases, rate/quota/entitlement and workflow-transition review | `manual_workflow` |
| **A05:2021** | Security Misconfiguration | H, C, M | `headers.py`, `configuration.py`, TLS/CORS/debug/method review | `implemented` |
| **A06:2021** | Vulnerable and Outdated Components | J | Fingerprinting + SBOM/CVE/SARIF import, version-confidence tracking (`integrations/*`) | `implemented` (passive/import) |
| **A07:2021** | Identification and Authentication Failures | C | `authentication.py`, `session.py`, `api/{authentication,jwt}.py` | `implemented` / `manual_workflow` |
| **A08:2021** | Software and Data Integrity Failures | E, F, G | Webhook signature, deserialization, Zip Slip, mass-assignment review | `manual_workflow` |
| **A09:2021** | Security Logging and Monitoring Failures | H, I | Error/log exposure observation, researcher-entered visibility notes | `manual_workflow` |
| **A10:2021** | Server-Side Request Forgery | E | `ssrf.py` — controlled canaries, OOB collaborator, redirect/allowlist bypass, metadata read-only canary only when explicitly authorized | `low_impact_validation` / `manual_workflow` |

**Related standards:** OWASP API Security Top 10 2023 (API1 BOLA → API10 Unsafe Consumption of APIs) is mapped in `backend/app/scanners/api/README.md` and `frontend/src/features/api-vapt/OWASPApiTop10.tsx`; OWASP ASVS and CWE provide control/test-case IDs in `test_cases`.

---

## 4. Complete Bug-Class Detector Matrix (Nothing Left Out)

Every row references a unique test-case ID scheme (`WEB-<Family>-<NN>`) in `docs/WEB_VULNERABILITY_CATALOGUE.md`. `Auto` = safe automated validation available; `Semi` = automated signal + required manual verification; `Manual` = researcher-driven workbench/Playwright workflow; `Import` = passive fingerprint or approved tool/SBOM import. **No row authorizes destructive behavior.**

### A. Injection and interpreter flaws (A01–A13)
| Test ID | Bug Class | Mode | Safe Detection Oracle / Method | Primary Module |
|---|---|---|---|---|
| `WEB-A-01` | SQL injection (error / boolean / time / UNION / second-order planning) | Auto + Semi | DBMS error signatures; true/false response & length diff; statistically significant timing vs jitter; UNION column-count probe; no destructive SQL | `scanners/web/sqli.py` |
| `WEB-A-02` | NoSQL injection & operator injection | Semi | JSON operator syntax (`$ne`, `$gt`, `$where`) differential auth/response behavior; controlled syntax probe | `scanners/web/sqli.py` + `workbench/*` |
| `WEB-A-03` | OS command injection indicators | Semi | Non-executing canary delimiter/timing markers; never execute real commands or reverse shells | `workbench/*` + `safety_checks.py` |
| `WEB-A-04` | Server-side template injection (SSTI) | Semi | Context-safe expression marker diff (e.g., arithmetic/context echo); no code execution payloads by default | `workbench/*` |
| `WEB-A-05` | LDAP injection | Semi | Filter-syntax differential response without directory extraction | `workbench/*` |
| `WEB-A-06` | XPath / XQuery injection | Semi | Predicate differential on controlled query inputs | `workbench/*` |
| `WEB-A-07` | XML injection & XXE parser config | Semi | Benign in-memory entity / DTD-disabled observation using controlled canary; no external entity/file fetch or exfiltration | `workbench/*` |
| `WEB-A-08` | Expression-language (EL / OGNL / SpEL) injection | Semi | Non-executing expression evaluation indicator | `workbench/*` |
| `WEB-A-09` | Header injection / CRLF response splitting | Semi | Safe CRLF canary; check reflected `Set-Cookie`/Location/header split | `scanners/web/headers.py` + `workbench/*` |
| `WEB-A-10` | HTTP parameter pollution (HPP) & parser differential | Semi | Duplicate parameter order/content-type variants; response/schema diff | `workbench/*` |
| `WEB-A-11` | ORM / query-construction flaws | Manual | Source/design review + controlled input diff | `workbench/*` |
| `WEB-A-12` | Log injection / unsafe log rendering | Manual | Benign newline/control-char canary where display is observable | `workbench/*` |
| `WEB-A-13` | Client-side template injection (CSTI) | Semi | Inert template marker in client rendering context | `scanners/recon/js_analysis.py` + `workbench/*` |

### B. XSS and browser-side flaws (B01–B12)
| Test ID | Bug Class | Mode | Safe Detection Oracle / Method | Primary Module |
|---|---|---|---|---|
| `WEB-B-01` | Reflected XSS | Auto | Context-aware proof marker, reflection + encoding/breakout analysis, Playwright DOM execution confirmation in isolated browser (never operator browser) | `scanners/web/xss.py` |
| `WEB-B-02` | Stored / persistent XSS | Semi | Submit controlled benign marker into authorized test object → revisit retrieval page → confirm re-render/storage without defacement | `scanners/web/xss.py` |
| `WEB-B-03` | DOM-based XSS | Semi | Source→sink taint path from JS inventory + isolated browser proof | `scanners/recon/js_analysis.py`, `xss.py` |
| `WEB-B-04` | Mutation-XSS & encoding failures | Semi | Context-sensitive encoding matrix (HTML/attr/JS/URL/CSS) | `xss.py` |
| `WEB-B-05` | HTML / content injection | Semi | Distinguish inert HTML markup from script execution; impact labeled honestly | `xss.py` |
| `WEB-B-06` | Unsafe `postMessage` origin/source | Semi | Origin allowlist inspection + safe message handling review | `js_analysis.py`, `workbench/*` |
| `WEB-B-07` | DOM clobbering & dangerous DOM sinks | Manual | Source review + isolated browser observation | `js_analysis.py`, `workbench/*` |
| `WEB-B-08` | Open redirect (parameter/workflow) | Semi | Controlled redirect target on owned/allowlisted domain; every hop passes `redirect_validator.py` | `configuration.py`, `workbench/*` |
| `WEB-B-09` | Reverse tabnabbing / unsafe external links | Manual | `rel="noopener noreferrer"` + `target=_blank` inspection | `js_analysis.py` |
| `WEB-B-10` | Client-side JS/source-map/storage disclosure | Auto | Passive JS, source map, `localStorage`/`sessionStorage` secret/PII patterns; redact before save | `scanners/recon/js_analysis.py` |
| `WEB-B-11` | Sensitive data in URL fragments/cache/client logs | Manual | Passive review + redacted evidence | `workbench/*`, `evidence/redaction.py` |
| `WEB-B-12` | Client-side authorization gaps (SPA routes) | Semi | Multi-role SPA route comparison using authorized accounts | `idor.py`, `workbench/*` |

### C. Authentication, identity & account lifecycle (C01–C14)
| Test ID | Bug Class | Mode | Safe Detection Oracle / Method | Primary Module |
|---|---|---|---|---|
| `WEB-C-01` | Authentication bypass indicators | Semi | Route/header/verb/content-type auth enforcement matrix | `authentication.py` |
| `WEB-C-02` | Inconsistent auth enforcement across routes | Auto | Endpoint inventory × anonymous/authenticated response comparison | `authentication.py`, `api/authorization.py` |
| `WEB-C-03` | Username/account enumeration | Semi | Uniformity of login/reset/error responses and timing; **policy-gated**; bounded attempts | `authentication.py` |
| `WEB-C-04` | Password reset / recovery weaknesses | Semi | Token expiry, reuse, binding, host-header poisoning indicators (safe controlled flow) | `authentication.py` |
| `WEB-C-05` | Email/phone change & account recovery flaws | Manual | Authorized test-account workflow review | `workbench/*` |
| `WEB-C-06` | MFA enrollment/reset/downgrade/bypass | Manual | Authorized test-account step-skipping and enforcement review | `authentication.py`, `workbench/*` |
| `WEB-C-07` | Session creation/rotation/fixation/logout | Auto | Pre/post-login token change, logout invalidation, token reuse check | `session.py` |
| `WEB-C-08` | Remember-me / persistent-session weaknesses | Semi | Cookie lifetime/entropy/revocation inspection | `session.py` |
| `WEB-C-09` | JWT validation/configuration | Semi | Algorithm, `iss`, `aud`, `exp`, `nbf`, `kid`, key-handling review (no forged admin action) | `scanners/api/jwt.py`, `authentication.py` |
| `WEB-C-10` | OAuth 2.0 / OIDC flow & redirect URI | Manual | State/nonce/PKCE, redirect URI allowlist, code reuse review | `workbench/*` |
| `WEB-C-11` | SAML configuration/validation | Manual | Signature, audience, replay, NameID review where authorized | `workbench/*` |
| `WEB-C-12` | Insecure account linking / IdP mix-up | Manual | Authorized identity-linking workflow review | `workbench/*` |
| `WEB-C-13` | Missing re-authentication for sensitive actions | Semi | Sensitive action auth freshness comparison | `authentication.py`, `workbench/*` |
| `WEB-C-14` | Rate-limit / anti-automation posture | Semi | **Conservative** bounded observation only; no credential stuffing or brute force | `authentication.py`, `rate_limits.py` |

### D. Authorization and access control (D01–D12)
| Test ID | Bug Class | Mode | Safe Detection Oracle / Method | Primary Module |
|---|---|---|---|---|
| `WEB-D-01` | IDOR / BOLA | Auto + Semi | Cross-account object ID swap (A vs B) with status/body/field diff | `idor.py`, `api/bola.py` |
| `WEB-D-02` | BFLA / function-level authz | Semi | Lower-privilege role → admin function endpoint matrix | `idor.py`, `api/authorization.py` |
| `WEB-D-03` | Vertical privilege escalation | Semi | Role comparison across authorized identities | `idor.py` |
| `WEB-D-04` | Cross-tenant isolation failure | Semi | Tenant A vs Tenant B object/endpoint matrix | `idor.py`, `api/bola.py` |
| `WEB-D-05` | Missing authz on API-backed web actions | Semi | Web UI action → underlying API call verification | `idor.py`, `workbench/*` |
| `WEB-D-06` | Hidden/admin route access failure | Semi | In-scope route inventory × role comparison (no directory brute force) | `configuration.py`, `idor.py` |
| `WEB-D-07` | Insecure direct file/document access | Semi | Researcher-supplied test file IDs, ownership comparison | `idor.py`, `workbench/*` |
| `WEB-D-08` | Ownership validation failure | Semi | Object ownership matrix | `idor.py` |
| `WEB-D-09` | UI vs backend role/permission inconsistency | Semi | Compare UI gating with backend enforcement using authorized roles | `workbench/*` |
| `WEB-D-10` | Workflow step skipping / state-transition authz | Manual | Authorized test-object state machine review | `workbench/*` |
| `WEB-D-11` | Mass assignment | Semi | Compare allowed vs unexpected writable fields on test object | `api/endpoint_testing.py`, `workbench/*` |
| `WEB-D-12` | Method/content-type/route-variant authz bypass | Semi | GET/POST/PUT/PATCH/DELETE + JSON/form/multipart comparison | `idor.py`, `configuration.py` |

### E–N. Remaining families (summary matrix; full descriptions in `docs/WEB_VULNERABILITY_CATALOGUE.md`)
| Family | Bug Classes | Modes | Safe Engine Approach | Modules |
|---|---|---|---|---|
| **E** (10) | SSRF, URL parser/allowlist bypass, unsafe webhooks, CSRF/login/linking CSRF, XXE, unsafe archive extraction, deserialization indicators, request proxy misuse, DNS rebinding | Auto/Semi/Manual | Controlled canaries + approved OOB collaborator only; redirect/IP pin via `redirect_validator.py`; CSRF token/SameSite/Origin matrix; no real internal ranges unless explicitly authorized | `ssrf.py`, `csrf.py`, `workbench/*` |
| **F** (13) | Path traversal, LFI, RFI (no remote fetch), arbitrary file read/write, upload validation, executable upload, unrestricted download, backup/config exposure, directory listing, Zip Slip, path normalization, cloud bucket (in scope), file metadata/parser | Semi/Manual | Controlled canary fixtures, path normalization diffs, upload content-type/magic-byte checks, no destructive writes or external payload fetch | `configuration.py`, `workbench/*`, `scanners/recon/*` |
| **G** (13) | Price/discount/coupon/tax manipulation, free/negative/duplicate transactions, invitation/referral/reward abuse, order/payment state flaws, race/TOCTOU (low volume), duplicate action/replay/idempotency, limit/quota/entitlement bypass, subscription/trial, workflow skipping, approval bypass, account-takeover chains, frontend/backend rule mismatch, inventory concurrency | Manual | Researcher-authored test cases on **synthetic test data**; expected decisions before execution; no real transactions or destructive writes; controlled low-volume concurrency only | `workbench/*`, `coverage/*` |
| **H** (17) | Missing headers, weak CSP, CORS, clickjacking, cookie flags, TLS, downgrade/mixed content, dangerous methods, debug/stack traces, default pages, directory listing/backups/source maps, cache-control, host-header trust, request smuggling (lab-first), virtual-host confusion, forwarded-header trust, management endpoints | Auto/Semi | Read-only passive analysis + minimal safe probes; CSP/CORS/header/cookie/TLS oracles; smuggling only in isolated lab | `headers.py`, `configuration.py`, `network/ssl_tls.py` |
| **I** (12) | Sensitive data in responses/HTML/JS/comments/maps, PII/excessive data exposure, secrets in bundles, verbose errors, internal infra disclosure, user enumeration, cross-user leakage via cache/search/exports, backup/log exposure, GraphQL introspection, unintended public access, referrer/sensitive URLs, privacy/deletion failures | Auto/Semi/Manual | Regex + entropy + structured secret/PII detectors with **redaction before storage**, multi-account data comparison, privacy workflow review | `js_analysis.py`, `configuration.py`, `evidence/redaction.py` |
| **J** (7) | Outdated framework/CMS/plugin/library, CVE version matching, vulnerable client dependencies, exposed manifests/lockfiles/version endpoints, insecure defaults, SBOM/SARIF import, version suspicion vs validated exploit | Auto/Import | Passive fingerprint + version-confidence labels; SBOM/SARIF import; exploitability validated manually | `configuration.py`, `integrations/*`, `findings/severity.py` |
| **K** (8) | Undocumented JSON endpoints/alternate API versions, GraphQL auth/complexity, WebSocket auth/origin/message validation, SSE access/cache, webhook signature/replay, content-type confusion, batch endpoint authz, excessive data/property-level exposure | Semi/Manual | Endpoint inventory + role/tenant matrix + schema/introspection review where authorized | `api/endpoint_testing.py`, `workbench/*` |
| **L** (6) | Missing rate limits, unbounded pagination/expensive search, GraphQL depth/complexity, upload limits, regex/ReDoS indicators, job/quota abuse | Semi/Manual | **Low-volume, non-disruptive** observation only; no DoS, stress, or load generation; circuit breakers | `api/rate_limit.py`, `configuration.py` |
| **M** (8) | SPA route/client authz, service worker cache, browser storage/postMessage, WebSocket/real-time channels, multi-tenant SaaS isolation, reverse proxy/CDN/cache-key/origin, container/orchestration surface (in scope), cloud identity/storage (in RoE) | Semi/Manual | Isolated browser + role/tenant comparison + passive configuration review; explicit scope/RoE required | `js_analysis.py`, `idor.py`, `workbench/*` |
| **N** (metadata) | Program/policy reference, eligibility/exclusions, asset/endpoint/parameter/role/tenant, preconditions, sanitized reproduction, demonstrated impact, confidence, CWE/OWASP/CVSS 4.0/business severity, duplicate/root-cause, limitations, remediation, retest | Auto + Manual | Structured finding schema + policy snapshot check + quality gate (`docs/RESULT_CLASSIFICATION.md`) | `findings/*`, `reporting/*`, `policies/*` |

---

## 5. Detection Methodology — Step-by-Step per Check

Every automated or semi-automated check follows this deterministic sequence:

1. **Preflight (mandatory):** resolve target → normalize DNS → check allow/deny/exclusions/conditional scope → authorization & testing window → rate budget → pin destination IP → log decision with `policy_snapshot_id`. Any failure = **0 outbound requests** + `POLICY_DENIED` audit event.
2. **Baseline capture:** record status, headers, body hash/length, timing distribution (≥3 samples for timing oracles), redirect chain, and identity/role label. Never store raw secrets.
3. **Dry-run preview (operator-visible):** show exact target, method, parameter, payload category (not destructive content), request count, and budget before running (`docs/USER_GUIDE.md`).
4. **Controlled probe:** inject one versioned, non-weaponized payload from the selected safety profile (`passive`, `low_impact`, `authenticated`, `manual_only`) through the rate-limited client with short timeout and per-endpoint test cap; re-validate every redirect and DNS change.
5. **Oracle evaluation:**
   - *Deterministic:* exact signature match (e.g., reflected proof marker in unambiguous context, missing security header, TLS protocol failure) → high confidence.
   - *Differential:* baseline vs true/false/altered-identity response (status, body structure, field-level diff, normalized hash) → medium/high confidence depending on corroboration.
   - *Statistical:* timing deviation beyond baseline jitter with low iteration count and stability re-check → medium confidence until manual verification.
   - *Out-of-band:* approved backend-owned collaborator interaction ID + timestamp + source IP → high confidence for blind SSRF only with scope proof.
6. **Corroboration & false-positive filter:** re-test once with a distinct benign marker or alternate safe oracle; compare against the false-positive pattern library (WAF block pages, generic error templates, CDN headers, cached responses, benign reflection with correct encoding, self-XSS without cross-user impact, theoretical version banners). Require ≥2 independent signals for blind/time-based alerts.
7. **Minimal proof & redaction:** capture sanitized request/response excerpt, status, selected headers, timing, redirect chain, account-role label, screenshot/DOM trace where relevant; redact tokens/cookies/PII and store SHA-256 hash.
8. **Classification & severity:** assign v3 result classification (`potential_observation`, `needs_manual_verification`, `confirmed_finding`, etc.); keep **confidence separate from severity**; compute CVSS 4.0 vector/score with written rationale and business impact; check program policy snapshot for `Likely eligible / Likely excluded / Unclear` guidance; never auto-confirm or auto-submit.
9. **Coverage & audit:** update `coverage_records` (endpoint × role × family → `tested`, `potential`, `confirmed`, `blocked_by_policy`, `needs_manual_review`, `not_applicable`, `not_tested`) with test ID/version, catalogue version, budget used, and reasons for skips; emit `audit_logs` event; stream progress via WebSocket.

## 6. False-Positive and Quality Control Rules

- **Informational ≠ bounty bug:** missing best-practice headers, version banners, theoretical issues, self-XSS, impact-free clickjacking, rate-limit observations without demonstrated risk, policy-excluded classes stay observations unless impact and program rules justify a report (`docs/RESULT_CLASSIFICATION.md`).
- **Never claim unobserved data access:** demonstrate realistic attacker capability and preconditions; use researcher-supplied test objects, never real customer records.
- **Deterministic vs heuristic:** label every coverage cell as `deterministic` or `heuristic`; heuristic results always require manual verification.
- **No misleading metrics:** never show a "100% secure" score; coverage percentages must disclose catalogue version, exclusions, unsupported cases, and manual-only checks.
- **Regression fixtures:** `backend/tests/unit/`, `tests/security/`, and `tests/integration/` keep known false-positive and safe-case fixtures to prevent detector regressions.

## 7. Verification & Acceptance for Web VAPT

- [ ] All 10 OWASP Top 10:2025 and 10 OWASP Top 10:2021 categories mapped to test IDs, modules, and coverage states.
- [ ] All catalogue families A–N implemented or explicitly documented as `manual_workflow`, `planned`, or `intentionally_excluded`.
- [ ] Every detector calls the full `policies/*` chain before each request; `backend/tests/scope/` proves zero outbound traffic on deny.
- [ ] Destructive payloads, DoS/stress, credential stuffing, password spraying, uncontrolled brute force, persistence, and data exfiltration are absent.
- [ ] Payload sets are versioned, documented in `config/README.md`, and bounded by `SAFE_EXECUTION_BUDGETS.md`.
- [ ] Demonstration against a deliberately vulnerable local lab / controlled fixture produces reproducible, redacted evidence, correct CVSS 4.0 rationale, policy guidance labels, and honest coverage (`docs/RESEARCH_ACADEMY.md`).

> **Modern bug-class supplement:** `docs/ADVANCED_BUG_CLASS_SUPPLEMENT.md` adds 16 additional test IDs (`WEB-A-14`…`WEB-M-10`) for prototype pollution, web cache poisoning/deception, XS-Leaks, CSS injection, SSI/ESI, XSSI/JSONP, HTTP/2–3 desync, host-header poisoning, GraphQL amplification, dangling DNS/subdomain takeover, and advanced OAuth/OIDC, with safe validation and reportability guidance.

Related: `docs/WEB_VULNERABILITY_CATALOGUE.md`, `docs/ADVANCED_BUG_CLASS_SUPPLEMENT.md`, `docs/COVERAGE_MATRIX.md`, `docs/STEP_BY_STEP_BUILD_GUIDE.md`, `backend/app/scanners/web/README.md`, `backend/app/scanners/api/README.md`, `backend/app/scanners/network/README.md`, `frontend/src/features/web-vapt/README.md`, `docs/RESULT_CLASSIFICATION.md`.
