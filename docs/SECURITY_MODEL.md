# BugHunter Pro — Security Model

## 1. Purpose and Scope

BugHunter Pro is a platform for conducting **authorized** vulnerability assessment and penetration testing (VAPT) and bug bounty research. Because the platform can send active traffic to network targets, its own security controls are not optional features: they are the boundary between legitimate security research and unauthorized intrusion.

This document defines the twelve mandatory security rules of the platform, the reasoning behind each, and the concrete enforcement points in code. Every rule is **deny-by-default**: absence of evidence or configuration means the action is refused, never permitted.

These rules apply to:
- Automated scanners (`backend/app/scanners/{recon,web,api,network}/*`)
- Manual requests in the workbench (`backend/app/workbench/request_handler.py`)
- External tool integrations (`backend/app/integrations/*`)
- Job workers and schedulers (`backend/app/jobs/*`)
- API routes and frontend UI actions (`backend/app/api/routes/*`, `frontend/src/features/*`)

The frontend is an **untrusted client**. It may guide and constrain the user experience, but it is never a security boundary. Every rule below is enforced on the backend before any outbound network interaction.

---

## 2. Threat Model and Trust Boundaries

| Boundary | Assets | Threats | Primary Controls |
|---|---|---|---|
| Browser → API | User sessions, workspace data, scan controls | Token theft, XSS, CSRF, IDOR across workspaces, UI bypass of scope checks | JWT + refresh rotation, MFA, RBAC (`core/permissions.py`), CSP, server-side scope checks (`policies/*`) |
| API → Database | Program scope, authorization proofs, findings, evidence, audit rows | Cross-tenant reads/writes, SQL injection, audit tampering | SQLAlchemy parameterized queries, workspace-scoped filters, append-only audit, DB least privilege |
| API/Worker → Target | Authorized hosts only | Scanning out-of-scope hosts, DNS rebinding, redirect escape, DoS | `policies/*` preflight gate on **every** outbound request, rate limits, safety checks |
| Worker → External tools | Target data, tool output | Command injection, unsafe Nmap/Nuclei profiles, secret leakage | Argument allowlists, no shell interpolation, validated profiles from `config/*`, isolated worker containers |
| Evidence/Reports → Consumers | Screenshots, HARs, tokens, PII | Accidental disclosure of credentials or personal data | `evidence/redaction.py`, encryption at rest (`evidence/storage.py`), RBAC-gated download, audit on export |
| Operator → Secrets | Signing keys, integration credentials, authorization documents | Secret committed to Git, logged, or returned by API | `vault/` + environment secrets, logging redaction (`core/logging.py`), `.gitignore`/`.dockerignore` |

**Attacker assumptions:** an authenticated user may try to submit arbitrary URLs, manipulate scope rules, forge authorization proofs, replay another user's JWT, abuse the manual workbench to reach internal networks, or craft redirect chains/DNS answers that point at forbidden hosts. The platform must remain safe under all of these conditions.

---

## 3. The 12 Mandatory Security Rules

### Rule 1 — Only assess assets owned by the researcher or explicitly authorized for testing

**Statement.** No target may be assessed unless the researcher owns it or a valid, recorded authorization covers it for the specific engagement and testing type (passive, active, intrusive).

**Reasoning.** Bug bounty programs publish scopes, but a scope alone is not permission to test everything reachable from it; permissions are time-bounded, platform-specific, and often exclude third-party infrastructure, production data, or disruptive techniques. Internal VAPT engagements require written sign-off naming the asset owner and test window. Treating authorization as an explicit, verifiable record prevents "scope drift" and protects both the researcher and the platform operator legally and contractually.

**Enforcement in code.**
- `backend/app/programs/models.py` and `backend/app/programs/scope_parser.py` import program policy and scope into structured include/exclude rules linked to a `program_id`.
- `backend/app/projects/models.py` and `backend/app/projects/lifecycle.py` store an `authorization_proof` (type: `ownership`, `signed_program_terms`, `written_authorization`; `issuer`, `reference`, `valid_from`, `valid_to`, `allowed_test_types`, `file_ref` pointing to `vault/authorizations/`). A project cannot transition to `ACTIVE` without one.
- `backend/app/policies/authorization.py` verifies the proof exists, is unexpired, matches the `workspace_id`/`program_id`/`asset`, and permits the requested test category. It returns a signed decision context consumed by the scanner; no proof means `403 AUTHORIZATION_REQUIRED`.
- `backend/app/api/routes/projects.py` exposes proof upload/verification; `frontend/src/features/scope/AuthorizationStatus.tsx` displays `VALID`, `EXPIRED`, `MISSING`, or `AMBIGUOUS` but cannot override it.
- Every authorization decision (allow or deny) is emitted through `backend/app/audit/events.py` → `backend/app/audit/logger.py`.

---

### Rule 2 — Validate scope on the backend before every scan job and outbound request

**Statement.** Scope validation is executed by backend policy code both when a job is enqueued and immediately before each outbound request, including each redirect hop and each manual workbench request.

**Reasoning.** Scope data can change mid-scan (program updates, exclusions added, authorization revoked). Validating only at job creation leaves a window where a long-running worker continues sending traffic after scope is withdrawn. Validating at every request also makes it impossible for a scanner to accidentally follow an in-scope host to an out-of-scope CDN, IP, or parameter.

**Enforcement in code.**
- `backend/app/api/routes/{recon,web_vapt,api_vapt,network_vapt}.py` call `backend/app/policies/scope_validator.py` and `exclusion_checker.py` before writing a job to `backend/app/jobs/queue.py`.
- `backend/app/scanners/common/base_scanner.py` and `safety_checks.py` wrap each scanner's request-sending method with a mandatory preflight: `target_resolver.py` → `scope_validator.py` → `exclusion_checker.py` → `authorization.py` → `rate_limits.py` → `safety_checks.py`.
- `backend/app/workbench/request_handler.py` runs the identical preflight on every manual send, replay, or fuzz iteration; `frontend/src/features/workbench/RequestEditor.tsx` does not send directly to targets.
- `backend/app/integrations/{nmap,nuclei,burp,zap}/*` normalize target lists through `policies/*` before invoking external binaries or APIs.
- A failed check aborts the specific request/job with a structured denial reason; the job status is updated in `backend/app/jobs/job_status.py` and logged via `backend/app/audit/logger.py`.

See `docs/SCOPE_VALIDATION.md` for the complete decision pipeline and worked example.

---

### Rule 3 — Deny requests when authorization is missing, expired, ambiguous, or out of scope

**Statement.** Any ambiguity in identity, authorization, or scope resolves to denial. There is no "best effort" or "warn and continue" mode.

**Reasoning.** Partial or stale information is the most common cause of accidental out-of-scope testing: an expired bug bounty engagement, a wildcard that could match two organizations, an unresolved hostname, a target that belongs to a shared CDN, or a proof covering passive but not active testing. Failing closed ensures that uncertainty never produces outbound traffic.

**Enforcement in code.**
- `backend/app/policies/authorization.py` requires a non-expired proof covering the exact `(workspace_id, program_id, project_id, asset, test_type)` tuple; missing, expired, revoked, or mismatched proofs return `DENY`.
- `backend/app/policies/scope_validator.py` implements **default deny**: a target is allowed only on an explicit, unambiguous inclusion match. Ambiguous patterns (e.g., bare wildcards `*`, unresolved CNAMEs, unspecified ports/schemes with conflicting rules) are rejected with `AMBIGUOUS_SCOPE`.
- `backend/app/policies/exclusion_checker.py` applies **exclusion precedence**: any matching exclusion overrides all inclusions.
- `backend/app/policies/target_resolver.py` rejects targets whose DNS cannot be resolved to concrete, comparable IPs or whose identity cannot be established.
- `backend/app/core/exceptions.py` maps policy denials to safe HTTP `403`/`422` responses with a `denial_reason` code; no target internals are echoed to unauthorized users.
- `frontend/src/features/scope/AuthorizationStatus.tsx` and `AllowedTargets.tsx` disable scan launch controls when status is not `VALID`, but the backend re-checks unconditionally.

---

### Rule 4 — Validate redirects and resolved IP addresses to prevent scope escapes

**Statement.** Every HTTP redirect hop and every DNS resolution used by an outbound request is re-validated against scope, exclusions, and internal-address guards immediately before it is followed.

**Reasoning.** A URL can be in scope while redirecting to an out-of-scope domain, a CDN, a cloud metadata endpoint (`169.254.169.254`), or an internal RFC1918 address. DNS rebinding can also change the IP between validation and connection. Checking only the original URL is insufficient; the connection must be pinned to the validated IP.

**Enforcement in code.**
- `backend/app/policies/redirect_validator.py` validates the full chain hop by hop (bounded by a max redirect depth from `config/scanner-config.json`), running `target_resolver.py`, `scope_validator.py`, and `exclusion_checker.py` on each hop. A forbidden hop aborts the chain before the request is sent, returning `redirect_out_of_scope`.
- `backend/app/policies/target_resolver.py` canonicalizes IPv4/IPv6, parses URLs, resolves A/AAAA/CNAME chains, and denies loopback (`127.0.0.0/8`, `::1`), link-local (`169.254.0.0/16`), RFC1918, and unspecified addresses unless that exact range is explicitly in scope and authorized for internal testing.
- The HTTP client used by `backend/app/scanners/common/base_scanner.py` and `backend/app/workbench/request_handler.py` disables blind automatic redirects and connects to the **validated IP** with the original `Host`/SNI header (IP pinning) to defeat DNS rebinding.
- `backend/app/scanners/common/safety_checks.py` re-checks the final connection descriptor as a last gate before socket use.
- Denied redirect chains and rebinding attempts are logged as security-relevant events in `backend/app/audit/`.

---

### Rule 5 — Apply rate limits and respect each bug bounty program's policy

**Statement.** All outbound testing traffic is throttled per target, per project, and per workspace, and must honor program-specific requirements such as maximum request rates, test windows, and forbidden techniques.

**Reasoning.** Excessive request rates can cause denial of service, trigger WAF blocks, corrupt test data, or violate a program's rules of engagement — even against an in-scope asset. Rate limiting protects the target, the integrity of results, and the researcher's standing with the platform.

**Enforcement in code.**
- `backend/app/policies/rate_limits.py` implements Redis-backed token-bucket / sliding-window counters keyed by `(target, project_id, workspace_id)` plus concurrency caps; it returns `ALLOW`, `DELAY` (with `retry_after`), or `DENY`.
- Limits come from `config/scanner-config.json` (global ceilings) and program policy fields parsed by `backend/app/programs/policy_parser.py` (program-specific ceilings and allowed test windows), with the stricter value winning.
- Every scanner inherits request budgeting from `backend/app/scanners/common/base_scanner.py` and `job_manager.py`; workers back off on `DELAY` and abort on repeated `DENY`.
- `backend/app/workbench/request_handler.py` and `backend/app/integrations/*` acquire the same rate-limit tokens; manual testing cannot bypass throttling.
- `backend/app/scanners/api/rate_limit.py` uses its own bounded probe ceilings from `config/api-vapt.json` and stops on `429` or error spikes.
- `frontend/src/features/api-vapt/RateLimitTesting.tsx` and `ProgramPolicy.tsx` surface effective limits to the operator; `audit/` records throttle denials.

---

### Rule 6 — Keep disruptive/high-impact checks disabled unless explicitly permitted and confirmed

**Statement.** Checks that can degrade availability, modify data, or cause persistent effects (credential brute force, DoS/load tests, destructive SQL payloads, mass fuzzing, exploitation chains, write actions) are OFF by default and require explicit program permission plus a separate operator confirmation.

**Reasoning.** Bug bounty programs commonly forbid automated exploitation, DoS, social engineering, and modifying production data. Even in internal VAPT, such checks need a signed test window and rollback plan. Default-off prevents a misconfigured profile from causing real-world harm.

**Enforcement in code.**
- `config/scanner-config.json`, `web-vapt.json`, `api-vapt.json`, and `network-vapt.json` declare `safety_tier` / `allow_destructive: false` and allowlisted tool argument profiles; Nmap/Nuclei profiles exclude aggressive or denial-of-service templates by allowlist, not denylist.
- `payloads/web/*`, `payloads/api/*`, `payloads/network/*` tag each entry with `safety_tier`; scanners filter to passive/normal tiers unless the authorization proof explicitly grants `intrusive` or `destructive` test types.
- `backend/app/policies/authorization.py` checks `allowed_test_types` on the authorization proof; `backend/app/scanners/common/safety_checks.py` enforces max requests, max runtime, and circuit breakers on service degradation.
- Individual scanners guard high-impact behavior: `scanners/web/sqli.py` forbids `DROP/UPDATE/DELETE` and caps time-delay probes; `scanners/web/authentication.py` hard-caps login attempts; `scanners/web/csrf.py` and `scanners/api/bola.py` only use disposable test accounts and safe actions; `scanners/network/*` uses non-exploitative safe checks by default.
- `frontend/src/features/web-vapt/*`, `api-vapt/*`, `network-vapt/*` require an explicit high-risk confirmation checkbox that submits a signed flag; the backend validates that flag against `authorization.py` and logs the confirmation in `backend/app/audit/`.

---

### Rule 7 — Treat automated scanner output as candidate findings until manually validated

**Statement.** Scanner results are stored as `candidate` / `unvalidated` findings and never reported as confirmed vulnerabilities or used for bounty claims until a researcher validates them.

**Reasoning.** Automated detection produces false positives (WAF decoys, generic error pages, shared public objects, version-only CVE guesses) and misclassified severity. Sending unvalidated machine output to stakeholders damages credibility and can wrongly accuse a program. Human review also confirms business impact and reproduction steps.

**Enforcement in code.**
- `backend/app/scanners/common/result_parser.py` normalizes raw tool output into candidate records with `confidence`, `source_scanner`, `payload`, and raw evidence references; it does not set `status=VALIDATED`.
- `backend/app/findings/validation.py` enforces the lifecycle `CANDIDATE/NEW → TRIAGED → VALIDATED | FALSE_POSITIVE | DUPLICATE → FIXED`, recording validator identity, timestamp, and justification.
- `backend/app/findings/duplicate_detection.py` computes a fingerprint (target + class + parameter + normalized evidence) to collapse duplicates; `correlation.py` groups related candidates for review.
- `backend/app/findings/severity.py` computes CVSS/CWE suggestions from evidence but marks them as provisional until `VALIDATED`.
- `backend/app/reporting/report_generator.py` includes only `VALIDATED` findings by default in technical/executive reports; candidate counts appear separately as "needs triage".
- `frontend/src/features/findings/FindingValidation.tsx`, `FindingList.tsx`, and `DuplicateDetection.tsx` provide the triage workflow; every status transition is written to `backend/app/audit/`.

---

### Rule 8 — Redact secrets and personal information from evidence

**Statement.** All stored, displayed, and exported evidence must have credentials, tokens, cookies, API keys, authorization headers, and personal data masked before it is persisted or shared.

**Reasoning.** Captured HTTP responses and screenshots routinely contain session cookies, bearer tokens, CSRF tokens, PII (names, emails, national IDs), and third-party data. Evidence that leaks these creates a new vulnerability in the platform itself and may breach program rules or privacy law.

**Enforcement in code.**
- `backend/app/evidence/redaction.py` applies deterministic masking rules to text (headers like `Authorization`, `Cookie`, `Set-Cookie`, `X-API-Key`; JSON fields such as `password`, `token`, `secret`, `ssn`; email/phone patterns) and image regions (screenshot blur/black-box annotation) **before** persistence and before rendering.
- `backend/app/evidence/upload.py` validates MIME type/magic bytes and size limits; `storage.py` writes encrypted bytes (key from `vault/`) to `storage/` under server-generated UUID paths; `integrity.py` stores the SHA-256 hash for tamper detection.
- `backend/app/core/logging.py` installs redaction filters so tokens/secrets never reach `logs/`; `core/exceptions.py` prevents sensitive internals from leaking in API error bodies.
- `backend/app/reporting/{report_generator,pdf_export,finding_pdf_export,html_export}.py` only embeds redacted evidence and verifies the redaction flag before rendering.
- `frontend/src/features/evidence/EvidenceRedaction.tsx` allows manual review/additional masking; `frontend/src/features/reports/*` downloads are RBAC-gated and audit-logged.

---

### Rule 9 — Maintain audit logs for sensitive actions

**Statement.** Every security-relevant action is recorded in an append-only, tamper-evident audit trail with actor, timestamp, workspace/project, action, target, decision, and correlation IDs.

**Reasoning.** Audit logs enable accountability, incident investigation, and proof of authorized conduct for bug bounty programs. Without them, it is impossible to demonstrate that a scan was authorized, that a denial occurred before an outbound request, or who exported a report containing sensitive evidence.

**Enforcement in code.**
- `backend/app/audit/events.py` defines structured event schemas (`AUTH_LOGIN`, `MFA_CHALLENGE`, `AUTHORIZATION_DECISION`, `SCOPE_DENIED`, `SCAN_STARTED`, `SCAN_COMPLETED`, `POLICY_DENIED`, `MANUAL_REQUEST`, `FINDING_STATUS_CHANGED`, `EVIDENCE_UPLOADED`, `EVIDENCE_DOWNLOADED`, `REPORT_EXPORTED`, `SETTINGS_CHANGED`, `MEMBER_ROLE_CHANGED`).
- `backend/app/audit/logger.py` writes append-only rows to the database (no update/delete paths exposed in the API) with `request_id` / `job_id` correlation propagated from `core/middleware.py` through `jobs/worker.py`.
- Policies, routes, scanners, workbench, evidence, and reporting call `audit/logger.py` on allow **and** deny decisions.
- `frontend/src/features/audit/AuditLogs.tsx` and `ActivityHistory.tsx` provide filtered, RBAC-protected views; `core/permissions.py` prevents non-admins from viewing other tenants' logs.
- Retention and integrity are specified in `database/DATABASE_DESIGN.md` and `config/app.json`; operational logs in `logs/` are separate from the compliance audit trail and never contain secrets (Rule 8).

---

### Rule 10 — Test tenant isolation and scope enforcement with automated security tests

**Statement.** CI must run automated tests that prove cross-tenant isolation and scope/authorization enforcement, including negative tests for bypass attempts, before any release.

**Reasoning.** Security controls regress silently when features are added. Manual review alone misses cross-workspace IDOR, disabled policy calls on new scanner modules, or redirect checks dropped during refactoring. Automated adversarial tests make deny-by-default behavior a release gate.

**Enforcement in code.**
- `backend/tests/scope/` unit-tests `policies/{target_resolver,scope_validator,exclusion_checker,redirect_validator,authorization,rate_limits}.py` with edge cases: wildcard scope, exclusion precedence, expired proof, ambiguous target, IPv6, DNS rebinding, multi-hop redirects, rate burst denial.
- `backend/tests/security/` tests RBAC, JWT/MFA, tenant isolation (workspace A cannot read/modify workspace B's projects, findings, evidence, or reports), path traversal on uploads, and secret leakage in responses/logs.
- `tests/security/` runs system-level adversarial tests against local mock targets (RFC 5737 ranges only), asserting **zero outbound requests** to excluded/redirected hosts and verifying audit events.
- `tests/backend/` and `tests/integration/` verify the pipeline from route → policy → queue → worker → findings → report, with policy checks mandatory on every path including `workbench/request_handler.py`.
- `docs/TESTING_STRATEGY.md` defines coverage thresholds; CI fails the build on any failed scope or isolation test.

---

### Rule 11 — Track tested, not-tested, inconclusive, and not-applicable coverage

**Statement.** Coverage records must distinguish four explicit states — `TESTED`, `NOT_TESTED`, `INCONCLUSIVE`, and `NOT_APPLICABLE` — per `(target, module, check)` and never treat "no findings" as "covered and secure".

**Reasoning.** Bug bounty and VAPT stakeholders need to know what was actually exercised. A scan that was blocked by WAF, timed out, or skipped because of exclusions produces zero findings but is **not** evidence of absence of vulnerabilities. Honest coverage prevents false assurance and guides the next testing pass.

**Enforcement in code.**
- `backend/app/coverage/tracker.py` records state transitions from job/check outcomes: successful complete check → `TESTED`; timed-out/blocked/ambiguous response → `INCONCLUSIVE`; skipped by scope/exclusion/policy → `NOT_APPLICABLE` (with reason); never executed → `NOT_TESTED`.
- `backend/app/coverage/coverage_matrix.py` builds the `module × target` matrix and computes coverage percentages from all four states; `gap_analysis.py` highlights `NOT_TESTED` and `INCONCLUSIVE` items as actionable gaps.
- Scanners report per-check outcomes (including skips and inconclusive results) through `scanners/common/result_parser.py` and `job_manager.py`, not only findings.
- `frontend/src/features/coverage/{CoverageDashboard,TestedModules,CoverageGaps}.tsx` display the matrix and gaps; `backend/app/reporting/report_generator.py` includes the coverage summary and explicitly states limitations.
- Coverage updates are audited via `backend/app/audit/` and documented in `docs/TESTING_STRATEGY.md`.

---

### Rule 12 — No scanner can guarantee discovery of every vulnerability or a bounty

**Statement.** The platform must not represent automated results as exhaustive assurance or promise that using it will produce a bounty. Reports and UI must explicitly disclose detection limitations.

**Reasoning.** Automated scanners cover known patterns and reachable surfaces; business-logic flaws, chained exploits, authentication nuances, client-side state issues, and novel vulnerabilities require human creativity and manual testing. Reputable bug bounty programs reward valid unique reports, not tool usage. Overstating capabilities creates legal, ethical, and reputational risk.

**Enforcement in code.**
- `backend/app/reporting/templates/full_report_template.html` and `finding_report_template.html` include a mandatory **Scope & Limitations** section stating that testing was bounded by scope/exclusions, that inconclusive/not-applicable checks exist, and that automated and manual testing cannot guarantee discovery of all vulnerabilities or any bounty award.
- `frontend/src/features/reports/*`, `Dashboard.tsx`, and `learning-lab/*` display the same disclaimer; no UI copy claims guaranteed findings or bounties.
- `backend/app/coverage/gap_analysis.py` feeds the limitations section with actual `NOT_TESTED` / `INCONCLUSIVE` / `NOT_APPLICABLE` counts so the disclaimer is data-backed.
- `frontend/src/features/learning-lab/VulnerabilityGuides.tsx` and `OWASPLearning.tsx` emphasize methodology, manual verification, and responsible disclosure alongside tool usage.
- `docs/PRODUCT_REQUIREMENTS.md` and `docs/USER_GUIDE.md` state this as a product constraint; marketing or operator documentation must not contradict it.

---

## 4. Enforcement Matrix (Rule → Code)

| # | Rule | Primary Enforcement | Supporting Controls |
|---|---|---|---|
| 1 | Ownership / authorization | `policies/authorization.py`, `projects/lifecycle.py` | `programs/scope_parser.py`, `audit/`, `vault/authorizations/` |
| 2 | Backend scope before job & request | `policies/scope_validator.py`, `scanners/common/safety_checks.py`, `workbench/request_handler.py` | `api/routes/*`, `jobs/queue.py` |
| 3 | Deny on missing/expired/ambiguous/out-of-scope | `policies/*` default-deny + exclusion precedence | `core/exceptions.py`, `features/scope/AuthorizationStatus.tsx` |
| 4 | Redirect + resolved IP validation | `policies/redirect_validator.py`, `policies/target_resolver.py` | IP-pinned HTTP client, `safety_checks.py` |
| 5 | Rate limits + program policy | `policies/rate_limits.py`, `programs/policy_parser.py` | `config/scanner-config.json`, `integrations/*`, `workbench/` |
| 6 | Disruptive checks off by default | `config/*.json`, `scanners/common/safety_checks.py`, `payloads/*` safety tiers | `policies/authorization.py`, UI confirmation + `audit/` |
| 7 | Candidates until validated | `findings/validation.py`, `findings/service.py`, `duplicate_detection.py` | `reporting/report_generator.py`, `features/findings/*` |
| 8 | Redact secrets/PII | `evidence/redaction.py`, `core/logging.py` | `evidence/storage.py`, `integrity.py`, `reporting/*` |
| 9 | Audit sensitive actions | `audit/events.py`, `audit/logger.py` | `core/middleware.py` correlation IDs, `features/audit/*` |
| 10 | Automated tenant/scope security tests | `backend/tests/scope/`, `backend/tests/security/`, `tests/security/` | `docs/TESTING_STRATEGY.md`, CI gates |
| 11 | Four-state coverage | `coverage/tracker.py`, `coverage_matrix.py`, `gap_analysis.py` | `scanners/common/result_parser.py`, `features/coverage/*` |
| 12 | No guarantee of findings/bounty | `reporting/templates/*`, `reporting/report_generator.py` | UI disclaimers, `docs/PRODUCT_REQUIREMENTS.md` |

---

## 5. Secret Management and Operational Security

- All secrets (JWT signing keys, MFA encryption keys, evidence-at-rest keys, DB credentials, integration tokens) live in `vault/` or environment variables injected by the container runtime — never in `config/`, `frontend/`, `payloads/`, READMEs, or Git.
- `core/security.py` and `auth/tokens.py` load signing material at startup; evidence encryption uses `evidence/storage.py` with the `vault/` master key.
- Containers run as non-root (`infra/Dockerfile.backend`, `Dockerfile.frontend`); internal DB/Redis ports are not published externally; worker outbound traffic must be constrained by network policy in addition to `policies/*`.
- Log files in `logs/` are redacted, rotated, and ignored by Git; production deploys should use managed secret services and object storage with encryption at rest.
- Key rotation procedure: generate new key → re-encrypt evidence and invalidate active refresh tokens → retire old key → record rotation event in `audit/`.

---

## 6. Incident Response for Policy Failures

If an automated test or operator report indicates an out-of-scope request or policy bypass:
1. **Stop** the affected job(s) and disable the offending scanner/profile via `config/scanner-config.json` or `jobs/queue.py` cancellation.
2. **Preserve** `logs/`, `artifacts/`, and `audit/` records; do not delete evidence.
3. **Determine** the root cause using `request_id`/`job_id` correlation across `api.log`, `worker.log`, and `scanner.log`.
4. **Notify** the affected asset owner/program according to engagement terms and disclose responsibly.
5. **Add** a regression test in `backend/tests/scope/` or `tests/security/` proving the bypass is closed before re-enabling the module.
6. **Review** related scanners and the workbench for the same missing preflight call.
