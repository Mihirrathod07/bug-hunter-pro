# Three-Phase Sequential Delivery Roadmap (v2 §11 / v3 §32)

## 1. Delivery Rule

AutoVAPT Professional covers **Web + API + Network** in **three sequential development phases**, not three simultaneous scanner projects. The shared platform foundation is built **once** and reused by every engine.

- **Foundation (shared, before any active scanning):** platform shell, authentication/RBAC, program & policy registry, central fail-closed scope engine, project/asset/endpoint model, job orchestration with budgets/cancellation/audit, findings, evidence vault, coverage matrix, CVSS/risk engine, history, and reporting framework.
- **Phase 1 — Complete Web VAPT + Bug Bounty Research (first and deepest).**
- **Phase 2 — Complete API VAPT.**
- **Phase 3 — Complete Network VAPT.**

A phase is **not** complete because a scanner runs. It is complete only when results can be reviewed, manually verified, evidenced, triaged, tracked, retested, and reported. This sequencing is captured in `STARTER_MANIFEST.json` → `delivery_phases` alongside the detailed 12-phase `phases` checklist, and recorded in `docs/decisions/ADR-002-three-phase-sequential-delivery.md`.

## 2. Foundation — Shared Platform (must precede active scanning)

- [ ] Architecture decisions, threat model, Git/CI, Windows + VS Code setup (`docs/SETUP_GUIDE.md`, `docs/ARCHITECTURE/overview.md`, `docs/decisions/*`).
- [ ] React + TypeScript frontend and FastAPI backend (`STARTER_MANIFEST.json` phases 1–2).
- [ ] Database connection, migrations, backup/restore foundation (`database/DATABASE_DESIGN.md`, `docs/DATABASE_DESIGN.md`).
- [ ] Authentication/local workspace unlock, strong local auth, RBAC on every API operation, CSRF for cookie sessions.
- [ ] Workspace, client/program, and project CRUD; authorization records, rules of engagement, testing window, prohibited actions.
- [ ] Program registry, immutable policy snapshots, policy import/extraction review, diffs, and pause-on-policy-change (`docs/PROGRAM_POLICY_REGISTRY.md`).
- [ ] Central fail-closed scope decision service (`backend/app/policies/*`, `docs/SCOPE_VALIDATION.md`, `docs/SAFE_EXECUTION_BUDGETS.md`).
- [ ] Asset and endpoint inventory with source, timestamps, tags, candidate/approved separation, and scope status (`docs/ASSET_GRAPH_AND_PRIORITIZATION.md`).
- [ ] Job queue, worker, scheduler, status, logs, cancellation, timeout, retry, request budgets, concurrency controls, emergency stop, and policy-change pause.
- [ ] Common test-case, observation, finding, evidence, retest, coverage, and report data models; v3 result classification (`docs/RESULT_CLASSIFICATION.md`).
- [ ] Secret handling (`vault/`), evidence redaction, privacy scan before export, audit logging, structured redacted logs, error handling, and security/scope test framework (`docs/security/data-handling.md`, `docs/TESTING_STRATEGY.md`).
- [ ] UI shell: 18-item sidebar, dashboard, tables, filters, detail pages, dialogs, notifications, global search, project context, and dark/light themes.

**Foundation exit criteria:** a researcher can create an authorized project, import/review a policy, define and validate scope, store assets, create controlled jobs, and prove with automated tests that out-of-scope requests are blocked server-side with zero outbound traffic.

## 3. Phase 1 — Complete Web Application VAPT + Bug Bounty Research

### 1A. Web asset discovery and attack-surface mapping
- [ ] Domain/subdomain inventory, passive DNS/subdomain & certificate transparency imports, DNS records.
- [ ] HTTP/HTTPS probing, redirect chain, virtual-host observations, technology/framework/CMS fingerprinting with confidence.
- [ ] TLS certificate and protocol configuration; sitemap, robots.txt, security.txt, well-known paths.
- [ ] Budgeted in-scope crawler (depth, page, content-type, rate limits), authenticated crawling with explicitly supplied test accounts.
- [ ] URL, route, query parameter, form, input, and JavaScript/source-map inventory; endpoint/parameter extraction from HTML/JS/OpenAPI/GraphQL/Postman.
- [ ] Duplicate endpoint consolidation, endpoint change history, asset graph, and candidate/approval workflow.

### 1B. Web security checks and test-case coverage
- [ ] Implement the full Web vulnerability coverage catalogue in `docs/WEB_VULNERABILITY_CATALOGUE.md` (families A–N).
- [ ] Passive checks first; safe active checks only after project authorization and scope validation.
- [ ] Coverage matrix with unique test IDs/versions, CWE/OWASP mappings, safe vs. prohibited methods, request budgets, side-effect risk, manual verification procedures, false-positive patterns, and 7 coverage states (`docs/COVERAGE_MATRIX.md`).
- [ ] Safe test profiles: passive, low-impact active, authenticated, manual-only; per-check enable/disable, dry-run previews, rate limits, timeouts, impact warnings.
- [ ] Every check produces a structured observation with request/response references, confidence, verification state, and v3 result classification; scanner suspicion never equals confirmed vulnerability.

### 1C. Authenticated web testing & manual workbench
- [ ] Authentication profiles, named test identities/roles/tenants, OS-backed/encrypted secret store (or disclosed runtime-only limitation), expiry/rotation/revocation, redaction everywhere (`docs/AUTHENTICATION_PROFILES.md`).
- [ ] Authorization matrix (`actor × role × tenant × object ownership × action`) with researcher-supplied test objects; side-by-side masked comparison.
- [ ] Workflow recorder (Playwright) with capture-time secret masking, scope-bound replay approvals, dry-run previews.
- [ ] HTTP request/response editor and repeater with scope preflight, request budget, history, response diff, parameter inventory, saved requests, notes/checklists, and finding linking.
- [ ] Imported HAR, supported Burp/ZAP exports, Nmap XML, and scanner JSON: validated, sanitized, scope-checked, never auto-replayed.

### 1D. Web finding quality, reportability and reporting
- [ ] Web finding templates mapped to CWE and OWASP categories; 24+ required finding fields (`docs/workflows/finding-lifecycle.md`, `docs/WEB_VULNERABILITY_CATALOGUE.md` §N).
- [ ] Correlation/deduplication by root cause, endpoint, parameter, stack trace, and response signature; researcher confirmation required before merge/split.
- [ ] Manual verification, confidence workflow, CVSS 4.0 vector/score/rationale plus business severity, documented manual override.
- [ ] Policy snapshot reportability guidance (`Likely eligible`, `Likely excluded`, `Unclear`) with reason and reference; reportability guardrail (`docs/RESULT_CLASSIFICATION.md`).
- [ ] Evidence vault with encryption, SHA-256 integrity, redaction, provenance, and export privacy scan (`docs/security/data-handling.md`).
- [ ] Technical/executive reports, evidence appendix, remediation roadmap, retest workflow, assessment comparison, and attack-surface change report; drafts until manual review; no auto-submission.
- [ ] Isolated local Research Academy (`docs/RESEARCH_ACADEMY.md`).

**Phase 1 exit gate:** a researcher can select an approved program, review its policy, approve scope, create authorized test identities, discover assets without silently authorizing them, build a coverage-aware plan, run safe web checks, manually verify results, prepare redacted evidence, assess reportability, and export a reproducible report. Every catalogue family has a documented coverage status (`implemented`, `manual_workflow`, `planned`, `intentionally_excluded`).

## 4. Phase 2 — Complete API VAPT

- [ ] OpenAPI/Swagger JSON/YAML import, validation, and versioning; Postman collection import where format support is reliable.
- [ ] Endpoint, method, parameter, schema, content-type, and authentication inventory; REST API workbench and saved request collections.
- [ ] GraphQL endpoint and schema/configuration review where explicitly authorized.
- [ ] Authentication and token lifecycle review; object-level (BOLA) and function-level (BFLA) authorization test matrices.
- [ ] Role, tenant, and ownership comparisons using approved test identities; mass assignment, excessive data exposure, property-level authorization.
- [ ] Input validation, safe rate/resource-control review, replay/idempotency/workflow checks, CORS/HTTP method/content-type/cache/header checks.
- [ ] API versioning, deprecated endpoints, inventory drift; API-specific findings, evidence, coverage, reports, and regression fixtures.
- [ ] Import/normalize supported API scanner output without treating imported alerts as confirmed.

**Phase 2 exit gate:** an authorized API assessment can be defined from a specification or approved endpoint inventory, tested safely, manually verified, evidenced, prioritized, retested, and reported using the shared platform.

## 5. Phase 3 — Complete Network VAPT

- [ ] Explicit IP/CIDR authorization and exclusions; separately enabled per project.
- [ ] Authorized host discovery with explicit rate and time limits; TCP port/service discovery through a fixed reviewed Nmap adapter.
- [ ] Service/version inventory and exposure mapping; TLS checks for discovered services; network service configuration review and researcher-entered observations.
- [ ] Firewall/security-group rule review workspace and evidence; segmentation/reachability test planning with only approved low-impact checks.
- [ ] Nmap XML import, normalization, deduplication, and scan comparison; network findings linked to host, port, service, evidence, CVSS rationale, remediation.
- [ ] Network report section and combined Web/API/Network assessment report; job safety controls, cancellation, request budgets, and audit events.

**Phase 3 exit gate:** an authorized network assessment can inventory in-scope hosts/services, document configuration exposures, validate observations safely, and deliver a traceable report without exceeding approved IP/CIDR scope.

## 6. Later Controlled Extensions

Mobile application assessment (Android/iOS), source-code review/SAST, cloud configuration review, CI/CD, team collaboration, issue trackers, CVE/CWE/CVSS feeds, notifications, and managed deployment — **only after** their threat models and acceptance criteria are defined (`docs/INTEGRATION_ADAPTERS.md`).

## 7. Cross-Phase Release Gates

- [ ] No scanner or integration can bypass the central scope policy.
- [ ] Redirects, DNS changes, discovered children, and imported targets are re-evaluated against scope.
- [ ] Every job stores the exact scope snapshot, configuration, tool/ruleset versions, and request budget used.
- [ ] Every finding retains source, test/check ID, timestamp, confidence, evidence lineage, and policy reference.
- [ ] No raw secrets, passwords, session tokens, or unnecessary personal data in logs/evidence/reports.
- [ ] Tool failures, timeouts, and cancellation do not corrupt project data.
- [ ] Tests cover in-scope, out-of-scope, expired-scope, conditional-scope, redirect, DNS-change, ambiguous-scope, and policy-change cases.
- [ ] Documentation and user-facing coverage status are updated with every release; no misleading "100% secure" score.

## 8. Professional Quality and Researcher Principles

Definition of done and release acceptance: `docs/workflows/assessment-workflow.md` §7 and `CONTRIBUTING.md` §4. Researcher operating principles: read policy first; confirm scope and exclusions; use only permitted accounts/data; prefer minimal reversible proof; stop once impact is shown; treat alerts as hypotheses; record preconditions/role/request/response/impact; never exceed limits or claim theoretical impact as demonstrated; respect privacy/disclosure; keep learning in controlled labs; accept that some bugs require human creativity (`docs/RESEARCH_ACADEMY.md`).
