# BugHunter Pro — Product Requirements

## 1. Product Objective

BugHunter Pro is a **modular, professional bug bounty research and VAPT (Vulnerability Assessment & Penetration Testing) platform** built for authorized security testing. It gives researchers, internal security teams, and engagement leads a single governed workspace to manage the complete lifecycle of a security assessment: from importing a program's policy and scope on platforms such as **HackerOne, Bugcrowd, and Intigriti** (or internal VAPT engagements), through asset discovery and reconnaissance, web/API/network testing and manual exploration, to findings validation, evidence handling, coverage tracking, and report delivery.

The platform is intentionally **authorization-first**: scope and written permission are enforced by the backend before any outbound request leaves the system. It is a research and assessment management tool, not an unrestricted exploitation framework. No component may be used against systems the researcher does not own or have explicit permission to test.

### Success Criteria
- A researcher can import a bug bounty program's policy, scope, exclusions, and rate limits, attach authorization proof, and safely run structured recon/VAPT workflows without leaving the platform.
- Every outbound action is provably gated by backend authorization and scope checks and is traceable in an append-only audit trail.
- Findings are treated as candidates until manually validated, evidence is redacted and integrity-checked, and reports honestly state scope, limitations, and coverage state.
- Teams can isolate workspaces, collaborate on engagements, measure coverage gaps, and produce technical and executive deliverables.

---

## 2. Target Users and Roles

| Role | Responsibilities | Typical Actions |
|---|---|---|
| **Researcher / Tester** | Execute authorized recon and VAPT, validate findings, capture evidence | Import scope, confirm authorization, run scans, use workbench, triage findings, upload/redact evidence |
| **Team Lead / Engagement Manager** | Manage projects, assign members, approve high-impact tests, review reports | Create projects, attach authorization proof, configure program policy, review coverage, export reports |
| **Workspace Admin** | Manage workspace memberships, roles, settings, integrations, audit review | Invite users, change roles, configure tools and rate-limit ceilings, inspect audit logs |
| **Platform Admin / Operator** | Operate infrastructure, secrets, global configuration, retention | Manage `vault/`, deploy containers, monitor `logs/`, configure global safety ceilings |
| **Stakeholder / Client (report consumer)** | Receive validated technical/executive reports | Download RBAC-gated reports (no direct scan controls) |

Role-based access control is implemented in `backend/app/core/permissions.py` and enforced in `backend/app/api/routes/*`. Every query is scoped to the caller's workspace.

---

## 3. Technology Stack

| Layer | Technology | Rationale |
|---|---|---|
| Frontend | React.js + TypeScript + Vite + TailwindCSS | Fast typed SPA with component reuse, strict compile-time contracts, and consistent design system |
| Backend | Python + FastAPI | Async API, Pydantic validation, automatic OpenAPI docs ideal for scanner orchestration |
| Database | PostgreSQL + SQLAlchemy + Alembic | Relational integrity for scope, findings, evidence metadata, and audit rows; versioned schema |
| Job Queue | Redis + Celery | Durable asynchronous scan/report jobs, rate-limit counters, progress/status streaming |
| Infrastructure | Docker + docker-compose | Reproducible dev/prod stacks for frontend, API, worker, broker, and PostgreSQL |
| Storage | Encrypted local/managed object storage (`storage/`) + `vault/` secrets | Evidence confidentiality and secret isolation |
| Outputs | PDF/HTML reports (`reports/`) | Shareable technical and executive deliverables |

---

## 4. Functional Requirements

### 4.1 Authentication & User Management (Phase 2)
- FR-A1: Registration with email verification and strong password policy (Argon2id/bcrypt hashing; no plaintext storage).
- FR-A2: Login with short-lived JWT access tokens and rotating refresh tokens; logout revokes refresh tokens.
- FR-A3: Optional/enforceable TOTP MFA with recovery codes stored encrypted via `vault/` keys.
- FR-A4: Password reset via single-use, time-limited tokens; reset invalidates existing sessions.
- FR-A5: User profile management and admin user listing/status control.
- FR-A6: All auth events (login, failure, MFA challenge, logout, reset) written to `backend/app/audit/`.

### 4.2 Workspaces, Programs, Projects (Phase 3)
- FR-W1: Workspaces own members, roles, programs, projects, assets, findings, evidence, and audit trails; strict tenant isolation.
- FR-P1: Import or create a **program** (HackerOne/Bugcrowd/Intigriti/internal) with its policy document, inclusion/exclusion rules, allowed test types, rate limits, and test windows.
- FR-P2: Parse policy and scope into structured, normalized rules (`programs/policy_parser.py`, `scope_parser.py`).
- FR-P3: Create a **project** (engagement) tied to a program; a project must have an active, unexpired **authorization proof** before it can become `ACTIVE` or run scans.
- FR-D1: Dashboard aggregates assets, findings by severity, running/completed jobs, coverage percentage, and recent activity, filtered by workspace/project.

### 4.3 Authorization & Scope Engine (Phase 4 — Critical Gate)
- FR-S1: Default-deny scope matching for exact host, wildcard domain, URL prefix/path, IP, CIDR, and IP range; exclusions always take precedence.
- FR-S2: Resolve and canonicalize targets including DNS A/AAAA/CNAME; deny loopback, link-local/metadata, and private IPs unless explicitly authorized in scope.
- FR-S3: Verify written authorization proof (ownership, signed program terms, or written authorization) covering target, test type, and time window.
- FR-S4: Re-validate scope, exclusions, authorization, and resolved IP on **every** outbound request and **every** redirect hop; pin connections to validated IPs (DNS-rebinding defense).
- FR-S5: Redis-backed per-target/project/workspace rate limits and concurrency caps; stricter of program policy and global config applies.
- FR-S6: Deny on missing, expired, ambiguous, or out-of-scope input with structured reason codes; every decision audited.
- FR-S7: Scope UI (`frontend/src/features/scope/*`) displays allowed/excluded targets and authorization status but is never authoritative.

### 4.4 Asset Inventory & Recon (Phase 5)
- FR-R1: Maintain an asset inventory of domains, subdomains, IPs, endpoints, technologies, and per-asset history with source/timestamp.
- FR-R2: Async recon jobs: subdomain discovery, DNS enumeration, port discovery, endpoint discovery, JavaScript analysis, technology fingerprinting.
- FR-R3: Job lifecycle (`QUEUED → RUNNING → COMPLETED / FAILED / CANCELLED`), progress streaming, cancellation, and bounded concurrency.
- FR-R4: Every recon probe passes the policy pipeline; discovered assets feed downstream VAPT modules.

### 4.5 Web VAPT (Phase 6)
- FR-V1: Dedicated workflows for XSS (reflected, stored, DOM-based), SQLi (error-based, boolean-blind, time-blind, UNION), CSRF, SSRF, IDOR, authentication, session management, security headers, and configuration review.
- FR-V2: Context-aware, non-destructive payloads by default from `payloads/web/*`; high-impact checks off unless explicitly permitted by proof and confirmed by operator.
- FR-V3: Response analysis with baseline/diff, timing statistics, DOM sink/source traces, and out-of-band SSRF correlation.
- FR-V4: Normalized candidate findings with severity/CVSS/CWE hints, payload, request/response evidence, and affected parameter.

### 4.6 API VAPT (Phase 7)
- FR-API1: Import OpenAPI/Swagger/GraphQL specs and align discovered endpoints with scope badges.
- FR-API2: Endpoint/schema testing, authentication and authorization matrix across provisioned identities, BOLA/IDOR cross-identity object comparison, JWT checks (`alg=none`, algorithm confusion, claim validation), rate-limit probing, and OWASP API Top 10 (2023) mapping.
- FR-API3: Redact captured tokens and PII in all evidence and API responses; cap destructive HTTP verbs and burst probes.

### 4.7 Network VAPT (Phase 8)
- FR-N1: Authorized host discovery, port scanning, service/version detection, CVE/NVT vulnerability assessment, SSL/TLS grading, and service configuration audit.
- FR-N2: Safe allowlisted Nmap/Nuclei profiles (`config/network-vapt.json`), no exploitation or DoS by default, explicit CIDR/port authorization.
- FR-N3: `payloads/network/ssl_checks.json` rules for protocol/cipher/certificate checks.

### 4.8 Manual Testing Workbench (Phase 9)
- FR-M1: Request editor, response viewer, repeater, manual test helpers, and research notes scoped to the workspace.
- FR-M2: Every manual send/replay/fuzz iteration executes `backend/app/workbench/request_handler.py` with the full policy preflight; no direct browser-to-target traffic.
- FR-M3: Ability to promote interesting manual results into findings and attach evidence.

### 4.9 Findings & Evidence (Phase 10)
- FR-F1: Lifecycle `CANDIDATE/NEW → TRIAGED → VALIDATED | FALSE_POSITIVE | DUPLICATE → FIXED`, with validator identity, timestamp, and justification; automated output never auto-validated.
- FR-F2: Severity/CVSS/CWE suggestions, deduplication by fingerprint, and correlation of related findings.
- FR-F3: Evidence upload with MIME/magic-byte/size validation, secret/PII redaction (text and screenshots), encryption at rest in `storage/`, SHA-256 integrity verification, and RBAC-gated download.
- FR-F4: Every status change, upload, and download is audit-logged.

### 4.10 Coverage & Reporting (Phase 11)
- FR-C1: Four-state coverage per `(target, module, check)`: `TESTED`, `NOT_TESTED`, `INCONCLUSIVE`, `NOT_APPLICABLE` with reasons; coverage matrix and gap analysis.
- FR-RP1: Generate technical, executive, and per-finding reports in PDF and HTML using `backend/app/reporting/templates/*`.
- FR-RP2: Include only `VALIDATED` findings by default, redacted evidence, coverage summary, and a mandatory **Scope & Limitations** disclaimer stating no guarantee of discovering every vulnerability or receiving a bounty.

### 4.11 Integrations & Learning Lab (Phase 12)
- FR-I1: Nmap, Nuclei, Burp, ZAP adapters that normalize results into assets/findings and respect policy preflight and safe profiles.
- FR-L1: Vulnerability guides, OWASP learning content, and practice labs emphasizing methodology, manual verification, and responsible disclosure.

---

## 5. Non-Functional Requirements

| Category | Requirement |
|---|---|
| **Security** | All 12 rules in `docs/SECURITY_MODEL.md` are mandatory; deny-by-default; tenant isolation; secrets in `vault/` only; redaction before persistence/export; append-only audit |
| **Performance** | API p95 < 300 ms for CRUD queries; job enqueue < 1 s; workers horizontally scalable with bounded per-target concurrency and rate limits |
| **Reliability** | Idempotent job handling, retries with backoff, cancellation, heartbeat/timeouts, graceful degradation when Redis or external tools fail |
| **Scalability** | Stateless API and worker containers; PostgreSQL indexing on tenant/project/job/finding keys; paginated lists |
| **Usability** | Clear authorization/scope status, honest loading/empty/error states, keyboard-accessible forms, explicit confirmation for high-impact actions |
| **Maintainability** | Feature-based frontend and domain-based backend modules, TypeScript strict mode, typed schemas, detailed module READMEs, versioned migrations |
| **Compliance / Legal** | Authorized-use-only terms in `LICENSE` and reports; no real target/secret data in tests, docs, or fixtures; RFC 5737 / `example.com` synthetic examples only |
| **Observability** | Structured correlation-ID logs in `logs/`, audit events in DB, health/readiness endpoints, job status streaming |

---

## 6. Explicit Product Constraints

1. **Authorization-first:** the platform must refuse to test any asset without ownership or explicit written authorization; scope is validated on the backend before every outbound request.
2. **No guaranteed outcomes:** no scanner or workflow can guarantee discovery of every vulnerability or a bounty; reports and UI must state this limitation.
3. **Candidates, not verdicts:** automated findings require human validation before being reported as confirmed issues.
4. **Non-destructive defaults:** disruptive/high-impact checks are disabled unless explicitly permitted and confirmed.
5. **Honest coverage:** "no findings" is never equivalent to "secure"; inconclusive and not-applicable checks are first-class states.
6. **Privacy by design:** secrets and PII are redacted from evidence, logs, and exports.

---

## 7. Implementation Traceability

Each requirement maps to a phase in `docs/DEVELOPMENT_ROADMAP.md` and a checklist entry in `STARTER_MANIFEST.json`. Module-level implementation guidance (files, logic, connections, flows) lives in the detailed `README.md` inside each folder. Architectural interaction is specified in `docs/SYSTEM_ARCHITECTURE.md`; security enforcement in `docs/SECURITY_MODEL.md` and `docs/SCOPE_VALIDATION.md`; verification in `docs/TESTING_STRATEGY.md`.
