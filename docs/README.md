# Documentation

## PURPOSE
The `docs/` folder is the source of truth for product intent, architecture, data design, API contracts, security guarantees, scope enforcement rules, delivery planning, testing approach, and operator/user instructions. It allows contributors to reason about the platform consistently before writing code and gives operators safe setup/run procedures.

## WHAT GOES HERE
- `PRODUCT_REQUIREMENTS.md` — functional and non-functional requirements: personas (researcher, team lead, admin), engagement lifecycle, modules, SLAs, RBAC matrix, and acceptance criteria.
- `SYSTEM_ARCHITECTURE.md` — component diagram and explanation of frontend, API, worker/broker, database, cache, storage, and external tool adapters; trust boundaries and failure modes.
- `DATABASE_DESIGN.md` — full schema design, relationships, indexing, retention, and migration policy (complements `database/DATABASE_DESIGN.md`).
- `API_DOCUMENTATION.md` — `/api/v1` endpoint catalog with auth requirements, request/response schemas, error codes, pagination, and rate-limit semantics.
- `SECURITY_MODEL.md` — threat model, RBAC/ABAC rules, secret management, encryption at rest/in transit, MFA, session policy, logging/monitoring, and least-privilege execution of scanners.
- `SCOPE_VALIDATION.md` — canonical rules for scope parsing, inclusion/exclusion precedence, DNS rebinding and redirect re-validation, authorization proof, and rate limiting (implemented in `backend/app/policies/`).
- `DEVELOPMENT_ROADMAP.md` — phased delivery milestones and dependencies across modules.
- `TESTING_STRATEGY.md` — unit, integration, security, and scope-validation test plans, fixtures, and CI gates.
- `USER_GUIDE.md` — researcher/admin workflows: creating a project, confirming scope, running recon/VAPT modules, triaging findings, uploading/redacting evidence, and exporting reports.
- `SETUP_GUIDE.md` — prerequisites, environment configuration, local and Docker installation steps, database migrations, and vault setup.
- `RUN_GUIDE.md` — starting/stopping services, running Celery workers, troubleshooting logs, backups, and upgrade procedures.
- `THREE_PHASE_ROADMAP.md` — v2/v3 sequential delivery plan: Foundation → Phase 1 Web VAPT + Bug Bounty Research → Phase 2 API VAPT → Phase 3 Network VAPT, with exit gates (complements `DEVELOPMENT_ROADMAP.md` and `STARTER_MANIFEST.json`).
- `STEP_BY_STEP_BUILD_GUIDE.md` — granular, file-by-file implementation guide expanding the 8-step Final Implementation Strategy and 12 phases into sub-steps, interfaces, test commands, and hard security gates (no scanners before Step 5).
- `WEB_VAPT_ENGINE.md` — advanced Web VAPT detection architecture: official OWASP Top 10:2025 (A01–A10) and Top 10:2021 (A01–A10) mappings, complete bug-class detector matrix (families A–N), safe step-by-step detection methodology, false-positive filtering, and acceptance gates.
- `ADVANCED_BUG_CLASS_SUPPLEMENT.md` — 16 modern high-value reportable classes (prototype pollution, web cache poisoning/deception, XS-Leaks, CSS injection, SSI/ESI, XSSI/JSONP, HTTP/2–3 desync, host-header poisoning, GraphQL amplification, dangling DNS/subdomain takeover, advanced OAuth/OIDC), with safe validation, CWE/OWASP mapping, and reportability guidance; plus Web/API/Network completeness statement.
- `PROGRAM_POLICY_REGISTRY.md` — v3 program intelligence: policy text/snapshots, extraction review, immutable snapshots/diffs, policy-change job pausing, program-specific reportability guidance.
- `BOUNTY_PLATFORM_PLAYBOOK.md` — practical HackerOne / Intigriti / Bugcrowd / private program operating guide: policy snapshot workflow, platform field mapping, step-by-step safe submission process, what actually helps earn bounties, and honest limitations.
- `SAFE_EXECUTION_BUDGETS.md` — v3 central control plane, budget keys, SSRF-resistant outbound broker, prohibited capabilities, and decision logging.
- `AUTHENTICATION_PROFILES.md` — v3 named test identities, encrypted/runtime-only secret handling, authorization comparison matrix, and workflow recorder.
- `COVERAGE_MATRIX.md` — v3 seven-state coverage matrix, test catalogue metadata, endpoint × role × family view, honest reporting (no "100% secure" score).
- `WEB_VULNERABILITY_CATALOGUE.md` — v2 §3.5.1 master Phase 1 checklist (families A–N) with v3 reportability metadata and coverage status tracking.
- `RESULT_CLASSIFICATION.md` — v3 mandatory 10-part result taxonomy, reportability guardrail, and pre-export quality gate.
- `ASSET_GRAPH_AND_PRIORITIZATION.md` — v3 asset graph, candidate/approval separation, change detection, and explainable research prioritization.
- `RESEARCH_ACADEMY.md` — v3 isolated Lab Mode, guided paths, report practice, and AI assistance boundaries.
- `INTEGRATION_ADAPTERS.md` — v2/v3 modular versioned adapters, untrusted import handling, and export formats.
- `architecture/` — `README.md` and `overview.md` (component boundaries, control plane, storage, local-first deployment).
- `workflows/` — `README.md`, `assessment-workflow.md`, `finding-lifecycle.md` (end-to-end assessment and finding lifecycle).
- `security/` — `README.md`, `scope-enforcement.md`, `data-handling.md` (control plane, secrets/evidence/privacy, threat model).
- `decisions/` — `README.md` and `ADR-001` through `ADR-003` (architecture decision records).
- `README.md` — this documentation index.

Root-level `CHANGELOG.md` and `CONTRIBUTING.md` track user-visible changes and coding/testing conventions.

## CONCEPT/LOGIC
- **Input**: requirements from stakeholders, design decisions from `config/`, enforced behaviors in `backend/app/*`, and UI workflows in `frontend/src/features/*`.
- **Process**: each document is reviewed against the implementation during each phase; security-critical behavior (scope checks, authz, redaction) is specified here first and then verified in `backend/tests/security/` and `backend/tests/scope/`.
- **Output**: unambiguous contracts for developers, testers, and operators; onboarding material for new contributors.
- **Validations / security rules**: docs must never contain live credentials, real target lists, or real finding data; examples use synthetic domains (`example.com`, `lab.local`); security model must explicitly state authorized-use-only policy and deny-by-default scope behavior.

## HOW IT CONNECTS
- Drives implementation in `frontend/`, `backend/`, `config/`, and `infra/`.
- `SCOPE_VALIDATION.md` is the specification for `backend/app/policies/*` and `backend/tests/scope/*`.
- `API_DOCUMENTATION.md` mirrors `backend/app/api/routes/*` and is consumed by `frontend/src/services/api.ts`.
- `SETUP_GUIDE.md` / `RUN_GUIDE.md` correspond to `scripts/*` and `infra/docker-compose*.yml`.
- `DATABASE_DESIGN.md` and `database/DATABASE_DESIGN.md` must stay synchronized with `backend/app/models/*` and `backend/migrations/`.

## EXAMPLE FLOW
1. A new scope rule (e.g., redirect chain re-validation) is specified in `SCOPE_VALIDATION.md` and `SECURITY_MODEL.md`.
2. It is implemented in `backend/app/policies/redirect_validator.py` and configured via `config/app.json`.
3. `backend/tests/scope/` adds unit/integration tests proving out-of-scope redirects are blocked before any request is sent.
4. `API_DOCUMENTATION.md` documents the resulting error code, and `USER_GUIDE.md` explains what the researcher sees in `frontend/src/features/scope/AuthorizationStatus.tsx`.
5. `RUN_GUIDE.md` is updated if operators need new environment variables in `.env.example`.
