# Contributing to AutoVAPT Professional

## 1. Ground Rules

AutoVAPT is a security-sensitive platform for **authorized testing only**. Every contribution must preserve fail-closed scope enforcement, secret redaction, auditability, and honest reporting. Never add destructive payloads, DoS/stress capabilities, credential stuffing, uncontrolled brute force, auto-submission to bug bounty programs, or claims of guaranteed findings/bounties.

## 2. Development Workflow (Windows 10/11 + VS Code)

1. Read `docs/PRODUCT_REQUIREMENTS.md`, `docs/SECURITY_MODEL.md`, `docs/SCOPE_VALIDATION.md`, `docs/architecture/overview.md`, and `docs/THREE_PHASE_ROADMAP.md`.
2. Set up the environment using `docs/SETUP_GUIDE.md`; run services with `docs/RUN_GUIDE.md`.
3. Work in the active phase only (Foundation → Phase 1 Web → Phase 2 API → Phase 3 Network).
4. Update the affected folder `README.md`, API doc, database doc, and ADRs **in the same milestone as the code**.
5. Add unit, integration, scope-bypass, and security tests plus UI loading/empty/success/error states.
6. Run the full suite (`docs/TESTING_STRATEGY.md`) before opening a pull request.

## 3. Coding Conventions

- **Frontend:** React + TypeScript strict mode, Vite, Tailwind CSS + accessible component library, feature-based folders under `frontend/src/features/*`, dark-first + light theme, no secrets in `VITE_*` variables, never direct target requests or local tool execution from the browser, auto-escape untrusted content.
- **Backend:** Python + FastAPI + Pydantic, SQLAlchemy + Alembic migrations, thin routes delegating to domain services, `workspace_id` filter on every query, parameterized queries, fixed reviewed integration adapters with allowlisted arguments (no shell interpolation), timeouts/concurrency caps/cancellation.
- **Policies:** every outbound request and redirect/DNS resolution calls `backend/app/policies/*`; deny wins; decisions logged with policy snapshot ID.
- **Secrets:** environment variables or `vault/` only; never commit `.env`, keys, cookies, tokens, or real customer data. Fixtures use local mock targets, `example.com`, and RFC 5737 ranges.

## 4. Definition of Done (per feature)

- [ ] Purpose and limitations documented; folder README and docs updated.
- [ ] Scope enforcement integrated and tested (positive + negative cases, zero forbidden traffic).
- [ ] Unit tests for core logic; integration tests for DB/queue/tool adapters; security tests for auth/RBAC/CSRF/SSRF/path traversal/uploads/tenant isolation.
- [ ] Evidence reproducible and redacted; timeout/cancellation/failure safe; uncertainty visible.
- [ ] UI accessible with loading/empty/success/error states; no secrets displayed.
- [ ] Audit events for sensitive operations; versions traceable; no unresolved critical security issues.
- [ ] Demo against a deliberately vulnerable local lab or controlled fixture.

## 5. Commit and Review Checklist

- Conventional commit messages (`feat:`, `fix:`, `docs:`, `test:`, `chore:`, `security:`).
- No secrets, real target data, or generated reports in commits.
- CI green: lint, typecheck, unit, scope, integration, security, dependency/secret scan, build.
- Reviewers verify scope-safety and documentation alignment before approval.

See `docs/decisions/` for architectural decisions and `docs/workflows/` for lifecycle rules.
