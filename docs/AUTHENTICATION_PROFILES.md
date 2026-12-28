# Authenticated Web Testing & Multi-Account Research (v3 §19)

## 1. Purpose

Authenticated testing is a **Phase 1 capability from the first release**. Many web and API issues are only observable across roles, tenants, and object ownership boundaries; the platform must support named, authorized test identities without mishandling real credentials.

## 2. Authentication Profiles

- Researcher-approved browser login workflows (Playwright) and permitted session-state imports.
- Multiple named test identities with role, tenant, permission level, and label (anonymous, low-privilege, higher-privilege, admin).
- Secrets stored in an OS-backed/encrypted secret store where available (`vault/`, encrypted `auth_profiles`); otherwise runtime-only secrets with the limitation clearly disclosed in the UI.
- Expiry, rotation, revocation, and deletion of profiles; session-expiry and token-rotation detection.
- **Never** log passwords, cookies, `Authorization` headers, refresh tokens, CSRF secrets, or private keys. Redact from screenshots, HAR, request/response evidence, exports, crash logs, and reports.
- Never collect real users' credentials; auto-create accounts only if program policy permits and the researcher explicitly confirms.

Data model: `auth_profiles`, `test_identities` in `database/DATABASE_DESIGN.md`; implementation in `backend/app/auth/*`, `frontend/src/features/settings/*`, `frontend/src/features/workbench/*`.

## 3. Identity & Authorization Comparison Matrix

Define an `actor × role × tenant × object ownership × action` matrix **before** running tests, recording expected decisions and preconditions. Compare anonymous, authenticated, low-privilege, and higher-privilege views using only authorized test accounts; track which identity generated every request (`identity_context` on endpoints/observations/findings). Provide safe side-by-side response comparison with sensitive values masked. Use **researcher-supplied test objects** — never enumerate private records of real users.

Backend support: `backend/app/scanners/web/idor.py`, `scanners/web/authentication.py`, `scanners/web/session.py`, `scanners/api/{authentication,authorization,bola}.py`, `workbench/request_handler.py`; UI in `frontend/src/features/web-vapt/IDORAnalysis.tsx`, `AuthenticationTesting.tsx`, `SessionTesting.tsx`, `frontend/src/features/workbench/*`.

## 4. Workflow Recorder

- Record approved browser journeys (Playwright), masking secrets **at capture time**.
- Bind replayable workflows to a project and scope snapshot; require review before state-changing actions.
- Provide dry-run request previews and stop on unapproved actions or destinations (`policies/*` control plane applies to every navigation/replay).
- Preserve provenance (test ID, identity, timestamp, tool version) and link to endpoints/findings/evidence.

## 5. Security Rules
Every replay/navigation passes `backend/app/policies/*`; imported session states and HAR files are untrusted (sanitize and scope-check, never auto-replay); no high-impact or state-changing workflow runs without explicit researcher approval and program permission.
