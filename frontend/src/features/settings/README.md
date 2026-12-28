# Settings

## 1. PURPOSE

This feature folder holds **user-, workspace-, and engagement-level configuration** for BugHunter Pro. It governs how the platform behaves operationally (workspace details, defaults, notifications, UI preferences) and, most importantly, how it enforces security controls (MFA, session timeout, password policy, authorization-proof requirements, rate-limit defaults, redaction approval rules).

Settings are authoritative only when persisted by the backend (`backend/app/api/routes/settings.py`, `backend/app/auth/`, `backend/app/policies/`). The browser never stores security decisions locally and never relaxes backend scope, exclusion, authorization, or rate-limit enforcement.

## 2. WHAT GOES HERE

- `README.md` — This architecture and implementation guide for the Settings feature.
- `GeneralSettings.tsx` — Workspace and profile configuration: workspace/program name, engagement metadata, default scope/program selection, authorization-proof reference and expiry reminders, timezone, language/locale, retention policies, and data-export defaults.
- `SecuritySettings.tsx` — Security control management: MFA enrollment/verification and recovery codes (`backend/app/auth/mfa.py`), password policy and rotation (`auth/password.py`, `auth/password_reset.py`), session timeout and idle invalidation, token lifetime/refresh rules (`auth/tokens.py`), API key management, redaction-approval requirements, and policy defaults for authorization proof, exclusion checks, and scan/manual-request rate limits.
- `NotificationSettings.tsx` — Alerting and delivery configuration: channels (in-app, email, webhook), events (scan completion/failure, policy denial, high/critical finding, authorization expiry, evidence redaction approval needed, report ready), severity thresholds, delivery grouping, and quiet hours; webhook secret handling stays server-side.
- `Preferences.tsx` — Personal UI/workflow preferences: default feature view, table density, theme, result pagination, response pretty-print/default view, keyboard shortcuts, and default workbench/scan profiles (always constrained by backend policy limits).

## 3. CONCEPT/LOGIC

**Cross-cutting rules for every component in this folder:**
- **Input:** authenticated user and role, workspace ID, setting keys/values, and re-authentication or MFA challenge for sensitive changes.
  - **Process:** UI submits changes through `frontend/src/services/api.ts` → `backend/app/api/routes/settings.py` (or `auth.py` for MFA/password) → `backend/app/core/permissions.py` for role checks; security-relevant values are persisted and consumed at runtime by `auth/*` and `policies/*`.
  - **Output:** updated configuration, immediate enforcement of security controls, confirmation challenges, and immutable audit events.
  - **Validations / security rules:** the UI **never bypasses backend scope checks**. Settings can tighten but never disable mandatory controls: authorization proof, allowed-scope validation, exclusion checking, redirect validation, rate limiting, evidence redaction, report sanitization, and audit logging are non-optional platform invariants. Only workspace owners/admins may alter workspace security policy; users may change only their own preferences and personal notification settings. MFA changes and session-timeout reductions require current password or MFA re-verification. Secrets/API keys are shown once at creation and stored only in backend vault/config; never persisted in `localStorage`. Every settings mutation is written to `backend/app/audit/logger.py`.

**Component-specific logic:**

- `GeneralSettings.tsx` — **Input:** workspace profile, engagement/program references, default scope, retention and export options.
  - **Process:** validates display metadata client-side for UX; backend verifies workspace ownership, program/authorization linkage (`programs/service.py`, `policies/authorization.py`), and allowed values.
  - **Output:** updated workspace configuration.
  - **Validations:** cannot point a workspace at an unauthorized or expired engagement; retention values must satisfy compliance minimums; changes audit-logged.
- `SecuritySettings.tsx` — **Input:** MFA enrollment (TOTP flow), password change, session timeout (e.g., 15–60 minutes idle and absolute max), token TTL, API-key creation/revocation, two-person evidence redaction approval toggle, and policy defaults for scan/workbench rate limits.
  - **Process:** `auth/mfa.py` generates/verifies secrets and recovery codes; `auth/tokens.py` enforces issued token lifetime and revocation; `policies/rate_limits.py` clamps any configured thresholds to safe maxima.
  - **Output:** MFA state, active sessions with revoke controls, effective security policy summary.
  - **Validations:** MFA cannot be disabled without re-authentication; session timeouts cannot exceed the workspace maximum; weaker policy values are rejected server-side; all security changes trigger audit events and may invalidate existing sessions/tokens.
- `NotificationSettings.tsx` — **Input:** channel selection, event subscriptions, severity filters, webhook URL/secret reference.
  - **Process:** backend validates channel ownership, webhook URL allowlist/SSRF safety, and delivers via Celery jobs (`jobs/queue.py`); in-app events may use `services/websocket.service.ts`.
  - **Output:** saved subscription matrix and test-notification result.
  - **Validations:** webhook secrets are vaulted and never echoed; out-of-scope or internal-network webhook URLs are blocked; critical security events (policy denials, authorization expiry) cannot be fully muted for admins.
- `Preferences.tsx` — **Input:** per-user UI and default-profile settings.
  - **Process:** persisted via `api/routes/settings.py` and loaded into app state/providers (`frontend/src/app/providers.tsx`).
  - **Output:** personalized interface behavior.
  - **Validations:** preferences are user-scoped; custom scan/workbench profiles are capped by backend `policies/rate_limits.py` and cannot override scope/exclusion rules; no credentials or tokens stored in browser preferences.

## 4. HOW IT CONNECTS

- `features/settings/GeneralSettings.tsx` → `services/api.ts` → `backend/app/api/routes/settings.py` + `backend/app/api/routes/workspaces.py` → `backend/app/workspaces/service.py` + `backend/app/programs/service.py` → `backend/app/audit/logger.py`.
- `features/settings/SecuritySettings.tsx` → `api/routes/settings.py` + `backend/app/api/routes/auth.py` → `backend/app/auth/mfa.py` + `auth/password.py` + `auth/tokens.py` + `auth/service.py` + `backend/app/core/security.py` → runtime enforcement in `backend/app/policies/authorization.py`, `policies/rate_limits.py`, `backend/app/evidence/redaction.py`, `backend/app/core/middleware.py`; all changes → `audit/logger.py` → `features/audit`.
- `features/settings/NotificationSettings.tsx` → `api/routes/settings.py` → `backend/app/core/permissions.py` + `backend/app/jobs/queue.py`; live in-app alerts via `services/websocket.service.ts`.
- `features/settings/Preferences.tsx` → `api/routes/settings.py` → `frontend/src/app/providers.tsx` / `frontend/src/store/`; default profiles feed `features/workbench` and `features/api-vapt` / `features/network-vapt`, still bounded by `policies/*`.
- Authorization/scope source data shown here comes from `features/scope` → `backend/app/api/routes/scope.py`.

## 5. EXAMPLE FLOW

1. An admin opens `SecuritySettings.tsx`, enables MFA via `auth/mfa.py`, sets a 30-minute idle session timeout, and configures two-person approval for evidence redaction.
2. Backend requires re-authentication, validates values against workspace security maxima (`auth/tokens.py`, `policies/rate_limits.py`), persists the policy, invalidates stale sessions, and writes events to `audit/logger.py`.
3. In `GeneralSettings.tsx`, the admin attaches the signed engagement authorization proof and sets the default in-scope program, which `policies/authorization.py` and `policies/scope_validator.py` read before any scan or manual request.
4. A researcher updates `Preferences.tsx` with a preferred workbench response view; backend stores it in user settings and `providers.tsx` applies it on load, without changing any policy control.
5. In `NotificationSettings.tsx`, the admin subscribes to `POLICY_DENIED` and `AUTHORIZATION_EXPIRING` events; delivery is queued via `jobs/queue.py` and in-app alerts stream over `websocket.service.ts`.
6. All settings changes appear in `features/audit/AuditLogs.tsx` with actor, timestamp, old/new values (redacted), and result.
