# Authentication

## 1. PURPOSE

`frontend/src/features/auth` owns every unauthenticated and account-security screen in BugHunter Pro: login, registration, email verification, password recovery/reset, and multi-factor authentication (MFA/TOTP). It is the gatekeeper that establishes the user identity consumed by all other `frontend/src/features/*` modules and by `frontend/src/app/routes.tsx` route guards. Because BugHunter Pro controls authorized security testing tools, weak authentication here would expose scan orchestration and findings; this module therefore enforces strict token hygiene, short-lived credentials, MFA challenges, and explicit error handling, while relying on `backend/app/auth/*` as the authoritative source of truth.

## 2. WHAT GOES HERE

`README.md` — this module guide covering structure, contracts, security rules, and backend integration.

Subdirectories:
- `pages/` — six top-level screens: `Login.tsx`, `Register.tsx`, `ForgotPassword.tsx`, `ResetPassword.tsx`, `VerifyEmail.tsx`, `MFA.tsx`, plus its own `README.md`.
- `components/` — auth-only reusable UI (currently empty; see `components/README.md` for the exact file contract: `AuthLayout.tsx`, `AuthFormField.tsx`, `PasswordStrength.tsx`, `MfaCodeInput.tsx`, `AuthAlert.tsx`).
- `services/` — auth API/session client helpers (currently empty; see `services/README.md`: `authApi.service.ts`, `token.service.ts`, `session.service.ts`).
- `types/` — TypeScript contracts shared by pages, components, and services (currently empty; see `types/README.md`: `auth.types.ts`, `mfa.types.ts`, `password.types.ts`, `index.ts`).

There are no `.tsx`/`.ts` files directly in `auth/`; all implementation is organized into the four subfolders above.

## 3. CONCEPT/LOGIC

**Input** — email, password, display name, one-time email verification code or signed token link, password-reset token from URL query params, and a 6-digit TOTP code or recovery code.

**Process** — `Login.tsx` submits credentials to the auth service; the backend (`backend/app/auth/service.py`, `password.py`, `tokens.py`) verifies the Argon2/bcrypt hash, issues a short-lived access token plus a rotating refresh token, and returns `mfa_required` when MFA is enabled. `MFA.tsx` completes the challenge with `backend/app/auth/mfa.py`. `Register.tsx` creates an unverified account and triggers `backend/app/auth/email_verification.py`. `ForgotPassword.tsx` requests a single-use, expiring reset link handled by `backend/app/auth/password_reset.py`; `ResetPassword.tsx` validates token expiry and password strength before updating the credential. `VerifyEmail.tsx` consumes the verification token on page load and shows success/expired/resend states.

**Output** — an authenticated session written through `frontend/src/context` (auth provider) and `frontend/src/services/auth.service.ts`, or a localized, non-enumerating error message.

**Validations / security rules**
- Client validation is advisory: email format, minimum password length/entropy, matching confirmation fields, numeric 6-digit TOTP, and non-empty required fields. Server-side rules in `backend/app/auth/schemas.py` and `backend/app/auth/password.py` are authoritative.
- Access token held in memory only; refresh token in an `HttpOnly`, `Secure`, `SameSite=Strict` cookie set by `backend/app/auth/tokens.py` and protected by `backend/app/core/middleware.py`. Never store bearer tokens or MFA secrets in `localStorage`/`sessionStorage`, query strings, or logs.
- Generic auth failure messages ("Invalid credentials") prevent account enumeration on login and forgot-password; `ForgotPassword.tsx` always shows the same confirmation regardless of whether the email exists.
- Password reset tokens are single-use and short-lived (e.g. 15–30 min); `ResetPassword.tsx` checks expiry and offers a resend flow, and `backend/app/auth/password_reset.py` invalidates the token and existing sessions after use.
- MFA TOTP verification enforces rate limiting/skew window on the backend; only a limited number of attempts before lockout; recovery codes are one-time.
- All auth pages render text via React escaping (no `dangerouslySetInnerHTML`), reject `javascript:`/`data:` return URLs after login, and surface loading/disabled submit states to avoid duplicate requests.
- Every auth event is recorded by `backend/app/audit/logger.py` without logging passwords, tokens, or TOTP codes.

## 4. HOW IT CONNECTS

- `pages/*.tsx` -> `auth/services/*` -> `frontend/src/services/auth.service.ts` -> `frontend/src/services/api.ts` -> `POST /api/v1/auth/*` in `backend/app/api/routes/auth.py` (registered via `backend/app/api/router.py`).
- Backend domain: `backend/app/auth/service.py`, `tokens.py`, `password.py`, `mfa.py`, `email_verification.py`, `password_reset.py`, `schemas.py`, `models.py`; persistence in `backend/app/models/user.py` via `backend/app/core/database.py`.
- Session state: `frontend/src/context/README.md` (auth provider) and `frontend/src/store/README.md`; route protection in `frontend/src/app/routes.tsx` and `frontend/src/app/providers.tsx`.
- Shared UI: `frontend/src/components/common/Input.tsx`, `Button.tsx`, `Loader.tsx`, `Modal.tsx`; `frontend/src/components/layout/MainLayout.tsx` is bypassed for unauthenticated pages.
- Protection: `backend/app/core/security.py`, `middleware.py`, `permissions.py`, `exceptions.py`; `backend/app/policies/rate_limits.py`; `backend/app/audit/logger.py`.
- Post-login destination: `frontend/src/features/dashboard/Dashboard.tsx` with active workspace from `frontend/src/features/workspaces/*`.

## 5. EXAMPLE FLOW

1. User visits `/login` (routed by `frontend/src/app/routes.tsx`) and enters email + password in `auth/pages/Login.tsx`; client validates format and disables the button while submitting.
2. `auth/services/authApi.service.ts` calls `POST /api/v1/auth/login` via `frontend/src/services/api.ts`; `backend/app/api/routes/auth.py` delegates to `backend/app/auth/service.py` and verifies the hash with `backend/app/auth/password.py`.
3. If MFA is enabled, response returns `mfa_required: true` with a short-lived challenge token; `Login.tsx` navigates to `auth/pages/MFA.tsx`.
4. User enters the 6-digit TOTP from `MFA.tsx`; `POST /api/v1/auth/mfa/verify` is validated by `backend/app/auth/mfa.py` against `backend/app/models/user.py` with rate limiting and replay protection.
5. On success, `frontend/src/services/auth.service.ts` stores the access token in memory, relies on the `HttpOnly` refresh cookie, updates the auth context, and records the login in `backend/app/audit/logger.py`.
6. User is redirected to `features/dashboard/Dashboard.tsx`; on 401, `api.ts` attempts a single silent refresh via `POST /api/v1/auth/refresh` before logging out.
7. For recovery, `ForgotPassword.tsx` -> `POST /api/v1/auth/password-reset/request` -> emailed link -> `ResetPassword.tsx` -> `POST /api/v1/auth/password-reset/confirm` with token expiry check; `backend/app/auth/password_reset.py` revokes prior sessions.
