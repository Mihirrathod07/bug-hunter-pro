# Auth Pages

## 1. PURPOSE

`frontend/src/features/auth/pages` contains the six full-screen route targets for BugHunter Pro's identity lifecycle: signing in, creating an account, recovering a forgotten password, completing a reset, confirming an email address, and answering an MFA challenge. These pages are the user-facing entry point to a platform that authorizes vulnerability scanning, so they prioritize credential safety, clear failure states, and non-enumerating error messages over convenience features like "remember me" in plaintext storage.

## 2. WHAT GOES HERE

All seven files in this folder:

- `README.md` — this specification of page inputs, processes, outputs, validation/security rules, backend connections, and example flows.
- `Login.tsx` — email/password sign-in form, "remember this device" metadata (never stores credentials), forgot-password link, MFA redirect, and post-login redirect to the dashboard or a validated internal return path.
- `Register.tsx` — self-service account creation with display name, email, password, password confirmation, terms/authorization acceptance, and post-registration "check your email" state.
- `ForgotPassword.tsx` — email-only request form with constant-time-looking generic confirmation to avoid account enumeration, cooldown timer, and resend handling.
- `ResetPassword.tsx` — consumes the reset token from the URL, checks expiry/client-side strength, enforces matching new/confirm passwords, submits the new password, and invalidates the session on success.
- `VerifyEmail.tsx` — reads the verification token from the query string on mount, calls the verification endpoint once (guarded against StrictMode double-effect), shows verifying/success/expired/invalid states, and provides resend.
- `MFA.tsx` — 6-digit TOTP/recovery-code challenge with paste support, attempt counter/lockout messaging, resend/recovery options, and completion of the pending login session.

## 3. CONCEPT/LOGIC

**Login.tsx**
- **Input**: email, password, optional safe `redirect` query parameter, pending MFA challenge ID from prior step.
- **Process**: client-side email/password presence validation -> `POST /api/v1/auth/login` via `features/auth/services/authApi.service.ts` -> if `mfa_required`, stash challenge token in memory and navigate to `MFA.tsx`; otherwise hydrate auth context.
- **Output**: authenticated redirect to `features/dashboard/Dashboard.tsx` or explicit error (`Invalid credentials`, `Account locked`, `Email not verified`).
- **Validations / security rules**: generic errors (no user enumeration); access token in memory, refresh cookie `HttpOnly/Secure/SameSite`; return URL must be a relative in-app path (reject `//evil.com`, `javascript:`); disable submit during request; no password echoed to DOM/logs.

**Register.tsx**
- **Input**: name, email, password, confirm password, acceptance of acceptable-use/authorized-testing terms.
- **Process**: password strength meter -> `POST /api/v1/auth/register` -> show verification-sent screen with resend action.
- **Output**: created unverified user + verification email.
- **Validations / security rules**: password policy from `backend/app/auth/password.py` (length, complexity, breach check); confirm match; terms required; no automatic login before email verification; duplicate email handled without leaking account existence where policy requires.

**ForgotPassword.tsx**
- **Input**: email address.
- **Process**: `POST /api/v1/auth/password-reset/request`; show identical success message whether or not the email exists; enforce cooldown/resend throttle.
- **Output**: generic confirmation + resend timer.
- **Validations / security rules**: rate limited by `backend/app/policies/rate_limits.py`; no token or user existence in response; no email content rendered from user input.

**ResetPassword.tsx**
- **Input**: reset token from URL, new password, confirm password.
- **Process**: validate token shape, check expiry via backend response, `POST /api/v1/auth/password-reset/confirm`; on success redirect to `Login.tsx` with a neutral notice.
- **Output**: updated password + invalidated prior sessions.
- **Validations / security rules**: single-use short-lived token enforced by `backend/app/auth/password_reset.py`; expired/used token shows dedicated expired state with "request new link"; password strength + confirmation match; never log the token.

**VerifyEmail.tsx**
- **Input**: verification token in URL query/hash.
- **Process**: on mount, call `POST /api/v1/auth/verify-email` exactly once (ref/effect guard); render pending, verified, expired, or invalid state; optional resend.
- **Output**: verified account ready for login.
- **Validations / security rules**: token single-use and expiring (`backend/app/auth/email_verification.py`); no auto-login from an emailed link; no HTML injection from query params.

**MFA.tsx**
- **Input**: pending challenge token in memory, 6-digit TOTP or one-time recovery code.
- **Process**: digit-only input with auto-advance/paste -> `POST /api/v1/auth/mfa/verify` -> complete session issuance via `features/auth/services/auth.service.ts` contract.
- **Output**: authenticated session or locked-out/error state.
- **Validations / security rules**: TOTP skew/rate limiting and replay protection in `backend/app/auth/mfa.py`; attempt cap; challenge token expires quickly; failure message does not reveal whether TOTP or recovery code was closer to valid; secret never sent to the browser.

All pages use `frontend/src/components/common/Input.tsx`, `Button.tsx`, `Loader.tsx`, `Modal.tsx`, `frontend/src/features/auth/components/*`, and render loading, empty, and error states explicitly. All strings are escaped React text — no `innerHTML`/`dangerouslySetInnerHTML`.

## 4. HOW IT CONNECTS

- Routes: `frontend/src/app/routes.tsx` mounts these pages outside `frontend/src/components/layout/MainLayout.tsx`; `frontend/src/app/providers.tsx` supplies the auth context used by `Login.tsx`, `MFA.tsx`, `VerifyEmail.tsx`, and `ResetPassword.tsx`.
- Auth client layer: `frontend/src/features/auth/services/*` -> `frontend/src/services/auth.service.ts` -> `frontend/src/services/api.ts` (bearer token injection, refresh-on-401, error normalization).
- Auth types: `frontend/src/features/auth/types/*` and `frontend/src/types/README.md`; shared UI: `frontend/src/features/auth/components/*`, `frontend/src/components/common/*`.
- Backend endpoints: `backend/app/api/routes/auth.py` (aggregated in `backend/app/api/router.py`) -> `backend/app/auth/service.py`, `tokens.py`, `password.py`, `mfa.py`, `email_verification.py`, `password_reset.py`, `schemas.py`; user storage via `backend/app/models/user.py` and `backend/app/core/database.py`.
- Cross-cutting: `backend/app/core/security.py`, `middleware.py`, `exceptions.py`, `backend/app/policies/rate_limits.py`, `backend/app/audit/logger.py`.

## 5. EXAMPLE FLOW

1. Unauthenticated user opens `/login`; `frontend/src/app/routes.tsx` renders `Login.tsx`.
2. User submits email/password; `authApi.service.ts` sends `POST /api/v1/auth/login` through `frontend/src/services/api.ts`.
3. `backend/app/api/routes/auth.py` -> `backend/app/auth/service.py` verifies the hash via `backend/app/auth/password.py`; `backend/app/auth/tokens.py` issues a short-lived access token and `HttpOnly` refresh cookie.
4. If MFA is enabled, response is `mfa_required`; `Login.tsx` passes the in-memory challenge to `MFA.tsx`, which calls `POST /api/v1/auth/mfa/verify` -> `backend/app/auth/mfa.py` validates the TOTP code with skew/rate limits.
5. Auth context is updated; user is redirected to `features/dashboard/Dashboard.tsx`, and `backend/app/audit/logger.py` records the successful login.
6. Password recovery alternative: `ForgotPassword.tsx` -> `POST /api/v1/auth/password-reset/request` -> `backend/app/auth/password_reset.py` emails a signed expiring token -> `ResetPassword.tsx` -> `POST /api/v1/auth/password-reset/confirm` -> token consumed, sessions revoked, redirect to `Login.tsx`.
