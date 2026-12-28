# Auth Types

## 1. PURPOSE

`frontend/src/features/auth/types` will define the shared TypeScript contracts for authentication requests, responses, MFA challenges, password policies, and error shapes used by `frontend/src/features/auth/pages`, `components`, and `services`. A single typed vocabulary prevents drift between the React login/MFA UI and `backend/app/auth/schemas.py`, and makes it obvious which fields are sensitive (never persisted) and which fields are safe to render.

This folder currently contains only `README.md`. No `.ts` files exist yet; the contracts below describe the files to add when implementation starts.

## 2. WHAT GOES HERE

- `README.md` — this type inventory, field-level contracts, and security notes.

Planned type modules:
- `auth.types.ts` — `LoginRequest { email, password }`, `RegisterRequest { fullName, email, password, confirmPassword, acceptedPolicyVersion }`, `AuthSession { user: UserSummary, accessTokenExpiresAt, mfaEnabled }`, `UserSummary { id, email, fullName, emailVerified, roles, status }`, `VerifyEmailRequest/Response`, `ResendResponse`, `LogoutResponse`.
- `mfa.types.ts` — `MfaChallenge { challengeToken, expiresAt, allowedMethods: ('totp' | 'recovery_code')[] }`, `MfaVerifyRequest { challengeToken, code, method }`, `MfaSetupResponse { otpauthUri, qrCodePngBase64, recoveryCodes }` (setup only displayed once, never stored in browser), `MfaStatus`.
- `password.types.ts` — `ForgotPasswordRequest { email }`, `ForgotPasswordResponse { message }` (intentionally identical for known/unknown emails), `ResetPasswordRequest { token, newPassword, confirmPassword }`, `PasswordPolicy { minLength, maxLength, requireUppercase, requireLowercase, requireDigit, requireSymbol }`, `PasswordStrengthResult { score, checks }`.
- `authErrors.types.ts` — `AuthErrorCode` union (`INVALID_CREDENTIALS`, `MFA_REQUIRED`, `MFA_INVALID`, `MFA_LOCKED`, `TOKEN_EXPIRED`, `TOKEN_INVALID`, `EMAIL_NOT_VERIFIED`, `RATE_LIMITED`, `WEAK_PASSWORD`, `VALIDATION_ERROR`, `NETWORK_ERROR`) and `AuthError { code, message, fieldErrors?: Record<string, string[]>, retryAfterSeconds?: number }`.
- `index.ts` — barrel exports for auth pages/services and `frontend/src/context` auth provider.

## 3. CONCEPT/LOGIC

**Input** — JSON payloads returned by `backend/app/api/routes/auth.py` validated against Pydantic schemas in `backend/app/auth/schemas.py`, plus form values assembled by auth pages.

**Process** — Types are compile-time only (no runtime secrets or validation bypass). Pages use them to type controlled form state and error rendering; `frontend/src/features/auth/services/authApi.service.ts` uses them to type request/response boundaries over `frontend/src/services/api.ts`. `PasswordPolicy` mirrors `backend/app/auth/password.py` for the `PasswordStrength.tsx` preview, while the backend remains authoritative. `AuthError.fieldErrors` maps `422` responses from `backend/app/core/exceptions.py` to `AuthFormField.tsx` inline messages.

**Output** — strongly typed auth DTOs consumed by `Login.tsx`, `Register.tsx`, `ForgotPassword.tsx`, `ResetPassword.tsx`, `VerifyEmail.tsx`, `MFA.tsx`, and `frontend/src/context`.

**Validations / security rules**
- No type may include a persisted refresh token or TOTP shared secret in browser state; `AuthSession` intentionally carries expiry metadata only, not the raw token string.
- `MfaSetupResponse.recoveryCodes` and `otpauthUri` are display-once types: pages must clear them after rendering and never cache them in `frontend/src/store` or `localStorage`.
- `ResetPasswordRequest.token` and `MfaVerifyRequest.challengeToken` are short-lived, single-use fields; types mark them as transient and services clear them after the request settles.
- `AuthError.message` is a safe, server-approved display string rendered as escaped React text; raw backend exception tracebacks or stack details are excluded.
- `ForgotPasswordResponse` deliberately has a single user-neutral message shape to enforce non-enumeration.
- Shared domain entity types (`User`, `Workspace`, `Role`) should be imported from `frontend/src/types/README.md` rather than duplicated here.

## 4. HOW IT CONNECTS

- Imported by: `frontend/src/features/auth/pages/*`, `frontend/src/features/auth/components/*`, `frontend/src/features/auth/services/*`, `frontend/src/context/README.md`, `frontend/src/services/auth.service.ts`.
- Backend schema counterpart: `backend/app/auth/schemas.py`, `backend/app/auth/models.py`, `backend/app/models/user.py`, `backend/app/api/routes/auth.py`.
- Policy counterpart: `backend/app/auth/password.py`, `backend/app/auth/mfa.py`, `backend/app/auth/password_reset.py`, `backend/app/auth/email_verification.py`, `backend/app/auth/tokens.py`.
- Shared frontend types/utilities: `frontend/src/types/README.md`, `frontend/src/utils/README.md`; UI field errors rendered by `frontend/src/components/common/Input.tsx` and `frontend/src/features/auth/components/AuthFormField.tsx`.

## 5. EXAMPLE FLOW

1. `Login.tsx` builds a `LoginRequest` from controlled inputs and calls `authApi.service.ts.login()` typed to return `AuthSession | MfaChallenge`.
2. `backend/app/api/routes/auth.py` serializes the response via `backend/app/auth/schemas.py`; if MFA is enabled, the response matches `MfaChallenge` (not `AuthSession`), so `Login.tsx` routes to `MFA.tsx`.
3. `MFA.tsx` constructs an `MfaVerifyRequest` with the in-memory `challengeToken` and six-digit `code`; on `401`/`429`, `api.ts` normalizes the error into `AuthError` with code `MFA_INVALID` or `MFA_LOCKED` and `retryAfterSeconds`.
4. On success, `AuthSession` populates the auth context (`frontend/src/context`), and no refresh token or TOTP secret exists in any typed browser object.
5. `Register.tsx` uses `PasswordPolicy` to drive `PasswordStrength.tsx`; when the backend rejects a password with `422`, `AuthError.fieldErrors` populates inline field errors and `WEAK_PASSWORD` shows a banner.
6. `ResetPassword.tsx` receives `TOKEN_EXPIRED` after `backend/app/auth/password_reset.py` rejects an expired single-use token, and transitions to the resend state via `ForgotPasswordRequest`.
