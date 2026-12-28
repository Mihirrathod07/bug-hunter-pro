# Auth Services

## 1. PURPOSE

`frontend/src/features/auth/services` will encapsulate all authentication-related client-side API calls and token/session mechanics used by `frontend/src/features/auth/pages`. Concentrating login, registration, email verification, password reset, MFA, refresh, and logout in one place guarantees that no auth page accidentally sends credentials to the wrong endpoint, leaks a token into a URL or `localStorage`, or implements a divergent error-handling strategy. It is the feature-local layer above the shared `frontend/src/services/api.ts` and `frontend/src/services/auth.service.ts` clients.

This folder currently contains only `README.md`; the contracts below define the files to add during implementation without modifying any `.ts` files now.

## 2. WHAT GOES HERE

- `README.md` — this service contract, security rules, and backend mapping guide.

Planned service modules:
- `authApi.service.ts` — typed HTTP wrappers for `POST /api/v1/auth/login`, `/register`, `/logout`, `/refresh`, `/verify-email`, `/verify-email/resend`, `/password-reset/request`, `/password-reset/confirm`, `/mfa/verify`, `/mfa/recovery`; normalizes `400/401/403/422/429` responses into typed error objects without echoing secrets.
- `token.service.ts` — in-memory access-token holder with subscription for `frontend/src/services/api.ts` header injection, expiry estimation from JWT `exp`, single-flight refresh lock (concurrent 401s trigger one refresh), and hard clear on logout; never touches `localStorage`/`sessionStorage`.
- `session.service.ts` — session lifecycle orchestration: `establishSession()` after login/MFA, `restoreSession()` on app boot via refresh cookie, `logout()` with `POST /api/v1/auth/logout` + context reset, and idle-timeout enforcement for sensitive scan views.
- `index.ts` — barrel exports consumed by auth pages and `frontend/src/context` auth provider.

## 3. CONCEPT/LOGIC

**Input** — credential DTOs from `frontend/src/features/auth/types/*`, challenge tokens held in memory, URL-supplied verification/reset tokens, and AbortSignals from page effects.

**Process** — `authApi.service.ts` delegates to `frontend/src/services/api.ts` (base URL `/api/v1`, JSON serialization, `credentials: 'include'` for the refresh cookie, typed responses). `token.service.ts` stores only the short-lived access token in a module-level variable and exposes `getAccessToken()` to the shared client; on 401 it triggers a single-flight refresh through `POST /api/v1/auth/refresh` backed by the `HttpOnly` cookie. `session.service.ts` holds the pending MFA state between `Login.tsx` and `MFA.tsx` in memory (lost on full reload, forcing re-authentication).

**Output** — typed `AuthSession`, `MfaChallenge`, `VerificationResult`, or normalized `AuthError` returned to pages; auth state broadcast to `frontend/src/context`.

**Validations / security rules**
- Access token memory-only; refresh token is `HttpOnly`, `Secure`, `SameSite=Strict` set by `backend/app/auth/tokens.py`; no token appears in URLs, logs, error reports, or devtools persistence.
- Never send credentials over plain HTTP; `frontend/.env.example` / `config/app.json` must point to HTTPS in production.
- Single-flight refresh prevents refresh-token replay/thrash; refresh rotation invalidates the prior token server-side (`backend/app/auth/tokens.py`).
- Generic error mapping: `401` -> "Invalid credentials", `429` -> "Too many attempts, try later", `422` -> field-level validation messages from `backend/app/auth/schemas.py`; never echo password or token values in error state.
- Reset/verification tokens are passed in request bodies, not query strings logged by intermediaries where avoidable, and cleared from component state immediately after use.
- `logout()` always clears in-memory token and calls the backend to revoke the refresh token/session; failure of the network call still clears local state.

## 4. HOW IT CONNECTS

- Consumers: `frontend/src/features/auth/pages/Login.tsx`, `Register.tsx`, `ForgotPassword.tsx`, `ResetPassword.tsx`, `VerifyEmail.tsx`, `MFA.tsx`; `frontend/src/context/README.md` (auth provider); `frontend/src/app/routes.tsx` guards.
- Underlying clients: `frontend/src/services/auth.service.ts`, `frontend/src/services/api.ts`, `frontend/src/store/README.md`, `frontend/src/hooks/README.md`.
- Types: `frontend/src/features/auth/types/*` (`auth.types.ts`, `mfa.types.ts`, `password.types.ts`).
- Backend: `backend/app/api/routes/auth.py` -> `backend/app/auth/service.py`, `tokens.py`, `password.py`, `mfa.py`, `email_verification.py`, `password_reset.py`, `schemas.py`; user persistence `backend/app/models/user.py`.
- Protection and audit: `backend/app/core/security.py`, `middleware.py`, `exceptions.py`, `backend/app/policies/rate_limits.py`, `backend/app/audit/logger.py`.

## 5. EXAMPLE FLOW

1. `Login.tsx` calls `authApi.service.ts.login({ email, password })`; the service posts through `frontend/src/services/api.ts` to `POST /api/v1/auth/login`.
2. `backend/app/api/routes/auth.py` -> `backend/app/auth/service.py` verifies the password via `backend/app/auth/password.py`; on success `backend/app/auth/tokens.py` sets the `HttpOnly` refresh cookie and returns an access token.
3. `session.service.ts.establishSession()` stores the access token in `token.service.ts` memory, updates the auth context, and returns control to `Login.tsx`.
4. If `mfa_required` is returned, `session.service.ts` keeps the challenge token in memory while `Login.tsx` navigates to `MFA.tsx`; no reload is allowed to bypass the challenge.
5. Later, an expired access token produces `401` inside `api.ts`; `token.service.ts` executes one refresh via `POST /api/v1/auth/refresh`, retries the original request once, and logs out on refresh failure.
6. On logout, `session.service.ts` calls `POST /api/v1/auth/logout` -> `backend/app/api/routes/auth.py` revokes the refresh token, clears the cookie, wipes in-memory state, and redirects to `/login`, with the event written to `backend/app/audit/logger.py`.
