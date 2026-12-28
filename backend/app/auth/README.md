# Auth Module

## 1. Purpose
The `backend/app/auth` module owns identity, authentication, and account-security flows for BugHunter Pro. It ensures only verified, authorized users can access workspaces and perform VAPT/bug-bounty actions. Because this platform interacts with real targets, authentication is a hard security boundary: every sensitive action must be attributable to a real user/session and backed by audit events.

This module provides password-based login, token lifecycle (access/refresh), email verification, password reset, and TOTP-based multi-factor authentication (MFA). It does **not** own workspace permissions (see `app/workspaces`) or target-authorization rules (see `app/policies`), but it supplies the authenticated identity those modules rely on.

## 2. What Goes Here
- `README.md` — This documentation.
- `__init__.py` (implicit/package marker if present) — Package marker for imports. *(Only present if created; not required.)*
- `email_verification.py` — Issues and validates email-verification tokens/links; marks users as verified; enforces token expiry and single-use.
- `mfa.py` — TOTP MFA setup and verification (secret generation, QR/otpauth provisioning data, code verification, recovery-code handling hooks).
- `models.py` — Auth-specific persistence models/schemas used by this module (e.g., verification/reset token records, MFA secrets/enrollments) when not defined in `app/models`.
- `password.py` — Password hashing and verification utilities (Argon2 or bcrypt), password-strength/complexity checks, and rehash-on-login support.
- `password_reset.py` — Password-reset request/confirm flow: generates time-limited reset tokens, validates them, rotates credentials, and invalidates active sessions as policy requires.
- `schemas.py` — Pydantic request/response DTOs for login, refresh, logout, verify-email, forgot/reset password, MFA enroll/challenge/verify.
- `service.py` — Orchestrates auth use-cases (register/login/refresh/logout/verify/reset/MFA). Calls `password.py`, `tokens.py`, `email_verification.py`, `mfa.py`, repositories, and emits audit events.
- `tokens.py` — JWT creation/decoding for access and refresh tokens, claims (sub, workspace context where applicable, exp, iat, jti), signing/rotation, revocation/blacklist checks (via Redis).

## 3. CONCEPT/LOGIC

### `password.py`
- **Input:** Plaintext password; stored hash; policy config (min length, complexity, breached-password check hook).
- **Process:** Hash on registration/change using Argon2/bcrypt with per-password salt and configured work factor; verify on login using constant-time comparison; optionally detect if rehash is needed.
- **Output:** Hash string or boolean verification result.
- **Validations / security rules:** Never log or return plaintext passwords; reject weak passwords; uniform error messages to avoid user enumeration; rate-limit verification attempts (coordinated with `policies/rate_limits.py`).

### `tokens.py`
- **Input:** User identity (`user_id`, roles), token type, TTL config, signing keys.
- **Process:** Mint signed JWTs (access short-lived, refresh longer-lived) with `jti`; validate signature/expiry/audience/issuer; support rotation and revocation.
- **Output:** Token pair `{access_token, refresh_token, expires_in}` or decoded claims.
- **Validations / security rules:** Reject expired/ malformed/ wrong-audience tokens; check `jti` revocation in Redis; rotate refresh token on use; bind tokens to user state (disabled/unverified users denied as configured).

### `email_verification.py` & `password_reset.py`
- **Input:** User email/user_id; submitted token; new password (reset).
- **Process:** Generate cryptographically random, single-use, time-limited token; store hashed token record; on confirm, verify hash+expiry+unused; update user state and invalidate token.
- **Output:** Verification/reset success status.
- **Validations / security rules:** Tokens stored hashed-at-rest; constant-time token comparison; short TTL; single-use; do not reveal whether an email exists in responses; revoke outstanding reset tokens after success.

### `mfa.py`
- **Input:** User identity; TOTP secret; 6-digit code; enrollment context.
- **Process:** Generate Base32 secret; produce otpauth URI for authenticator apps; verify TOTP within allowed time window; mark MFA enabled only after successful challenge.
- **Output:** Enrollment payload (secret/otpauth, never persisted in plaintext logs) and verification result.
- **Validations / security rules:** Require recent primary authentication before enrollment/disable; replay protection for OTP codes (track last used timestep); limit attempts; encrypt MFA secrets at rest.

### `service.py`
- **Input:** Auth DTOs from `schemas.py`.
- **Process:** Coordinate repositories/models, password/tokens/MFA helpers, and audit emission. Example: login verifies password -> checks MFA -> issues tokens -> records audit event.
- **Output:** Auth responses (token pair, user-safe profile, status messages).
- **Validations / security rules:** Enforce account lockout/backoff hooks; deny inactive/unverified accounts per policy; emit `audit/events.py` for login success/failure, MFA changes, password resets, token revocations.

## 4. How It Connects
- **`app/models/user.py` / `app/users/`:** Stores canonical user records; `auth.service` reads/writes verification/MFA/password state via user repository/service.
- **`app/api/v1/` (auth routes):** HTTP layer parses requests into `schemas.py` and delegates to `service.py`.
- **`app/core/` (config/security deps):** Provides settings (JWT secrets, TTLs, issuer), FastAPI dependencies for `get_current_user`.
- **`app/audit/` (`events.py`, `logger.py`):** Every mutating auth action emits an audit event (actor, action, target, IP/user-agent context).
- **`app/jobs/` / mailer (integration):** Email delivery for verification/reset may be enqueued as a background job; token generation remains synchronous and safe.
- **`app/policies/rate_limits.py`:** Login/MFA/reset endpoints must be rate-limited to mitigate brute force.
- **`app/workspaces/permissions.py`:** Authenticated identity is consumed for RBAC checks; auth does not decide workspace authorization.

## 5. Example Flow
1. User submits `POST /auth/login` with email/password.
2. API validates payload via `schemas.py` and calls `service.login()`.
3. `service` loads the user, verifies password via `password.py` (constant-time), and checks account status.
4. If MFA is enabled, `mfa.py` verifies the TOTP code; failures are rate-limited and audited.
5. `tokens.py` mints access/refresh JWTs (refresh `jti` stored for rotation/revocation) and returns them.
6. `service` emits an audit event (`auth.login.success` or failure reason category) via `app/audit/events.py`.
7. For password reset: `password_reset.py` issues a hashed, time-limited token, email is sent, confirmation validates token and rotates password + revokes sessions.
