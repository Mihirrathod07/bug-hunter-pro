# Auth Components

## 1. PURPOSE

`frontend/src/features/auth/components` will hold reusable, auth-only presentation pieces shared by the six screens in `frontend/src/features/auth/pages`. Keeping these here rather than in `frontend/src/components/common` prevents auth-specific markup (password-strength feedback, TOTP digit boxes, generic security notices) from polluting the shared design system while guaranteeing that login, registration, recovery, verification, and MFA screens look and behave consistently.

This folder currently contains only `README.md`. No `.tsx` files have been scaffolded yet; the list below defines the exact contracts to implement without changing code files in this phase.

## 2. WHAT GOES HERE

- `README.md` — this component inventory, prop contracts, validation rules, and integration guide.

Planned components (to be created when implementation begins):
- `AuthLayout.tsx` — centered card shell with BugHunter Pro branding, title/subtitle, narrow max-width, safe redirect notice, and footer Legal/Support links; renders `children`, no auth logic.
- `AuthFormField.tsx` — labeled wrapper around `frontend/src/components/common/Input.tsx` that displays inline validation errors, required markers, `aria-invalid`/`aria-describedby`, and an optional show/hide toggle for password fields.
- `PasswordStrength.tsx` — live strength meter driven by the same policy rules enforced in `backend/app/auth/password.py` (length, upper/lower/digit/symbol, common-password check); emits strength level and checklist via props, never accepts or stores plaintext beyond the parent form state.
- `MfaCodeInput.tsx` — 6-digit one-time-code input with auto-advance, backspace navigation, paste handling (strips whitespace), numeric-only filtering, `aria-label` per digit, and `disabled`/`error` props; used by `auth/pages/MFA.tsx`.
- `AuthAlert.tsx` — sanitized status banner for `info | success | warning | error` states with `role="alert"` / `role="status"`, used for generic auth errors, expiry notices, and cooldown messages.
- `ResendControl.tsx` — countdown button for email verification and password-reset resend flows; disables duplicates and displays the throttle window configured by `backend/app/policies/rate_limits.py`.
- `index.ts` — barrel exports for the six pages.

## 3. CONCEPT/LOGIC

**Input** — typed props only: form values/error strings from parent pages, `disabled`/`loading` flags, strength policy hints, countdown seconds, and `onChange`/`onSubmit` callbacks. No component directly imports `frontend/src/services/api.ts` or reads tokens; all network side effects stay in `auth/services/*` and `auth/pages/*`.

**Process** — `AuthLayout.tsx` composes `frontend/src/components/common/Button.tsx`, `Input.tsx`, and `Loader.tsx` into a consistent shell. `AuthFormField.tsx` normalizes validation display and accessibility attributes. `PasswordStrength.tsx` computes a non-authoritative preview of `backend/app/auth/schemas.py` rules. `MfaCodeInput.tsx` joins digits into a single 6-character string only on completion or submit. `AuthAlert.tsx` renders server-supplied messages strictly as text.

**Output** — accessible, consistent auth UI with explicit loading, error, empty, and success states.

**Validations / security rules**
- Pure presentational components: no token storage, no credential persistence, no `localStorage`, no analytics on input values.
- Every rendered label, error, email, and server message is escaped React text; never use `dangerouslySetInnerHTML`, `innerHTML`, or dynamic `href` from unvalidated query parameters.
- Password visibility toggle is opt-in, uses `type="password"` by default, and clears on unmount; never autofill secrets into the DOM beyond the controlled input.
- `MfaCodeInput.tsx` accepts digits only (max 6), rejects non-numeric paste, and does not expose the completed code in the URL or browser history.
- Accessible forms: labels tied to inputs, `aria-invalid` on errors, `role="alert"` on failures, keyboard-only completion possible.

## 4. HOW IT CONNECTS

- Consumed by: `frontend/src/features/auth/pages/Login.tsx`, `Register.tsx`, `ForgotPassword.tsx`, `ResetPassword.tsx`, `VerifyEmail.tsx`, `MFA.tsx`.
- Built on: `frontend/src/components/common/Input.tsx`, `Button.tsx`, `Loader.tsx`, `Modal.tsx`, `frontend/src/styles/variables.css`, `themes.css`.
- Type contracts: `frontend/src/features/auth/types/*` (`auth.types.ts`, `mfa.types.ts`, `password.types.ts`).
- Indirect backend alignment: password policy from `backend/app/auth/password.py` and `backend/app/auth/schemas.py`; throttle hints from `backend/app/policies/rate_limits.py`; network calls remain in `frontend/src/features/auth/services/*` -> `frontend/src/services/auth.service.ts` -> `backend/app/api/routes/auth.py`.
- Route shell: `frontend/src/app/routes.tsx`, `frontend/src/app/providers.tsx`.

## 5. EXAMPLE FLOW

1. `Register.tsx` renders `AuthLayout.tsx` with `AuthFormField.tsx` for name, email, password, and confirmation plus `PasswordStrength.tsx` below the password field.
2. As the user types, `PasswordStrength.tsx` checks length/character classes locally and shows a checklist; it never submits or stores the password.
3. On submit, `Register.tsx` calls `auth/services/authApi.service.ts` -> `POST /api/v1/auth/register` -> `backend/app/api/routes/auth.py` -> `backend/app/auth/password.py` for authoritative policy validation.
4. If the backend returns a validation error, `AuthFormField.tsx` displays it via `aria-invalid` + `AuthAlert.tsx` (`role="alert"`), and the submit button re-enables.
5. For MFA, `MFA.tsx` renders `MfaCodeInput.tsx`; six digits are joined and passed to `auth/services/authApi.service.ts` -> `POST /api/v1/auth/mfa/verify` -> `backend/app/auth/mfa.py`.
6. On expired verification/reset links, `VerifyEmail.tsx`/`ResetPassword.tsx` display a sanitized error in `AuthAlert.tsx` and offer `ResendControl.tsx`, which calls the appropriate `backend/app/api/routes/auth.py` endpoint after the local cooldown expires.
