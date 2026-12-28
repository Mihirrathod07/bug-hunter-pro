# Context (`frontend/src/context/`)

## 1. PURPOSE
This folder holds React Context definitions and providers for cross-cutting BugHunter Pro state that must be available across the component tree. Typical concerns are authentication/session, active workspace/scope, theme, and global UI notifications.

Contexts provide a lightweight, explicit dependency mechanism for app-wide state that is not best modeled as local component state. They complement (or wrap) the global store in `src/store/*`.

## 2. WHAT GOES HERE
| Path | What it contains / will contain |
|---|---|
| `README.md` | This documentation file. |
| *(future)* `AuthContext.tsx` | Auth/session provider: current user, roles, auth status, login/logout/refresh actions. |
| *(future)* `WorkspaceContext.tsx` | Active workspace/project and authorized scope selection; required before scan actions. |
| *(future)* `ThemeContext.tsx` | Theme mode (light/dark/system) and toggle, persisted to safe local settings. |
| *(future)* `ToastContext.tsx` | App-wide safe notification dispatch (success/error/warning). |

> Note: currently this folder contains only `README.md`.

## 3. CONCEPT/LOGIC
**Input / Process / Output:**
- **Input:** provider props, initial state (from safe storage/cookies), actions invoked by components.
- **Process:** expose state + actions via context; coordinate with `services/*` for session/refresh; propagate updates to consumers.
- **Output:** hooks/consumers like `useAuth()`/`useWorkspace()` return typed context values.

**Validations / security rules:**
- **Auth/JWT handling:** centralize token/session access; prefer httpOnly cookie sessions or in-memory access tokens with refresh flow. Never expose refresh tokens to JS if avoidable; never log tokens.
- **RBAC & scope:** context exposes roles/permissions and selected scope; scan-triggering UI must check both. Backend remains source of truth.
- **XSS-safe:** context must not store/render raw untrusted HTML.
- **Storage:** persist only non-sensitive preferences (theme). Do not store secrets or full vulnerability evidence payloads.
- **Error handling:** normalize 401/403; clear session on invalid refresh; provide safe user messages.
- **Type safety:** strict TypeScript interfaces for context values.

## 4. HOW IT CONNECTS
- Mounted by `src/app/providers.tsx` near the app root.
- Consumed by `src/app/routes.tsx` guards, `src/components/layout/*`, `src/hooks/*`, and `src/features/*`.
- `AuthContext` uses `services/auth.service.ts` and `services/api.ts`.
- `WorkspaceContext` constrains scan/asset/report queries sent by `services/*`.
- Works alongside `src/store/*` (store for complex client state; context for dependency injection/app-wide primitives).

## 5. EXAMPLE FLOW
1. `providers.tsx` mounts `AuthProvider` and `WorkspaceProvider`.
2. On load, `AuthProvider` checks existing session and (if needed) calls refresh via `auth.service.ts`.
3. User logs in; context stores user identity/roles (not secrets) and marks session authenticated.
4. User selects a workspace/scope in `Header.tsx`; `WorkspaceProvider` updates active scope.
5. `routes.tsx` and feature actions read context to allow/deny navigation and scan triggering.
6. On logout or expired refresh, context clears state and redirects to login.
