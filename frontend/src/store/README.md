# Store (`frontend/src/store/`)

## 1. PURPOSE
This folder contains the global client-state layer for BugHunter Pro. It holds state that must be shared predictably across routes/components, such as UI state, selected workspace/scope mirrors, scan console buffers, notification queues, or cached view preferences.

The store is for client/application state—not a replacement for server state. Server data (assets, scans, findings) should generally be fetched via typed service/query patterns with proper caching and invalidation.

## 2. WHAT GOES HERE
| Path | What it contains / will contain |
|---|---|
| `README.md` | This documentation file. |
| *(future)* `index.ts` | Store setup/export (e.g., Zustand store creation or Redux configureStore). |
| *(future)* `auth.slice.ts` / `authStore.ts` | Minimal auth UI/session state mirror (user profile, status). No secrets/tokens. |
| *(future)* `workspace.slice.ts` | Active workspace/scope selection and recent scope list. |
| *(future)* `console.slice.ts` | Bounded buffer of live console lines per scan/job, pause/scroll state. |
| *(future)* `ui.slice.ts` | Sidebar collapse, theme preference, modal flags, toasts. |

> Note: currently this folder contains only `README.md`.

## 3. CONCEPT/LOGIC
**Input / Process / Output:**
- **Input:** actions dispatched/called by components/hooks (set scope, append console line, toggle panel).
- **Process:** reducers/store functions update immutable state; selectors derive view models.
- **Output:** subscribed components re-render with consistent state.

**Validations / security rules:**
- Never store secrets (JWTs, API keys, scanner credentials) in the store or persisted storage.
- Console buffer must be bounded (max lines/bytes) to prevent memory/DoS from noisy scan output; redact obvious token patterns before storing when possible.
- RBAC/scope-sensitive actions should be guarded at dispatch sites/hooks and enforced by backend; store should not be the only control.
- Avoid storing raw untrusted HTML; store plain text/structured event fields.
- Persist only safe UI preferences (theme, layout) if persistence is added; use allowlists.
- TypeScript strict types for state/actions/selectors.

## 4. HOW IT CONNECTS
- Initialized/mounted via `src/app/providers.tsx` (provider) or imported directly by hooks/components (Zustand pattern).
- Read by `src/components/layout/*` (Sidebar/Header/ConsolePanel) and feature pages.
- Updated by `src/hooks/*` (e.g., websocket console hook) and feature actions.
- Complements `src/context/*` for dependency-injected concerns; `services/*` remain the network boundary.
- Types come from `src/types/*`.

## 5. EXAMPLE FLOW
1. User selects a workspace scope in `Header.tsx`; component calls a store action `setActiveScope(scopeId)`.
2. Scan pages read active scope via selector and include it in API requests.
3. When a scan starts, `useScanConsole` subscribes via `websocket.service.ts`.
4. Each incoming event is normalized and appended to `console.slice` with a max-buffer policy.
5. `ConsolePanel.tsx` renders the latest lines for the active scan and supports pause/clear.
6. On logout, store resets sensitive session/console state to prevent cross-user leakage.
