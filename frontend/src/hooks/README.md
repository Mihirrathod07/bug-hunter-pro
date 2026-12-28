# Hooks (`frontend/src/hooks/`)

## 1. PURPOSE
This folder contains reusable custom React hooks shared across BugHunter Pro features. Hooks encapsulate stateful UI logic and side effects (data fetching helpers, websocket subscriptions, permission checks, pagination, debounce) so feature components stay small and consistent.

Centralizing hooks also centralizes security-sensitive client behavior such as request cancellation, permission gating, and safe handling of live scan streams.

## 2. WHAT GOES HERE
| Path | What it contains / will contain |
|---|---|
| `README.md` | This documentation file. |
| *(future)* `useAuth.ts` | Convenience hook over auth context/service (current user, roles, login/logout, refresh state). |
| *(future)* `usePermission.ts` | RBAC/scope helper (e.g., `can('scans:start', scopeId)`) used by routes/buttons. |
| *(future)* `useWebSocket.ts` / `useScanConsole.ts` | Subscribes to `websocket.service.ts`, manages reconnect/backoff, buffering, and cleanup. |
| *(future)* `useDebounce.ts` | Debounces filter inputs for asset/vuln tables. |
| *(future)* `usePagination.ts` | Manages page/sort/filter state for server-side `DataTable` queries. |
| *(future)* `useApiQuery.ts` | Typed query wrapper integrating request cancellation and normalized error handling. |

> Note: currently this folder contains only `README.md`. Add hooks here when logic is reused by multiple features.

## 3. CONCEPT/LOGIC
**Input / Process / Output:**
- **Input:** hook params (IDs, query filters, permission keys, callbacks), plus React lifecycle.
- **Process:** coordinate state/effects; call `services/*`; subscribe/unsubscribe to websockets; compute derived UI state.
- **Output:** typed state and actions for components (`{ data, isLoading, error, refetch }`, `{ lines, connected, pause }`).

**Validations / security rules:**
- Request cancellation on unmount/param change (AbortController) to prevent race conditions and stale updates.
- RBAC/scope checks in hooks that gate actions; never assume UI-only gating is sufficient (backend enforces).
- WebSocket hooks must authenticate, handle 401/403 close codes, reconnect with backoff, and sanitize/limit buffered console lines.
- No secrets in hook state or logs; never persist JWTs in localStorage from hooks.
- Expose safe error objects/messages for rendering; strip internal stack details.
- Typed inputs/outputs; avoid `any`.

## 4. HOW IT CONNECTS
- Used by `src/features/*` and `src/components/layout/*` (notably `ConsolePanel.tsx`).
- Calls `src/services/api.ts`, `auth.service.ts`, and `websocket.service.ts`.
- Reads auth/workspace context from `src/context/*` or `src/store/*`.
- Returns data shaped by `src/types/*` for `components/common/DataTable.tsx` and `components/charts/*`.

## 5. EXAMPLE FLOW
1. Scan details page calls `useScanConsole(scanId)` (future hook).
2. Hook checks permission/scope via auth context; if unauthorized, returns a safe "forbidden" state.
3. Hook opens a WS connection through `websocket.service.ts` and subscribes to `scanId`.
4. Incoming messages are validated/normalized and appended to a bounded buffer.
5. `ConsolePanel.tsx` renders buffered lines; on unmount or scan change, hook aborts/cleans up the subscription.
6. On reconnect, hook resumes with backoff and avoids duplicate subscriptions.
