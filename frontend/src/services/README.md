# Services (`frontend/src/services/`)

## 1. PURPOSE
This folder is the frontend network/protocol boundary for BugHunter Pro. Services encapsulate HTTP and WebSocket communication with the FastAPI backend, including request construction, auth attachment, response normalization, and error mapping.

By isolating transport concerns here, features/components remain focused on UI and domain workflows while security-sensitive behaviors (JWT handling, request cancellation, safe error handling) stay consistent.

## 2. WHAT GOES HERE
| Path | What it contains / will contain |
|---|---|
| `api.ts` | Central typed HTTP client (base URL, headers, JSON parsing, error normalization, interceptors). Used by all REST calls to `/api/v1/*`. |
| `auth.service.ts` | Authentication calls (login, refresh, logout, current user/profile) and session coordination. No secret storage in code; uses safe token/session strategy. |
| `README.md` | This documentation file. |
| `websocket.service.ts` | WebSocket client for live scan/recon/console events. Handles connect/auth, subscribe/unsubscribe, reconnect/backoff, and message parsing. |

## 3. CONCEPT/LOGIC
### `api.ts`
- **Input:** typed request params (method, path, body, query, signal).
- **Process:** builds request to `VITE_API_BASE_URL`/`/api/v1`; attaches auth (cookie session or bearer token from memory/context); sets JSON headers; parses response.
- **Output:** typed data or normalized `ApiError`.
- **Validations / security rules:** HTTPS in prod; no secrets hardcoded; send credentials/cookies only as configured; handle 401/403/429/5xx consistently; support `AbortSignal` for cancellation; never expose raw stack traces; validate/encode query params; do not log Authorization headers.

### `auth.service.ts`
- **Input:** credentials or refresh trigger.
- **Process:** calls auth endpoints; coordinates token refresh; updates auth context/store.
- **Output:** authenticated session/user or safe failure.
- **Validations / security rules:** do not store long-lived JWT in localStorage when avoidable; clear state on logout/refresh failure; protect against open redirects after login (same-origin return URL only); handle MFA/locked-account responses generically.

### `websocket.service.ts`
- **Input:** scan/job subscription requests, auth state.
- **Process:** opens WS to `VITE_WS_BASE_URL`; authenticates; subscribes to channels; emits parsed events; reconnects with bounded backoff.
- **Output:** realtime event stream for `ConsolePanel.tsx` and scan status views.
- **Validations / security rules:** authenticated/authorized connections only; validate message shape; treat payload as untrusted text; drop/limit oversized messages; close on 401/403; no token in URL query when avoidable (prefer cookie/subprotocol/first-message auth pattern as backend supports).

## 4. HOW IT CONNECTS
- Called by `src/features/*`, `src/hooks/*`, and auth/workspace `context/*`.
- `api.ts` maps to FastAPI routes in `backend/app/api/routes/*` (auth, users, assets, scans, vulnerabilities, reports, admin).
- `websocket.service.ts` connects to backend realtime endpoints that publish scan/worker events (Celery pipeline).
- Uses `src/types/*` for contracts and `src/utils/*` for error/URL/download helpers.
- `components/layout/ConsolePanel.tsx` consumes websocket events for live scan/recon output.

## 5. EXAMPLE FLOW
1. User submits login form; feature calls `auth.service.ts.login()`.
2. `auth.service.ts` uses `api.ts` to `POST /api/v1/auth/login`; on success it loads current user.
3. User starts a scan; feature calls `api.ts` `POST /api/v1/scans` with selected scope/target.
4. Backend enqueues a Celery job and returns scan ID/status.
5. `websocket.service.ts` subscribes to that scan's channel; `ConsolePanel.tsx` renders live output.
6. On 401 during any call, service triggers refresh once; if refresh fails, session is cleared and UI routes to login.
