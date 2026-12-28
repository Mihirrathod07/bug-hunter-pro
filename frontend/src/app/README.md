# App Shell (`frontend/src/app/`)

## 1. PURPOSE
This folder contains the BugHunter Pro frontend bootstrap and top-level composition. It is responsible for mounting React, wiring global providers, defining the route map, and rendering the root application shell. Everything the user sees starts here.

It keeps app-wide concerns (startup, provider order, routing, guards) in one place so feature modules under `src/features/*` can focus on domain behavior (assets, scans, vulnerabilities, reports).

## 2. WHAT GOES HERE
| Path | What it contains / will contain |
|---|---|
| `App.tsx` | Root component. Renders the router outlet / top-level layout selection and global UI (toast container, error boundary hook-up). Minimal logic; delegates to routes/layout. |
| `main.tsx` | Vite/React entrypoint. Imports `styles/globals.css`, creates the root, mounts `<Providers><App/></Providers>`, and enables StrictMode. |
| `providers.tsx` | Composes global providers: auth/session context, workspace/scope context, query/cache client, theme provider, router provider (as used). Centralizes app-wide configuration. |
| `README.md` | This documentation file. |
| `routes.tsx` | Route table and navigation guards. Maps paths to feature pages, applies auth/RBAC/scope guards, and defines layouts (e.g., `MainLayout` for authenticated areas). |

## 3. CONCEPT/LOGIC
### `main.tsx`
- **Input:** Browser loads the SPA bundle.
- **Process:** Locates `#root`, imports global styles, renders the provider-wrapped app.
- **Output:** Mounted React tree.
- **Validations / security rules:** Throw/guard if root element missing; no secrets in code; enable StrictMode in dev for side-effect detection.

### `providers.tsx`
- **Input:** React children and initial environment (`import.meta.env`).
- **Process:** Builds provider stack (e.g., QueryClientProvider, AuthProvider, ThemeProvider, Router). Configures sane defaults (retry policy, stale time, error handling).
- **Output:** Context/store available to the tree.
- **Validations / security rules:** Auth provider restores session safely (no long-lived tokens in localStorage when avoidable); sets global 401 handling; applies CSP-compatible settings.

### `App.tsx`
- **Input:** Provider context (auth, theme, router).
- **Process:** Renders `routes`/outlet and global chrome (notifications). Hosts error boundary.
- **Output:** Active route UI.
- **Validations / security rules:** Error boundary prevents sensitive stack traces leaking to end users in prod; fallback UI is safe/static.

### `routes.tsx`
- **Input:** URL path, auth state, user roles, selected workspace/scope.
- **Process:** Matches route definitions; runs guards; lazy-loads feature pages.
- **Output:** Authorized page component or redirect.
- **Validations / security rules:** RBAC checks per route (e.g., admin-only); scope guard blocks scan creation/execution without an authorized scope; unauthenticated -> login; forbidden -> 403 page; preserve return URL safely (same-origin only).

## 4. HOW IT CONNECTS
- `main.tsx` imports `../styles/globals.css` and mounts `providers.tsx` + `App.tsx`.
- `providers.tsx` wires `context/*`, `store/*`, and `services/api.ts` query defaults.
- `routes.tsx` imports pages from `../features/*` and layout from `../components/layout/MainLayout.tsx`.
- Route guards consult `services/auth.service.ts` / auth context for JWT/session and role claims.
- Feature pages reached via routes call `../services/*` and render `../components/*`.

## 5. EXAMPLE FLOW
1. `main.tsx` executes on page load and mounts `<Providers><App/></Providers>`.
2. `providers.tsx` initializes auth state (checks session/refresh) and query client.
3. `routes.tsx` sees `/dashboard`; guard confirms authenticated user with workspace access.
4. `MainLayout.tsx` renders shell (Sidebar/Header/Footer/ConsolePanel).
5. Dashboard feature page loads, fetches metrics via `services/api.ts`, and subscribes to scan events via `websocket.service.ts`.
6. If the session expires mid-use, a 401 triggers refresh; on failure, routes redirect to `/login` with state cleared.
