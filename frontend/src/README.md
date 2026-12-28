# Frontend Source (`frontend/src/`)

## 1. PURPOSE
`src/` contains the entire BugHunter Pro frontend application source: bootstrap/entry, app shell, feature modules, shared UI, state, services, types, styles, and utilities. This is where the SPA logic lives for secure operator workflows—authentication, workspace/scope selection, asset management, scan triggering/monitoring, vulnerability triage, reporting, and admin.

The structure enforces a feature-based architecture with shared, reusable foundations. All code is TypeScript (strict mode) and styled with TailwindCSS utilities, with explicit boundaries so security-sensitive behavior (auth, RBAC, scope gating, safe rendering) is consistent.

## 2. WHAT GOES HERE
| Path | What it contains / will contain |
|---|---|
| `app/` | App bootstrap and composition: `main.tsx`, `App.tsx`, `routes.tsx`, `providers.tsx`. Defines routing, global providers, and the root render tree. |
| `assets/` | Bundled static assets imported by code (images/icons/fonts). Prefer this over `public/` for component assets. |
| `components/` | Shared reusable UI: `common/` primitives, `layout/` shell, `charts/` visualizations. |
| `context/` | React context definitions/providers for cross-cutting concerns (auth session, workspace/scope, theme) when not using the global store. |
| `features/` | Feature-based modules (auth, dashboard, assets, scans, vulnerabilities, reports, admin, etc.). Each owns its pages, feature components, and API hooks. |
| `hooks/` | Reusable React hooks (debounce, pagination, media query, websocket subscription, permission checks) shared across features. |
| `services/` | External communication: `api.ts` (HTTP client), `auth.service.ts`, `websocket.service.ts`. Sole place for network/protocol details. |
| `store/` | Global/client state (e.g., Zustand/Redux) for session/UI state that must be shared predictably across routes. |
| `styles/` | Global CSS: `globals.css`, `variables.css`, `themes.css` and Tailwind base/layer customizations. |
| `types/` | Shared TypeScript types/interfaces/enums mirroring backend contracts (user, role, asset, scan, finding, report). |
| `utils/` | Pure helpers (formatters, validators, date/severity mappers, safe download helpers) with no side effects. |
| `README.md` | This documentation file. |

## 3. CONCEPT/LOGIC
**Module responsibilities:**
- **Input:** browser events, route changes, user actions, API/WS responses.
- **Process:** route guards enforce auth/RBAC/scope; services perform typed requests; hooks/store/context manage state; components render safely.
- **Output:** rendered UI, user feedback (toasts/errors), and authorized API/WS requests.

**Validations / security rules (apply across `src/`):**
- TypeScript strict mode; no `any` for API contracts.
- RBAC & scope awareness required before triggering scans or viewing restricted data; UI gating mirrors backend enforcement (backend remains authoritative).
- JWT/session handling centralized in `services`/`context`; never log tokens; prefer memory + refresh flow or httpOnly cookies.
- XSS-safe rendering: escape by default; never render untrusted HTML; sanitize any rich content before display.
- CSP-friendly patterns (no inline script injection).
- Request cancellation on unmount/navigation; handle 401/403/429 consistently.
- Safe download/sanitization of reports/evidence (validate content type/filename, use blob URLs, revoke after use).
- No secrets in frontend; all scanner credentials stay in vault/.

## 4. HOW IT CONNECTS
- `app/main.tsx` imports `styles/globals.css` and mounts the provider/app tree.
- `app/routes.tsx` composes `features/*` pages inside `components/layout/MainLayout.tsx`.
- `features/*` call `services/*`, use `hooks/*`, read/write `store/*` or `context/*`, and render `components/*`.
- `services/api.ts` targets FastAPI endpoints defined in `backend/app/api/routes/*` and uses `types/*`.
- `services/websocket.service.ts` feeds live scan/recon events to `components/layout/ConsolePanel.tsx`.

## 5. EXAMPLE FLOW
1. `main.tsx` boots the app and loads global styles/variables/themes.
2. `providers.tsx` establishes auth, query cache, and theme context.
3. `routes.tsx` routes `/scans/:id` to the scan feature page inside `MainLayout`.
4. The scan page uses a hook to fetch scan metadata via `services/api.ts` and subscribes to live output via `websocket.service.ts`.
5. Incoming events update store/state; `ConsolePanel.tsx` renders the stream and `charts/*` render metrics.
6. On 401, the auth service triggers refresh/logout; UI redirects to login with a safe error message.
