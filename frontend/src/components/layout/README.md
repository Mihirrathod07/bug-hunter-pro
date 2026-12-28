# Layout Components (`frontend/src/components/layout/`)

## 1. PURPOSE
This folder defines the authenticated application shell for BugHunter Pro. Layout components provide consistent navigation, workspace context, global actions, and the always-available operator console for live scan/recon output.

The layout is where RBAC-aware navigation and workspace/scope visibility are enforced at the UI level (with backend still authoritative). It frames feature pages rendered by `src/app/routes.tsx`.

## 2. WHAT GOES HERE
| Path | What it contains / will contain |
|---|---|
| `ConsolePanel.tsx` | Live scan/recon output stream panel. Connects to `services/websocket.service.ts`, shows timestamped lines/events, supports pause/clear/copy (safe), and is visible only to authorized workspace members. |
| `Footer.tsx` | Application footer (version/build info, links to docs/support, legal). No sensitive environment data. |
| `Header.tsx` | Top bar with workspace/scope selector, user menu, notifications trigger, theme toggle, and logout action. |
| `MainLayout.tsx` | Shell composition: renders `Sidebar`, `Header`, content outlet, `Footer`, and `ConsolePanel`; handles responsive layout. |
| `README.md` | This documentation file. |
| `Sidebar.tsx` | Primary navigation (v3 §31, 18 items): Dashboard, Programs, Projects, Scope, Assets, Recon, Web VAPT, API VAPT, Network VAPT, Workbench, Findings, Evidence, Reports, Coverage, Learning Lab, Integrations, Settings, Audit. Items are grouped by phase/role, show active phase availability (Web first, then API, then Network), and are filtered by role/permissions. |

## 3. CONCEPT/LOGIC
### `MainLayout.tsx`
- **Input:** authenticated user context, route outlet, layout state.
- **Process:** composes shell regions; controls console panel visibility/collapse.
- **Output:** framed page.
- **Validations/security:** renders only for authenticated routes; hides admin/scan controls based on role; responsive without leaking hidden content to DOM when sensitive.

### `Sidebar.tsx` / `Header.tsx`
- **Input:** 18-item v3 nav config, current route, user role, workspace/project/scope context, global search query, active job status.
- **Process:** highlight active route; group items by phase/role; show allowed links/actions; surface global search across projects, assets, endpoints, findings, notes, and request history; surface active job status (target, scope status, test plan, rate limits, progress, stop control).
- **Output:** navigation events, project/scope context changes, global search results, explicit job stop confirmation.
- **Validations/security:** RBAC-gated menu items; scope indicator prevents accidental cross-workspace actions; no hidden background scanning — every active job is visible with a stop control; state-changing actions require clear confirmation; dark/light theme with accessible contrast and keyboard navigation; logout clears session state.

### `ConsolePanel.tsx` (live output)
- **Input:** selected scan/job ID, websocket events, user permissions.
- **Process:** subscribes via `websocket.service.ts`; buffers/virtualizes lines; renders timestamp, source, severity/stream; supports pause/auto-scroll.
- **Output:** real-time operator console.
- **Validations / security rules:** accessible only to authorized workspace members; requires authenticated WS connection (JWT/session-bound); no raw ANSI/HTML injection (render as text); rate-limit/buffer to avoid UI lock; redact secrets/tokens from displayed lines if encountered; allow copy/download only for authorized roles and sanitize filenames.

### `Footer.tsx`
- **Input:** build metadata (non-sensitive).
- **Process:** render static info.
- **Output:** footer.

## 4. HOW IT CONNECTS
- `src/app/routes.tsx` wraps authenticated feature routes with `MainLayout.tsx`.
- `MainLayout.tsx` composes `Sidebar.tsx`, `Header.tsx`, `Footer.tsx`, and `ConsolePanel.tsx`.
- `ConsolePanel.tsx` uses `services/websocket.service.ts` and scan state from `store/*`/feature hooks.
- Header/Sidebar read auth/workspace state from `context/*` or `store/*` and use `types/*` role enums.
- Navigation targets feature pages under `src/features/*`.

## 5. EXAMPLE FLOW
1. User logs in; `routes.tsx` renders an authenticated route inside `MainLayout.tsx`.
2. `Sidebar.tsx` shows only links allowed by the user's role (e.g., Admin hidden for analyst).
3. User selects a workspace/scope in `Header.tsx`; scope context updates.
4. User opens a running scan page; `ConsolePanel.tsx` subscribes to `ws` scan events via `websocket.service.ts`.
5. Console streams lines in real time (text-only, sanitized) while the scan feature shows status/metrics.
6. On logout or permission loss, WS disconnects and console clears sensitive in-memory output.
