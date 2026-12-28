# Common UI Components (`frontend/src/components/common/`)

## 1. PURPOSE
This folder contains generic, reusable UI primitives for BugHunter Pro. These components provide consistent interaction patterns and Tailwind styling for forms, actions, dialogs, loading states, and tabular data across all features.

They are intentionally domain-agnostic: they render UI and emit events, while feature modules own business logic (scan launch, vuln triage, report export).

## 2. WHAT GOES HERE
| Path | What it contains / will contain |
|---|---|
| `Button.tsx` | Reusable button with variants (primary/secondary/danger), sizes, loading/disabled states, and icon slots. Used for actions like "Start Scan" (when permitted). |
| `Input.tsx` | Typed text/input control with label, help text, error state, and accessibility wiring (`id`, `aria-describedby`). Used for login, scope/asset forms, filters. |
| `Modal.tsx` | Accessible dialog wrapper (focus trap, Escape/overlay close rules, portal). Used for confirmations (delete asset, launch scan). |
| `Loader.tsx` | Loading indicator/skeleton wrapper for async states (page, table, panel). |
| `DataTable.tsx` | Typed table component for paginated/sortable data lists (assets, scans, findings). Supports empty/loading/error states. |
| `README.md` | This documentation file. |

## 3. CONCEPT/LOGIC
### `Button.tsx`
- **Input:** `label/children`, `variant`, `disabled`, `isLoading`, `onClick`, `type`.
- **Process:** renders styled button; prevents duplicate submits when loading.
- **Output:** user action event.
- **Validations/security:** default `type="button"` to avoid accidental form submits; destructive actions require explicit variant/confirmation at feature level; disabled when RBAC/scope not satisfied.

### `Input.tsx`
- **Input:** `value`, `onChange`, `type`, `label`, `error`, constraints.
- **Process:** renders labeled control and message.
- **Output:** controlled value updates.
- **Validations/security:** supports `autoComplete` hints (e.g., login); no sensitive autocomplete for tokens; never render raw server error HTML; visible validation messages.

### `Modal.tsx`
- **Input:** `open`, `title`, `onClose`, children, action slots.
- **Process:** manages focus trap and close behavior.
- **Output:** dialog UI; close/confirm callbacks.
- **Validations/security:** keyboard accessible; blocks background interaction; confirm actions for high-risk operations (scan launch/delete) should be explicit.

### `Loader.tsx`
- **Input:** `size`, `label`, optional skeleton layout.
- **Process:** renders spinner/skeleton.
- **Output:** non-interactive loading state.

### `DataTable.tsx`
- **Input:** typed `columns`, `rows`, pagination/sort state, row actions.
- **Process:** renders table with safe cell rendering; handles empty/loading.
- **Output:** sort/page/select events.
- **Validations/security:** cell rendering escapes text by default; links/download actions use safe URL validation; no inline HTML from findings; supports server-side pagination to avoid large data dumps.

## 4. HOW IT CONNECTS
- Used by feature pages in `src/features/*` (auth forms, asset lists, scan tables, vuln triage).
- `DataTable.tsx` consumes row types from `src/types/*` and action callbacks that call `src/services/*`.
- `Modal.tsx` is used for RBAC-gated confirmations before calling scan/report endpoints.
- Styling follows `src/styles/*` tokens and Tailwind utility conventions.

## 5. EXAMPLE FLOW
1. Assets feature renders `Input.tsx` for filter and `DataTable.tsx` for results.
2. User clicks "Add Asset" (`Button.tsx`), opening `Modal.tsx`.
3. Form submit calls a feature handler that validates scope/role, then invokes `services/api.ts`.
4. While awaiting response, `Button.tsx` shows loading and `Loader.tsx`/table loading state renders.
5. On success, table refreshes with typed rows; on error, a safe message is shown (no raw backend trace).
