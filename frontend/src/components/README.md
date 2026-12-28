# Shared Components (`frontend/src/components/`)

## 1. PURPOSE
This folder contains reusable, presentation-focused React components shared across BugHunter Pro features. It provides the common UI building blocks (inputs, modals, tables), the application shell layout, and chart components used by dashboards and reports.

Keeping shared components here prevents duplication across `src/features/*` and enforces consistent Tailwind styling, accessibility, and security-safe rendering patterns.

## 2. WHAT GOES HERE
| Path | What it contains / will contain |
|---|---|
| `common/` | Generic primitives: `Button.tsx`, `Input.tsx`, `Modal.tsx`, `Loader.tsx`, `DataTable.tsx`. See `common/README.md`. |
| `layout/` | App shell: `Sidebar.tsx`, `Header.tsx`, `Footer.tsx`, `MainLayout.tsx`, `ConsolePanel.tsx`. See `layout/README.md`. |
| `charts/` | Data visualizations: `VulnerabilityChart.tsx`, `SeverityChart.tsx`, `AssetChart.tsx`. See `charts/README.md`. |
| `README.md` | This documentation file. |

## 3. CONCEPT/LOGIC
**Input / Process / Output (component contract):**
- **Input:** typed props (data, callbacks, loading/error states), theme/context, and user interaction events.
- **Process:** render accessible UI with TailwindCSS classes; delegate business actions upward via callbacks; compose smaller primitives.
- **Output:** consistent UI elements and emitted events (`onClick`, `onSubmit`, `onRowSelect`, etc.).

**Validations / security rules:**
- TypeScript strict props; no `any` event/data shapes.
- XSS-safe by default: render text as text; never use `dangerouslySetInnerHTML` for untrusted scan/vuln data.
- Accessibility: labels for inputs, focus trap/escape handling in modals, keyboard-operable buttons, semantic tables.
- RBAC-aware rendering: components accept `disabled`/permission-gated props; do not expose admin/scan actions to unauthorized roles.
- No secrets in components; no direct token access.
- Error states must be user-safe (no stack traces/internal IDs beyond safe references).

## 4. HOW IT CONNECTS
- Imported by `src/features/*` pages and by `src/app/routes.tsx` layouts.
- `layout/MainLayout.tsx` composes `Sidebar`, `Header`, `Footer`, and `ConsolePanel`.
- `charts/*` consume typed data prepared by feature hooks/services (dashboard, coverage, vulnerability summaries).
- `common/DataTable.tsx` is used by asset/vuln/scan lists and expects typed row models from `src/types/*`.
- Styling relies on `src/styles/*` and Tailwind config.

## 5. EXAMPLE FLOW
1. A scans feature page renders inside `layout/MainLayout.tsx`.
2. The page uses `common/Button.tsx` to trigger a scan (enabled only when scope/RBAC checks pass).
3. `common/DataTable.tsx` displays scans with typed columns.
4. Selecting a scan opens details; `layout/ConsolePanel.tsx` subscribes to live output.
5. `charts/SeverityChart.tsx` renders aggregated severity counts from the dashboard service response.
6. User-facing errors render as safe messages; sensitive diagnostics remain in backend logs.
