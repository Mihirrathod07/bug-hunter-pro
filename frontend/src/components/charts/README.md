# Chart Components (`frontend/src/components/charts/`)

## 1. PURPOSE
This folder contains reusable visualization components for BugHunter Pro dashboards and reporting views. Charts summarize security posture—vulnerability trends, severity distribution, and asset coverage—so operators can prioritize work quickly.

These components are presentation-focused: they receive typed, already-aggregated data and render it consistently with Tailwind/theme tokens. They do not fetch data or enforce backend authorization.

## 2. WHAT GOES HERE
| Path | What it contains / will contain |
|---|---|
| `AssetChart.tsx` | Visualizes asset inventory/coverage (e.g., assets by type, monitored vs unscanned, exposure counts). Used on dashboard and assets overview. |
| `README.md` | This documentation file. |
| `SeverityChart.tsx` | Visualizes finding counts by severity (Critical/High/Medium/Low/Info). Used on dashboard and scan/vulnerability summaries. |
| `VulnerabilityChart.tsx` | Visualizes vulnerability trends or category distribution over time (e.g., new vs resolved, by class). Used on dashboard/reports. |

## 3. CONCEPT/LOGIC
### `AssetChart.tsx`
- **Input:** typed series/points (labels, counts, groups), loading/empty state.
- **Process:** maps data to chart primitives (bars/donut/stacked bars depending on chosen chart lib); applies theme colors.
- **Output:** rendered chart with legend/tooltip.
- **Validations/security:** handle empty datasets; cap/aggregate large series; do not render untrusted HTML in tooltips.

### `SeverityChart.tsx`
- **Input:** severity counts keyed by canonical severity enum.
- **Process:** orders severities Critical→Info; assigns consistent semantic colors.
- **Output:** severity distribution chart.
- **Validations/security:** validate numeric inputs (non-negative integers); unknown severities mapped to "Other" safely.

### `VulnerabilityChart.tsx`
- **Input:** time-series or category-series vulnerability aggregates.
- **Process:** formats axes/dates; renders trend/comparison.
- **Output:** trend chart for operator/report views.
- **Validations/security:** date formatting via safe utilities; avoid leaking internal IDs; ensure large ranges are downsampled for performance.

**Common rules:** charts must be accessible (labels, legends, color+text cues, fallback table/summary where feasible); no `dangerouslySetInnerHTML`; colors come from `styles/variables.css`/theme tokens; handle loading/error/empty states.

## 4. HOW IT CONNECTS
- Imported by dashboard/scan/report feature pages under `src/features/*`.
- Data comes from `src/services/*` (dashboard/coverage/vulnerability endpoints) via feature hooks and is typed by `src/types/*`.
- May be wrapped in `components/common/Loader.tsx` or card containers.
- Uses formatting helpers from `src/utils/*` (date/severity/number formatters).

## 5. EXAMPLE FLOW
1. Dashboard feature loads summary data via `services/api.ts` (`GET /api/v1/...` dashboard endpoint).
2. Feature maps response to typed chart props (severity counts, asset coverage, vuln trend).
3. `SeverityChart.tsx` renders Critical→Info distribution; `AssetChart.tsx` renders coverage; `VulnerabilityChart.tsx` renders trend.
4. User changes workspace/scope in `Header.tsx`; query refetches with new scope.
5. Charts re-render with new aggregated data; if the API returns 403 (scope not permitted), the feature shows a safe access message instead of stale data.
