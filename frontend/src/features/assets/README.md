# Assets

## 1. PURPOSE

`frontend/src/features/assets` is the asset inventory and history layer of BugHunter Pro. It organizes everything discovered by reconnaissance and confirmed against scope: domains, subdomains, IP addresses/CIDRs, technologies, and point-in-time asset history/changes. Assets connect `features/recon` output to `features/scope` validation and provide the target catalog used by `web-vapt`, `network-vapt`, `api-vapt`, and `features/coverage`.

## 2. WHAT GOES HERE

All seven files in this folder:

- `README.md` — this inventory contract, asset lifecycle, and backend mapping.
- `AssetInventory.tsx` — master searchable/filterable/paginated inventory across all asset types with status (`IN_SCOPE|OUT_OF_SCOPE|UNVERIFIED|STALE`), source (manual/recon), severity/finding counts, and bulk export/filter actions.
- `DomainAssets.tsx` — root domains and FQDNs with registrar/DNS metadata, scope badge, linked program, and associated subdomain count.
- `SubdomainAssets.tsx` — discovered subdomains with resolution status (`RESOLVED|WILDCARD|DEAD`), HTTP status, IP link, source scanner, and in-scope/excluded flags.
- `IPAssets.tsx` — IPv4/IPv6 addresses and CIDR ranges with ASN/geo/provider metadata, open port count, and scope status.
- `TechnologyDetection.tsx` — detected tech stack (frameworks, CMS, WAF, servers, languages) with version, confidence score, evidence source, and related asset.
- `AssetHistory.tsx` — chronological change log for an asset or inventory (first seen, last seen, DNS/IP changes, scope-status changes, owning scan job) with date/change-type filters and pagination.

## 3. CONCEPT/LOGIC

**Input** — active `workspaceId`/`projectId`, asset type/scope/status/technology filters, search query, page/pageSize, and optional selected `:assetId`.

**Process** — Each view calls `backend/app/api/routes/assets.py` through `frontend/src/services/api.ts` (e.g. `GET /api/v1/assets`, `/api/v1/assets/domains`, `/api/v1/assets/subdomains`, `/api/v1/assets/ips`, `/api/v1/assets/technologies`, `/api/v1/assets/{assetId}/history`) and renders rows with `frontend/src/components/common/DataTable.tsx`; asset distribution may be visualized with `frontend/src/components/charts/AssetChart.tsx`. Recon completion events on `frontend/src/services/websocket.service.ts` trigger a bounded refetch/signal to refresh inventory.

**Output** — normalized, filterable asset tables with scope badges, confidence/severity indicators, and drill-down links to `features/scope`, `features/findings`, and scan modules.

**Validations / security rules**
- Scope badge is a **display hint** computed from `backend/app/policies/scope_validator.py` and `exclusion_checker.py`; actual permission is re-evaluated at scan time — no UI "force test" for `OUT_OF_SCOPE`/`UNVERIFIED` assets.
- Server-side pagination/filtering only; never load unconstrained target lists into client memory.
- Asset hostnames, IPs, URLs, and technology strings are rendered as escaped `<code>` text; never `innerHTML`/`dangerouslySetInnerHTML`, never auto-fetch arbitrary discovered URLs from the browser (SSRF/CSRF risk), and validate any clickable URL as `https://` plus in-scope before offering a link.
- Confidence/threshold labels come from `backend/app/assets/technologies.py` or `backend/app/scanners/recon/technology_detection.py`, not client heuristics.
- `owner`/`admin`/`operator` gating for manual asset creation/deletion via `backend/app/core/permissions.py`; destructive removal uses `Modal.tsx` and is logged by `backend/app/audit/logger.py`.
- Loading, empty, 403, and error/retry states explicit; timestamps shown in a consistent timezone.

## 4. HOW IT CONNECTS

- Routes/layout/state: `frontend/src/app/routes.tsx`, `frontend/src/components/layout/MainLayout.tsx`, `frontend/src/context/README.md`.
- Shared UI/clients: `frontend/src/components/common/DataTable.tsx`, `Button.tsx`, `Input.tsx`, `Modal.tsx`, `Loader.tsx`; `frontend/src/components/charts/AssetChart.tsx`; `frontend/src/services/api.ts`, `frontend/src/services/websocket.service.ts`.
- Backend route: `backend/app/api/routes/assets.py` -> `backend/app/assets/inventory.py`, `domains.py`, `subdomains.py`, `ip_addresses.py`, `technologies.py`, `history.py`, `dns.py`; persistence `backend/app/models/asset.py`, `scan_job.py`, `backend/app/core/database.py`.
- Scope enforcement: `backend/app/policies/scope_validator.py`, `exclusion_checker.py`, `target_resolver.py`; RBAC `backend/app/core/permissions.py`; audit `backend/app/audit/logger.py`.
- Upstream/downstream: discovery results from `features/recon/*` (via `backend/app/scanners/recon/*`); assets feed `features/scope/ScopeManager.tsx`, `features/web-vapt/*`, `features/network-vapt/*`, `features/api-vapt/*`, `features/coverage/TestedModules.tsx`, and `features/reports/*`.

## 5. EXAMPLE FLOW

1. Operator completes a subdomain discovery job in `features/recon/SubdomainDiscovery.tsx`; `backend/app/jobs/worker.py` runs `backend/app/scanners/recon/subdomain.py` and stores results in `backend/app/models/asset.py`.
2. A WebSocket completion event via `frontend/src/services/websocket.service.ts` prompts `AssetInventory.tsx` to call `GET /api/v1/assets?projectId=...`.
3. `backend/app/api/routes/assets.py` -> `backend/app/assets/inventory.py` returns assets annotated with scope status computed by `backend/app/policies/scope_validator.py` and `exclusion_checker.py`.
4. `SubdomainAssets.tsx` filters by `RESOLVED` and in-scope; `TechnologyDetection.tsx` displays WAF/framework matches from `backend/app/assets/technologies.py` with confidence.
5. Operator clicks an asset -> `AssetHistory.tsx` calls `GET /api/v1/assets/{assetId}/history` to inspect first/last seen and DNS/IP changes from `backend/app/assets/history.py`.
6. Operator selects an in-scope asset in `features/web-vapt/WebVaptDashboard.tsx`; before any job runs, `backend/app/api/routes/web_vapt.py` re-validates the target against `backend/app/policies/*` and `backend/app/scanners/common/safety_checks.py`.
