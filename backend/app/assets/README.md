# Assets Module

## 1. Purpose
The `backend/app/assets` module stores and manages discovered/declared attack-surface assets for a workspace/project: domains, subdomains, IP addresses, and observed technologies. It provides the asset inventory that projects target and that scanners/workbench operate on.

Asset data is security-sensitive metadata. It must be workspace-scoped, deduplicated, and traceable to discovery sources. Assets do not imply authorization to test them; testing still requires `app/policies` checks.

## 2. What Goes Here
- `README.md` — This documentation.
- `dns.py` — DNS lookup/normalization helpers (A/AAAA/CNAME resolution, record capture, TTL handling) used during asset discovery and refresh.
- `domains.py` — Domain asset management (create/update/list, normalization, root-domain handling).
- `history.py` — Asset change history/timeline (when an asset was first seen, last seen, status changes, source attribution).
- `inventory.py` — Aggregated inventory views/queries across asset types for a project/workspace (counts, filters, tags, search).
- `ip_addresses.py` — IP asset management (IPv4/IPv6 normalization, association to hosts, CIDR context).
- `subdomains.py` — Subdomain asset management, including ingestion from passive/active discovery results.
- `technologies.py` — Technology fingerprint records (e.g., nginx, React, WordPress) associated with assets, with confidence/source metadata.

## 3. CONCEPT/LOGIC

### `domains.py` / `subdomains.py` / `ip_addresses.py`
- **Input:** Asset values (domain, subdomain, IP), workspace/project IDs, source metadata.
- **Process:** Normalize values (lowercase DNS names, punycode, canonical IP), upsert/deduplicate, link to project/workspace, update first/last-seen timestamps.
- **Output:** Asset records and list/query results.
- **Validations / security rules:** Workspace scoping on all queries; reject invalid DNS/IP formats; do not auto-mark discovered assets as in-scope or authorized; dedupe by canonical value + workspace.

### `dns.py`
- **Input:** Hostname.
- **Process:** Resolve records using configured resolver; collect A/AAAA/CNAME results; handle NXDOMAIN/timeout.
- **Output:** Structured DNS result set.
- **Validations / security rules:** Timeouts and retry limits; log resolver errors; do not follow internal-only resolution into active scanning without policy checks; capture results for evidence/audit when relevant.

### `technologies.py`
- **Input:** Asset ID, technology name/version, confidence, detection source (header/body/fingerprint/import).
- **Process:** Normalize tech names, upsert observations, track version/confidence changes.
- **Output:** Technology association records.
- **Validations / security rules:** Do not trust version strings as fact (store confidence/source); sanitize imported values to prevent stored-XSS in UI.

### `history.py`
- **Input:** Asset ID, event type, old/new values, actor/source.
- **Process:** Append immutable history entries on asset changes/discovery events.
- **Output:** Timeline records.
- **Validations / security rules:** Append-only semantics; include source/job ID for traceability.

### `inventory.py`
- **Input:** Workspace/project filters (type, tag, search, date, source).
- **Process:** Compose cross-table queries and aggregate counts for dashboards/coverage.
- **Output:** Inventory page/summary DTOs.
- **Validations / security rules:** Enforce workspace RBAC and pagination limits; avoid leaking asset counts across workspaces.

## 4. How It Connects
- **`app/models/asset.py` (and related models):** Canonical ORM tables for asset records.
- **`app/programs/` & `app/policies/`:** Program scope informs which assets are eligible; policies validate targets before any active probing of assets.
- **`app/scanners/subdomain/` and integrations (nmap/nuclei):** Discovery/import flows create or update assets through this module.
- **`app/projects/`:** Projects select assets as targets.
- **`app/coverage/`:** Coverage matrix uses asset inventory to compute tested vs. untested surface.
- **`app/audit/events.py`:** Bulk imports and destructive asset actions emit audit events.

## 5. Example Flow
1. A subdomain discovery job returns discovered hosts for a project.
2. `subdomains.py` normalizes each host and upserts asset records (workspace/project scoped).
3. `dns.py` resolves records; `ip_addresses.py` stores canonical IP associations.
4. `technologies.py` records fingerprints from HTTP responses/imports with confidence and source.
5. `history.py` appends "first_seen"/"updated" events.
6. `inventory.py` exposes the updated asset list to the UI; before any scan, `app/policies` validates selected assets.
