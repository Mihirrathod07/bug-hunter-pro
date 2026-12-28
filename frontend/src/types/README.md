# Types (`frontend/src/types/`)

## 1. PURPOSE
This folder contains shared TypeScript types, interfaces, and enums used across the BugHunter Pro frontend. It defines the client-side contracts for domain objects (users, workspaces, scopes, assets, scans, findings, reports) and API shapes.

Centralized types keep the feature-based UI consistent and reduce drift between frontend and the FastAPI/Pydantic backend contracts.

## 2. WHAT GOES HERE
| Path | What it contains / will contain |
|---|---|
| `README.md` | This documentation file. |
| *(future)* `auth.ts` | `User`, `Role`, `Permission`, `AuthSession`, login/refresh request-response types (no secrets stored beyond what is required in memory). |
| *(future)* `workspace.ts` | `Workspace`, `Scope`, membership/role bindings. |
| *(future)* `asset.ts` | Asset models (domain/IP/URL/app), tags, ownership, scope linkage. |
| *(future)* `scan.ts` | Scan/job models, status enum, scan type/module, target, timestamps, console event types. |
| *(future)* `vulnerability.ts` | Finding/vulnerability models, severity enum, evidence metadata, status/workflow fields. |
| *(future)* `report.ts` | Report request/metadata/download types. |
| *(future)* `api.ts` | Generic API envelope/pagination/error types (`Paginated<T>`, `ApiError`). |

> Note: currently this folder contains only `README.md`.

## 3. CONCEPT/LOGIC
**Input / Process / Output:**
- **Input:** backend JSON responses, form payloads, websocket event payloads.
- **Process:** typed parsing/mapping in services/hooks; enums/unions constrain allowed values.
- **Output:** compile-time-safe data used by components, stores, and charts.

**Validations / security rules:**
- TypeScript strict mode: prefer precise unions/enums over `string`/`any`.
- Mirror backend Pydantic schemas/enums; treat backend as authoritative.
- Model roles/permissions explicitly to support RBAC-gated UI.
- Model scope ownership on scan/asset types to prevent cross-scope actions.
- Keep sensitive fields out of general-purpose view models when not needed; never type/store secrets from backend vault.
- Define safe error types (status, code, message) without raw stack traces.
- WebSocket console event types should include structured fields (timestamp, level, source, message) so rendering can remain text-only (XSS-safe).

## 4. HOW IT CONNECTS
- Imported by `src/services/*` for request/response typing.
- Imported by `src/features/*`, `src/components/*`, `src/hooks/*`, `src/context/*`, and `src/store/*`.
- Chart components use severity/asset/summary types to map props safely.
- Route guards and permission hooks use role/permission types.
- Should stay aligned with `backend/app/schemas/*` and enums.

## 5. EXAMPLE FLOW
1. A developer adds a `Scan` type and `ScanStatus` enum matching backend schema.
2. `services/api.ts` types `getScan(id)` as `Promise<Scan>`.
3. A feature hook consumes the typed response and handles `ScanStatus` safely.
4. `DataTable.tsx` renders rows typed as `Scan[]`; severity/status badges map via known enums.
5. If backend adds a field/enum value, types are updated here first, surfacing compile-time errors to fix.
