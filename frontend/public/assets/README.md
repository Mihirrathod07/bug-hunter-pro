# Public Asset Bucket (`frontend/public/assets/`)

## 1. PURPOSE
This folder is the stable-URL bucket for miscellaneous static files that must be publicly reachable without going through the Vite module import pipeline. It complements `frontend/public/` (which holds top-level favicon/logo) by grouping additional public-safe media used by the BugHunter Pro UI shell, documentation pages, or printable/exported views.

Use this only for assets that truly require a fixed public path. Prefer imported assets in `src/assets/` for normal UI components so they benefit from hashing, tree-shaking awareness, and build-time validation.

## 2. WHAT GOES HERE
| Path | What it contains / will contain |
|---|---|
| `README.md` | This documentation file. |
| *(future)* `illustrations/*.svg` | Sanitized, public-safe illustrations for landing/empty states when a stable URL is required. |
| *(future)* `report/*` | Static branding artifacts used by printable report layouts (e.g., watermark/logo variants) that must resolve at a fixed path. |
| *(future)* `vendor/*` | Third-party static assets that cannot be bundled (rare; must be license-reviewed). |

> Note: currently this folder contains only `README.md`. Any new file added here must be documented and reviewed for public exposure.

## 3. CONCEPT/LOGIC
**Input / Process / Output:**
- **Input:** a static file placed under `public/assets/`.
- **Process:** Vite/static host serves it at `/assets/<name>` with no transformation.
- **Output:** a stable URL consumable by HTML, CSS `url()` in static contexts, or external renderers.

**Validations / security rules:**
- Public-safe only: no scan evidence, no customer data, no internal screenshots, no secrets/tokens.
- No executable/active content: sanitized SVG only; no JS, no HTML uploads disguised as assets.
- License/attribution tracked for third-party files.
- File naming: lowercase, kebab-case, descriptive (e.g., `report-watermark.svg`).
- Size/performance: optimize images; prefer SVG for vector branding, compressed PNG/WebP for raster.
- Never store user-controlled uploads here; uploads flow through backend APIs with auth, scope checks, and storage controls.

## 4. HOW IT CONNECTS
- Served by the same static layer that serves `frontend/public/favicon.ico` and `frontend/public/logo.svg`.
- May be referenced by printable/export views generated from report features (`src/features/*` reporting pages) when a fixed absolute URL is needed.
- Distinct from `src/assets/` (bundled, imported by components) and from backend-managed evidence storage (private, authorized).
- Docker/Nginx (project `docker/`) can cache these with long-lived headers because filenames/paths are intentionally stable.

## 5. EXAMPLE FLOW
1. A designer adds a sanitized `report-watermark.svg` to `public/assets/` for the printable report layout.
2. The report feature references it as `/assets/report-watermark.svg` in a print-only view.
3. During `npm run build`, Vite copies the file unchanged into the built output.
4. A user opens a report print preview; the browser fetches the asset via the static host.
5. Because the asset contains no sensitive data and is cacheable, it loads quickly without backend authorization (unlike scan evidence, which must go through authorized API endpoints).
