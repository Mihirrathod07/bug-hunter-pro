# Bundled Assets (`frontend/src/assets/`)

## 1. PURPOSE
This folder holds frontend assets that are imported by TypeScript/React code and processed by the Vite bundler. Unlike `frontend/public/`, assets here are fingerprinted, optimized, and referenced through module imports, which makes them safe to refactor and efficient to cache.

In BugHunter Pro, this includes UI images, icons, and font files used by the operator console (dashboard, scan views, reports, admin). Only non-sensitive, non-user-controlled assets belong here.

## 2. WHAT GOES HERE
| Path | What it contains / will contain |
|---|---|
| `images/` | Bundled raster/vector images used by components (empty states, login illustration, report branding used in-app). See `images/README.md`. |
| `icons/` | SVG/icon assets imported by UI components when not using an icon library, or custom product icons. See `icons/README.md`. |
| `fonts/` | Self-hosted font files and font-face assets (if used) to keep typography consistent/offline-friendly. See `fonts/README.md`. |
| `README.md` | This documentation file. |

## 3. CONCEPT/LOGIC
**Input / Process / Output:**
- **Input:** an asset file (SVG/PNG/WebP/WOFF2) imported by a component or style.
- **Process:** Vite resolves the import, applies bundling/optimization, and emits a hashed filename in production builds.
- **Output:** a resolved URL/string used by `img src`, CSS `url()`, or inline SVG component.

**Validations / security rules:**
- No secrets, API endpoints with credentials, or internal-sensitive diagrams.
- SVGs must be sanitized (no scripts, no external untrusted refs). Prefer importing as React components only when sanitized.
- Fonts/images must be license-compatible; record attribution where required.
- Use optimized formats (SVG for icons, WebP/PNG for raster, WOFF2 for fonts).
- Do not store scan evidence or user uploads here; evidence is private and served via authorized backend endpoints.
- Keep naming consistent (`kebab-case`, descriptive) to support predictable imports.

## 4. HOW IT CONNECTS
- Imported by `src/components/*` (e.g., Header/Sidebar logo usage), `src/features/*` pages, and occasionally `src/styles/*`.
- Complements `frontend/public/` (stable, unbundled URLs). Prefer `src/assets/` for normal in-app UI.
- `src/styles/globals.css` / `variables.css` may reference fonts from `assets/fonts/`.
- Build output is managed by Vite (`frontend/vite.config.ts`) and served as part of the SPA bundle.

## 5. EXAMPLE FLOW
1. A developer adds `icons/scan-status.svg` and imports it in a scan feature component.
2. TypeScript/Vite resolves the import during `npm run dev`.
3. The component renders the icon with accessible labeling (`aria-label`/`title` as appropriate).
4. On `npm run build`, Vite emits a hashed asset (e.g., `scan-status.<hash>.svg`).
5. The browser loads the hashed asset with long-cache headers; no backend call or sensitive data is involved.
