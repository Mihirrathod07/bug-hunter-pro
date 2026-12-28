# Bundled Images (`frontend/src/assets/images/`)

## 1. PURPOSE
This folder stores bundled raster/vector image files used by BugHunter Pro UI components. These images are imported by code (not served from `public/`) so Vite can fingerprint and optimize them for production.

Typical uses include empty-state illustrations, auth-page visuals, and non-sensitive product graphics. Operational data (scan evidence, screenshots, PoC artifacts) must never be stored here.

## 2. WHAT GOES HERE
| Path | What it contains / will contain |
|---|---|
| `README.md` | This documentation file. |
| *(future)* `empty-*.{svg,png,webp}` | Empty-state illustrations for tables (no scans, no assets, no findings). |
| *(future)* `auth-hero.{svg,png,webp}` | Non-sensitive visual for login/onboarding screens. |
| *(future)* `report-cover.{svg,png}` | In-app report cover/branding graphic used by report preview components. |

> Note: currently this folder contains only `README.md`. Additions should be optimized and documented.

## 3. CONCEPT/LOGIC
**Input / Process / Output:**
- **Input:** image file added to this folder and imported by a component/feature.
- **Process:** Vite bundles the image and returns a resolved URL at build/dev time; component uses it in an `<img>` or CSS background.
- **Output:** rendered, cache-friendly image in the UI.

**Validations / security rules:**
- No sensitive screenshots, customer data, or vulnerability evidence.
- Prefer SVG for vector art (sanitized) and WebP/PNG for raster; compress before commit.
- Provide meaningful `alt` text at usage sites; decorative images use empty `alt=""`.
- Avoid embedding EXIF/metadata that could leak authoring details.
- Do not use images to convey the only copy of critical status; pair with text for accessibility.
- Filenames: lowercase kebab-case, purpose-based.

## 4. HOW IT CONNECTS
- Imported by `src/features/*` pages (auth, dashboard, empty states) and shared `src/components/*`.
- Can be referenced by `src/styles/*` via imported URLs where appropriate.
- Distinct from `frontend/public/` (stable public URLs) and from backend evidence storage (authorized, private).
- Bundled by `frontend/vite.config.ts` build pipeline.

## 5. EXAMPLE FLOW
1. A feature adds `empty-scans.svg` for the scans list empty state.
2. `features/scans` imports the image: `import emptyScans from '@/assets/images/empty-scans.svg'`.
3. The page renders `<img src={emptyScans} alt="" />` alongside "No scans yet" text.
4. Vite fingerprints the asset in production for long-term caching.
5. The image loads as part of the SPA bundle assets; no user data or secrets are exposed.
