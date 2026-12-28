# Bundled Fonts (`frontend/src/assets/fonts/`)

## 1. PURPOSE
This folder holds self-hosted font files used by the BugHunter Pro frontend. Self-hosting (when chosen) provides predictable typography, reduces third-party runtime dependencies, and supports environments with restricted external network access.

Fonts are treated as static design assets; they carry licensing obligations and must not contain or reference secrets.

## 2. WHAT GOES HERE
| Path | What it contains / will contain |
|---|---|
| `README.md` | This documentation file. |
| *(future)* `*.woff2` | Primary web font files (WOFF2 preferred for size/performance). |
| *(future)* `*.woff` | Fallback font formats only if required by supported browsers. |
| *(future)* `OFL.txt` / `LICENSE-*` | Font license/attribution files when required by the font license. |

> Note: currently this folder contains only `README.md`. If the project uses a system/Tailwind default font stack, this folder may remain empty.

## 3. CONCEPT/LOGIC
**Input / Process / Output:**
- **Input:** font files placed here and referenced by `@font-face` rules.
- **Process:** `src/styles/globals.css` (or a fonts stylesheet) declares `@font-face` with `font-display: swap`; Vite bundles/emits hashed font assets.
- **Output:** consistent typography across the UI (dashboard, tables, console, reports).

**Validations / security rules:**
- Only use fonts with compatible licenses; include license files as required.
- Prefer WOFF2; avoid unnecessary formats to reduce payload.
- Use `font-display: swap` to avoid invisible-text blocking.
- Do not load fonts from untrusted third-party CDNs when self-hosting is intended (CSP/privacy).
- No secrets or tracking parameters in font references.
- Keep font file names versioned/descriptive (e.g., `inter-v12-latin-regular.woff2`).

## 4. HOW IT CONNECTS
- Referenced by `src/styles/globals.css` / `src/styles/variables.css` via `@font-face` and CSS font variables.
- `src/app/main.tsx` imports global styles, making fonts available app-wide.
- TailwindCSS theme config (project-level) may map font families to CSS variables.
- Served as bundled static assets by Vite build; cached like other hashed assets.

## 5. EXAMPLE FLOW
1. Team selects a licensed UI font and adds `*.woff2` files here with its license.
2. `globals.css` defines `@font-face` and `variables.css` sets `--font-sans`.
3. Tailwind utilities/classes use the configured font family across components.
4. `main.tsx` loads global CSS on startup; browser fetches the WOFF2.
5. UI renders with the intended typography; if the font fails to load, fallback system fonts are used (`font-display: swap`).
