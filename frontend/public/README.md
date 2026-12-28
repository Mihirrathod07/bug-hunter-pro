# Public Static Assets (`frontend/public/`)

## 1. PURPOSE
This folder holds static files that Vite serves at the web root without module bundling or fingerprinting. In BugHunter Pro, these assets are the minimal, publicly reachable branding and bootstrap resources needed before the React app mounts (favicon, logo) and any static media that must keep a stable URL.

Because files here are publicly accessible, they must never contain secrets, internal endpoints with credentials, or sensitive operational data. Only safe, cacheable, non-sensitive assets belong here.

## 2. WHAT GOES HERE
| Path | What it contains / will contain |
|---|---|
| `assets/` | Static sub-assets that need stable public URLs (e.g., downloadable report logos, email-safe images, static illustrations). See `public/assets/README.md`. |
| `favicon.ico` | Browser tab/bookmark icon for BugHunter Pro. Should be a small, optimized ICO/PNG-compatible icon; no embedded metadata with sensitive info. |
| `logo.svg` | Primary BugHunter Pro vector logo used by the HTML shell or static contexts. SVG must be sanitized (no scripts, no external `xlink:href` to untrusted origins). |
| `README.md` | This documentation file. |

## 3. CONCEPT/LOGIC
**How Vite treats this folder:**
- **Input:** files placed in `public/`.
- **Process:** Vite copies/serves them as-is at `/` (e.g., `public/logo.svg` -> `/logo.svg`). References in HTML use absolute paths (`/favicon.ico`).
- **Output:** stable-URL static resources available to the browser and to generated reports/emails that reference public branding.

**Validations / security rules:**
- No secrets, tokens, or environment-specific credentials in any file.
- SVGs must be static/sanitized: disallow `<script>`, foreignObject with active content, and external resource loads that leak origin data.
- Keep assets optimized (small file size) to avoid slowing first paint.
- Filenames are stable and lowercase/kebab-case where practical; avoid spaces.
- Only public-safe branding/media; user-uploaded evidence never goes here (evidence is stored/served through backend-controlled, authorized endpoints).

## 4. HOW IT CONNECTS
- Referenced by `frontend/index.html` (Vite root HTML) for favicon and bootstrapping visuals.
- `src/components/layout/Header.tsx` / `Sidebar.tsx` may reference `/logo.svg` for branding, while most UI icons/images should be imported from `src/assets/` for bundling/hash caching.
- Report/export templates may reference stable logo URLs when rendering printable views.
- The Docker/static hosting layer serves these files directly alongside the built SPA.

## 5. EXAMPLE FLOW
1. A browser requests `https://app.bughunter.pro/favicon.ico` during tab load.
2. The static host serves `public/favicon.ico` directly (no React routing involved).
3. `index.html` loads and references `/logo.svg` for initial branding.
4. `src/app/main.tsx` mounts the SPA; bundled UI assets take over, while public assets remain available at stable URLs.
5. If a printable report view needs a logo, it references `/logo.svg` so the asset resolves consistently across environments.
