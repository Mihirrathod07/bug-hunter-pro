# Bundled Icons (`frontend/src/assets/icons/`)

## 1. PURPOSE
This folder contains custom SVG/icon assets bundled into the BugHunter Pro frontend. It is used for product-specific icons that are not covered by the chosen icon library or that need consistent branding (e.g., scan type glyphs, severity markers, integration logos).

Bundled icons provide deterministic builds and cacheable hashed assets. They must remain purely visual and safe to render.

## 2. WHAT GOES HERE
| Path | What it contains / will contain |
|---|---|
| `README.md` | This documentation file. |
| *(future)* `severity-*.svg` | Custom severity/status icons (info/low/medium/high/critical) when not using CSS/Tailwind badges alone. |
| *(future)* `scan-*.svg` | Icons representing scan/recon modules (subdomain, port, web, vuln). |
| *(future)* `brand/*.svg` | Sanitized third-party integration marks used in UI (license permitting). |

> Note: currently this folder contains only `README.md`.

## 3. CONCEPT/LOGIC
**Input / Process / Output:**
- **Input:** SVG/icon file imported by a component.
- **Process:** Vite bundles the asset; component renders it via `<img>` or as an inline SVG component (if the project adopts SVGR-style handling, only for sanitized SVGs).
- **Output:** accessible icon in buttons, nav items, tables, and charts legends.

**Validations / security rules:**
- SVGs must be sanitized: no `<script>`, no `on*` handlers, no external `http:` references, no embedded foreignObject scripts.
- Icons used as controls must have accessible names (`aria-label` on button/link or visible text).
- Decorative icons must be `aria-hidden="true"` to avoid screen-reader noise.
- Keep icons small and consistent (viewBox-based, no hardcoded huge dimensions).
- No secrets or environment-specific data in icon metadata.
- Prefer a shared icon library for common icons; use this folder for custom/brand-specific cases only.

## 4. HOW IT CONNECTS
- Imported by `src/components/common/*` (buttons, badges), `src/components/layout/*` (nav), and `src/features/*`.
- Can complement chart legends in `src/components/charts/*`.
- Works with TailwindCSS sizing/color utilities when used as inline SVGs; as `<img>` assets they remain theme-neutral.
- Distinct from `public/logo.svg`/`favicon.ico` which are unbundled public-root assets.

## 5. EXAMPLE FLOW
1. A designer adds `scan-web.svg` (sanitized).
2. `Sidebar.tsx` or a feature nav imports the icon and renders it next to "Web Scans".
3. The icon is marked `aria-hidden` because the adjacent text label is the accessible name.
4. Vite bundles the SVG; production build emits a hashed filename.
5. The icon renders consistently across dashboard and scan pages without exposing any sensitive data.
