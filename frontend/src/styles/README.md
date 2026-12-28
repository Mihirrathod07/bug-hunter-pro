# Styles (`frontend/src/styles/`)

## 1. PURPOSE
This folder contains global styling assets for the BugHunter Pro frontend. While most component styling uses TailwindCSS utility classes, these files define global base styles, CSS variables/tokens, and theme overrides that keep the operator console visually consistent.

This is also where dark/light theme tokens and shared UI variables (surface, text, severity colors) are centralized.

## 2. WHAT GOES HERE
| Path | What it contains / will contain |
|---|---|
| `globals.css` | Global stylesheet entry: Tailwind base/components/utilities directives (as configured), reset/normalization tweaks, base element styles, and app-wide utility layers. |
| `README.md` | This documentation file. |
| `themes.css` | Theme-specific rules (e.g., light/dark class or data-theme selectors) mapping semantic tokens to actual colors. |
| `variables.css` | CSS custom properties (design tokens): spacing/radius/typography hooks, surface/text/border colors, severity palette, chart colors. |

## 3. CONCEPT/LOGIC
### `globals.css`
- **Input:** imported by `src/app/main.tsx` at startup.
- **Process:** applies Tailwind layers and base styles; sets default font/background; defines focus-visible styles.
- **Output:** consistent baseline rendering across browsers.
- **Validations/security:** enforce visible focus outlines for accessibility; avoid hiding scroll/focus in ways that harm keyboard users; do not use external `@import` for untrusted fonts.

### `variables.css`
- **Input:** root/theme selectors.
- **Process:** declares CSS variables used by components/charts.
- **Output:** reusable semantic tokens.
- **Validations/security:** no secrets/URLs with tokens; keep severity colors accessible (contrast-aware).

### `themes.css`
- **Input:** theme class/attribute from ThemeContext/store.
- **Process:** overrides token values for dark/light modes.
- **Output:** theme-consistent UI.
- **Validations/security:** theme preference persistence (if any) stores only non-sensitive setting.

## 4. HOW IT CONNECTS
- `src/app/main.tsx` imports `globals.css` once.
- `globals.css` references/loads `variables.css` and `themes.css` (or they are imported in order).
- `components/*` and `features/*` use Tailwind utilities plus semantic CSS variables.
- `components/charts/*` use tokenized colors for severity/asset/vulnerability series.
- Tailwind configuration (project-level) aligns with these tokens.

## 5. EXAMPLE FLOW
1. `main.tsx` imports `styles/globals.css` before rendering the app.
2. `globals.css` applies Tailwind base styles and loads token definitions.
3. `providers.tsx`/ThemeContext sets `data-theme="dark"` (or class) on the root.
4. `themes.css` remaps variables; components and charts update automatically.
5. User toggles theme in `Header.tsx`; only a non-sensitive preference is stored and the UI re-renders with accessible contrast.
