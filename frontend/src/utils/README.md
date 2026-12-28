# Utils (`frontend/src/utils/`)

## 1. PURPOSE
This folder contains small, pure utility helpers used across the BugHunter Pro frontend. Utilities centralize common formatting, validation, mapping, and safe browser operations so features and components remain consistent and testable.

Utilities must be side-effect-light and security-conscious, especially when handling URLs, downloads, and untrusted scan/finding text.

## 2. WHAT GOES HERE
| Path | What it contains / will contain |
|---|---|
| `README.md` | This documentation file. |
| *(future)* `format.ts` | Date/time, number, duration, byte-size formatters for dashboards and tables. |
| *(future)* `severity.ts` | Severity ordering, labels, and color/token mapping (Critical→Info). |
| *(future)* `validators.ts` | Client-side validators for forms (URL/domain/IP/email) with safe regex/limits. |
| *(future)* `download.ts` | Safe blob download helper (filename sanitization, content-type checks, URL.revokeObjectURL). |
| *(future)* `http.ts` | Small helpers for query-string building, error normalization, abort/timeout composition. |
| *(future)* `sanitize.ts` | Text-safe helpers (escape/strip control chars for console display, safe link checks). |

> Note: currently this folder contains only `README.md`.

## 3. CONCEPT/LOGIC
**Input / Process / Output:**
- **Input:** primitive values or typed domain objects (dates, severities, API errors, blobs).
- **Process:** deterministic transformation/validation with no network calls.
- **Output:** formatted strings, mapped enums, validated values, or safe browser actions.

**Validations / security rules:**
- **XSS-safe rendering support:** provide helpers that ensure console/log text is treated as plain text; never generate HTML from untrusted input.
- **Safe downloads:** sanitize filenames (`basename`, allowlist chars), verify expected content types, use blob URLs, revoke object URLs, and avoid opening untrusted `javascript:`/`data:` links.
- **URL validation:** allow only `http/https` for external links; block protocol-relative or script URLs.
- **Input validation:** enforce length/format limits to avoid ReDoS and malformed requests.
- **No secrets:** utilities must not read or persist tokens.
- **Typed/pure:** strict TypeScript signatures; predictable outputs for unit testing.

## 4. HOW IT CONNECTS
- Used by `src/components/*` (tables, charts, modals) and `src/features/*`.
- `src/services/api.ts` may use error/URL helpers for consistent request handling.
- `src/components/layout/ConsolePanel.tsx` uses safe text formatting/sanitization helpers for live output.
- Report/export features use `download.ts` to safely save generated reports/evidence.
- Types consumed from `src/types/*`.

## 5. EXAMPLE FLOW
1. A report feature receives a PDF blob from `services/api.ts`.
2. It passes blob + suggested filename to `utils/download.ts`.
3. The helper validates content type (`application/pdf`), sanitizes filename, and creates a blob URL.
4. Browser download is triggered; the blob URL is revoked after use.
5. For console output, a sanitizer strips/neutralizes control characters before `ConsolePanel.tsx` renders text.
