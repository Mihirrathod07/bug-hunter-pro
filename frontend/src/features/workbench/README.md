# Workbench

## 1. PURPOSE

The Workbench is BugHunter Pro's **manual testing workspace**: a Burp-Repeater-style environment where researchers craft raw HTTP requests, inspect responses, replay and diff variants, and capture research notes without leaving the platform. It is used to verify automated scanner hits, explore business-logic flaws, and produce reproducible evidence for findings.

Crucially, manual testing is **not an un moderated proxy**. Every single request sent from this UI goes through `backend/app/workbench/request_handler.py`, which performs a full policy preflight — authorization proof, scope validation, exclusion check, redirect validation, and rate-limit accounting — before any socket is opened. The frontend can display the request editor, but it can never bypass those backend checks.

## 2. WHAT GOES HERE

- `README.md` — This architecture and implementation guide for the Workbench feature.
- `RequestEditor.tsx` — Raw HTTP request composer: method, URL/target, HTTP version, editable headers, query params, body editor (JSON/form/XML/raw), auth-context selector (vaulted token/session, never plaintext in browser), and a preflight/send control with scope and exclusion status indicators.
- `ResponseViewer.tsx` — Response inspector for the latest or a selected historical exchange: status line, headers, pretty-printed JSON/XML/HTML, raw view, body/header diff between two responses, timing breakdown, redirects followed, and one-click "create finding / attach evidence".
- `Repeater.tsx` — Stateful request replay workspace: tabbed request/response history, parameter mutation and re-send, response comparison (status, length, timing, body diff), payload iteration bounded by backend request budgets, and export of the request chain as sanitized evidence.
- `ManualTesting.tsx` — Guided manual test-workflow container: organizes sessions by target/endpoint/objective, links to findings and notes, tracks which manual checks were performed, and triggers backend `manual_tests.py` records for coverage and audit trail.
- `ResearchNotes.tsx` — Timestamped researcher notebook attached to a project/endpoint/finding: hypotheses, observations, reproduction steps, links to captured requests/evidence, and markdown-style structured notes persisted via `backend/app/workbench/notes.py`.

## 3. CONCEPT/LOGIC

**Cross-cutting rules for every component in this folder:**
- **Input:** authenticated user, workspace/project, raw request draft (method, URL, headers, body), selected vaulted auth identity, and optional test-case label.
  - **Process:** UI submits the draft to `frontend/src/services/api.ts` → `backend/app/workbench/request_handler.py`. The handler performs **full policy preflight on every manual send**: (1) session/role check via `core/permissions.py`, (2) authorization proof and engagement validity via `policies/authorization.py`, (3) target/host normalization and allowed-scope match via `policies/target_resolver.py` + `policies/scope_validator.py`, (4) exclusion-pattern check via `policies/exclusion_checker.py`, (5) redirect target validation via `policies/redirect_validator.py`, and (6) rate-limit token consumption via `policies/rate_limits.py`. Only then is the request dispatched; the exchange is normalized by `response_handler.py` and logged.
  - **Output:** redacted request/response exchange records, diff views, notes, finding drafts, coverage events, and immutable audit entries.
  - **Validations / security rules:** **UI never bypasses backend scope checks**. A rejected preflight returns a structured denial reason (OUT_OF_SCOPE, EXCLUDED_TARGET, NO_AUTHORIZATION_PROOF, RATE_LIMITED, REDIRECT_OUT_OF_SCOPE) displayed in `RequestEditor.tsx`; the request is never sent. No direct browser `fetch` to arbitrary targets, no CORS "escape hatch", no client-side allowlist as the sole control. Secrets/tokens/PII in headers and bodies are masked by `backend/app/evidence/redaction.py` before storage and display. Every send, replay, note edit, and finding link is recorded in `backend/app/audit/logger.py`.

**Component-specific logic:**

- `RequestEditor.tsx` — **Input:** HTTP method, target URL, headers, body, auth-context reference, and engagement selection.
  - **Process:** syntax/format validation in the browser is convenience only; on Send the exact draft is forwarded to `request_handler.py` for preflight and execution.
  - **Output:** exchange ID plus preflight decision.
  - **Validations:** URL must parse and resolve to an in-scope target; client-side scope hints are advisory and authoritative checks are server-side; forbidden/unsafe headers or credentials pasted into the editor are redacted server-side; file uploads and huge bodies are size-capped.
- `ResponseViewer.tsx` — **Input:** `response_handler.py` exchange payload with sanitized headers/body and timing.
  - **Process:** detects content type, pretty-prints structured bodies, computes status/length/header deltas when a comparison exchange is selected.
  - **Output:** human-readable response view and "Send to Repeater / Create Finding / Attach Evidence" actions.
  - **Validations:** HTML/JS response rendering is text-escaped (no script execution in the app); sensitive values remain masked; binary responses are downloaded only via backend-controlled endpoints.
- `Repeater.tsx` — **Input:** a base exchange from `RequestEditor.tsx` or an imported scanner request, plus a list of parameter variations.
  - **Process:** replays each variant through `request_handler.py` individually so **every replay** repeats the full preflight and consumes rate-limit budget; the backend stops on scope denial or `429`.
  - **Output:** ordered response history with diffs and anomaly highlighting.
  - **Validations:** iteration count and concurrency capped by `policies/rate_limits.py`; destructive methods require engagement approval; all replay actions audit-logged.
- `ManualTesting.tsx` — **Input:** project/test-plan context and selected target.
  - **Process:** groups sessions, requests, and findings; writes test-execution records through `backend/app/workbench/manual_tests.py` for `backend/app/coverage/tracker.py`.
  - **Output:** manual-test session view with completion state and linked findings.
  - **Validations:** session targets must remain in scope; changing scope invalidates open sessions; coverage credit is only granted for preflight-approved exchanges.
- `ResearchNotes.tsx` — **Input:** note text, tags, and references to exchange IDs / finding IDs / evidence IDs.
  - **Process:** persists via `backend/app/workbench/notes.py` with author and timestamp metadata.
  - **Output:** searchable, versioned note timeline.
  - **Validations:** note content is sanitized and redacted for secrets before sharing/export; edits and deletions are recorded in `audit/logger.py`.

## 4. HOW IT CONNECTS

- `features/workbench/RequestEditor.tsx` → `services/api.ts` → `backend/app/api/routes/workspaces.py` / `backend/app/workbench/request_handler.py` → `core/permissions.py` + `policies/authorization.py` + `policies/target_resolver.py` + `policies/scope_validator.py` + `policies/exclusion_checker.py` + `policies/redirect_validator.py` + `policies/rate_limits.py` → `scanners/common/safety_checks.py` → outbound request.
- `features/workbench/ResponseViewer.tsx` → `services/api.ts` → `backend/app/workbench/response_handler.py` → `backend/app/evidence/redaction.py`; "Create Finding" → `backend/app/api/routes/findings.py` → `backend/app/findings/service.py`; "Attach Evidence" → `backend/app/api/routes/evidence.py` → `backend/app/evidence/upload.py`.
- `features/workbench/Repeater.tsx` → `backend/app/workbench/request_handler.py` (full preflight on **each** replay) → `backend/app/workbench/response_handler.py` → `backend/app/audit/logger.py`.
- `features/workbench/ManualTesting.tsx` → `backend/app/workbench/manual_tests.py` → `backend/app/coverage/tracker.py` → `backend/app/api/routes/coverage.py` → `frontend/src/features/coverage`.
- `features/workbench/ResearchNotes.tsx` → `backend/app/workbench/notes.py` → `backend/app/api/routes/workspaces.py` → `backend/app/audit/logger.py`.
- All requests and scanner results can also originate from `features/api-vapt`, `features/web-vapt`, or `features/network-vapt` via "Send to Workbench", carrying the same policy constraints.

## 5. EXAMPLE FLOW

1. Researcher opens `RequestEditor.tsx` and drafts `GET /api/v1/users/1042` against an in-scope API host, selecting a vaulted auth identity.
2. The UI shows advisory scope badges, then posts the draft to `services/api.ts`; `request_handler.py` runs full policy preflight: authorization proof, scope membership, exclusion check, redirect safety, and rate-limit token.
3. If any check fails, the editor displays the denial reason and **no request is sent**; the denial is audit-logged.
4. On approval, the backend sends the request, normalizes the exchange via `response_handler.py`, masks tokens/PII via `evidence/redaction.py`, and stores the exchange.
5. `ResponseViewer.tsx` renders the sanitized status, headers, and pretty-printed body with timing.
6. Researcher sends the exchange to `Repeater.tsx` and changes the object ID to `1043`; that replay repeats the entire preflight and consumes another rate-limit token.
7. A response diff highlights an unauthorized data disclosure; researcher clicks "Create Finding", linking to `features/findings` and attaching redacted evidence from `features/evidence`.
8. `ManualTesting.tsx` records the check in `workbench/manual_tests.py` → `coverage/tracker.py`, and `audit/logger.py` captures every send, note, and finding creation.
