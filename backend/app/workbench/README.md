# Workbench Module

## 1. Purpose
The `backend/app/workbench` module provides the manual testing workspace for BugHunter Pro: crafting/replaying HTTP requests, inspecting responses, and storing analyst notes/manual test records. It supports human-driven VAPT workflows (similar in spirit to repeater-style tooling) while enforcing the same safety rules as automated scanners.

Every request sent from the workbench must pass policy checks. Workbench data may contain sensitive payloads and must be handled carefully.

## 2. What Goes Here
- `README.md` — This documentation.
- `manual_tests.py` — CRUD and execution records for manual test cases (name, target, request template, expected/actual outcome, linked finding).
- `notes.py` — Analyst notes attached to projects/assets/findings/tests, with author and timestamps.
- `request_handler.py` — Builds and sends manual HTTP requests on behalf of the user after policy validation; captures request metadata.
- `response_handler.py` — Normalizes captured responses (status, headers, body, timing, size), extracts safe previews, and persists/redacts sensitive content as needed.

## 3. CONCEPT/LOGIC

### `request_handler.py`
- **Input:** User-composed request (method, URL, headers, body, cookies), project/workspace context, actor identity.
- **Process:** Parse/normalize request; resolve target; run `policies.target_resolver`, `scope_validator`, `exclusion_checker`, `authorization`, and `rate_limits`; send via controlled HTTP client; capture redirects for validation.
- **Output:** Execution record with request/response references and timing.
- **Validations / security rules:** Default deny on policy failure; block dangerous header injection/SSRF-to-internal targets; validate every redirect hop via `redirect_validator.py`; enforce max body/timeout; never execute arbitrary shell from request input.

### `response_handler.py`
- **Input:** Raw HTTP response (status, headers, bytes/body, timing), capture policy.
- **Process:** Normalize headers, detect content type, bound body size, generate safe preview, compute hashes/metadata, optionally redact secrets/PII.
- **Output:** Structured response object for UI/storage.
- **Validations / security rules:** Size limits to prevent memory abuse; mark binary content; redact sensitive tokens/cookies in stored previews where policy requires; preserve raw evidence only through `app/evidence` when explicitly saved.

### `manual_tests.py`
- **Input:** Manual test DTO (project, asset/URL, steps, request/response refs, result).
- **Process:** Persist test case, link to findings/assets, update status (pass/fail/inconclusive).
- **Output:** Manual test record.
- **Validations / security rules:** Workspace-scoped; actor must have permission; mutating actions emit audit events; linked targets must be policy-eligible.

### `notes.py`
- **Input:** Note text, attachment context (project/asset/finding/test), actor.
- **Process:** Create/update/delete notes with timestamps and author.
- **Output:** Note records.
- **Validations / security rules:** Sanitize/render safely in frontend (stored XSS defense); workspace-scoped access; audit deletions/edits as configured.

## 4. How It Connects
- **`app/policies/`:** Mandatory gate for all outbound requests and redirect chains.
- **`app/projects/` & `app/assets/`:** Workbench actions are scoped to project assets.
- **`app/evidence/`:** Saved request/response artifacts can be promoted to evidence with integrity hashing and redaction.
- **`app/findings/`:** Manual tests can produce or link to findings.
- **`app/audit/events.py`:** Request execution, note/test mutations, and policy denials emit audit events.
- **`app/api/v1/` workbench routes:** UI calls these handlers/services.

## 5. Example Flow
1. Analyst composes an HTTP request in the workbench UI for a project target.
2. `request_handler.py` normalizes the request and resolves the target.
3. Policy checks run: authorization, scope, exclusion, rate limit; redirect validator is configured for any follow-up redirects.
4. If allowed, the request is sent; `response_handler.py` normalizes and safely previews the response.
5. Analyst saves the exchange as a manual test (`manual_tests.py`) and optionally adds notes (`notes.py`).
6. If the exchange proves a vulnerability, the analyst promotes artifacts to `app/evidence` and creates/links a finding; all mutating steps emit audit events.
