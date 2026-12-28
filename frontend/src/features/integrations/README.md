# Integrations

## 1. PURPOSE

This feature folder manages **external tooling and third-party API connections** for BugHunter Pro — connecting scanners such as Burp Suite, OWASP ZAP, Nmap, and Nuclei, plus bug-bounty platform or notification APIs. It lets administrators configure tool paths/options, register connections, verify health, and import or dispatch work through the backend without exposing credentials to the browser.

Integrations are policy-bound: an external tool may only be invoked against authorized, in-scope targets, and imported results pass through the same backend validation, redaction, deduplication, and audit pipeline as native scanners.

## 2. WHAT GOES HERE

- `README.md` — This architecture and implementation guide for the Integrations feature.
- `IntegrationList.tsx` — Catalog of available/configured integrations: tool name (Burp, ZAP, Nmap, Nuclei, third-party APIs), category, status (`AVAILABLE`/`CONFIGURED`/`CONNECTED`/`ERROR`/`DISABLED`), health-check timestamp, last sync/import, capability badges, and enable/disable/test/test-import controls.
- `ToolConfiguration.tsx` — Per-tool configuration screens: executable path or worker image, version detection, default scan profiles/timing templates, allowed-option guardrails, output format/parser selection, resource limits, and scope-policy binding for any targets passed to the tool.
- `ApiConnections.tsx` — Third-party API connection manager: base URL, auth method (API key, OAuth token, vaulted credential reference), webhook/event subscriptions, field/scope mapping, test-connection action, sync status, and revocation.

## 3. CONCEPT/LOGIC

**Cross-cutting rules for every component in this folder:**
- **Input:** authenticated administrator/workspace owner, integration type, non-secret configuration fields, vaulted credential references (never raw secrets), and optional target/import selection.
  - **Process:** UI calls `frontend/src/services/api.ts` → `backend/app/api/routes/integrations.py` → `backend/app/integrations/integration_manager.py`, which delegates to tool adapters (`integrations/burp/`, `integrations/zap/`, `integrations/nmap/`, `integrations/nuclei/`) and reads defaults from `config/scanner-config.json`. Health checks and imports run through `backend/app/jobs/queue.py` / `jobs/worker.py`.
  - **Output:** integration status, imported normalized results, findings/evidence/coverage updates, and audit events.
  - **Validations / security rules:** the UI **never bypasses backend scope checks**. Before any tool is invoked on a target, `policies/authorization.py`, `policies/scope_validator.py`, `policies/exclusion_checker.py`, and `policies/rate_limits.py` must approve the exact target list; tool arguments are constructed and validated server-side to prevent argument/command injection and arbitrary flag escalation. Secrets are stored only in the backend vault/config and referenced by ID; the API never returns plaintext keys to the browser. Imported tool output is parsed by `scanners/common/result_parser.py`, passed through `evidence/redaction.py`, checked with `findings/duplicate_detection.py`, and converted into findings via `findings/service.py` — raw external reports are never trusted as authoritative. All configuration changes, connection tests, dispatches, imports, and revocations are written to `backend/app/audit/logger.py`.

**Component-specific logic:**

- `IntegrationList.tsx` — **Input:** integration registry and health status from `integration_manager.py`.
  - **Process:** displays capabilities and connectivity; "Test Connection" triggers a backend health check without sending scan traffic to targets.
  - **Output:** status dashboard and enable/disable state.
  - **Validations:** disabling an integration cancels queued dispatches for it; only workspace admins may enable/disable; status changes audit-logged.
- `ToolConfiguration.tsx` — **Input:** tool identifier, profile options, resource caps, target scope binding, and credential reference.
  - **Process:** `integration_manager.py` validates allowed flags/profiles against `config/scanner-config.json` and `policies/` before persisting configuration.
  - **Output:** sanitized configuration record with detected version.
  - **Validations:** shell/command metacharacters and dangerous flags (e.g., denial-of-service or out-of-scope pivoting options) are rejected; timing/concurrency is bounded by `policies/rate_limits.py`; credentials never appear in config echoes or logs.
- `ApiConnections.tsx` — **Input:** connection name, base URL, auth type, vaulted secret reference, subscribed events/webhooks, and field mapping.
  - **Process:** backend performs server-side connectivity/auth verification, stores only metadata + secret reference, and maps inbound/outbound payloads.
  - **Output:** connection status, sync history, redacted payload previews.
  - **Validations:** outbound URLs are validated against an allowlist where required; webhook signatures are verified; responses containing PII/tokens are redacted by `evidence/redaction.py` before display; revoking a connection invalidates its tokens and is audit-logged.

## 4. HOW IT CONNECTS

- `features/integrations/IntegrationList.tsx` → `services/api.ts` → `backend/app/api/routes/integrations.py` → `backend/app/integrations/integration_manager.py` → adapters `backend/app/integrations/burp/`, `zap/`, `nmap/`, `nuclei/` → `config/scanner-config.json`.
- `features/integrations/ToolConfiguration.tsx` → `api/routes/integrations.py` → `integration_manager.py` → `policies/scope_validator.py` + `policies/exclusion_checker.py` + `policies/authorization.py` + `policies/rate_limits.py` → `backend/app/jobs/queue.py` → `backend/app/jobs/worker.py`.
- `features/integrations/ApiConnections.tsx` → `api/routes/integrations.py` → `integration_manager.py` → `backend/app/core/security.py` (vault/secret handling) + `backend/app/evidence/redaction.py`.
- Import result chain: tool adapters → `backend/app/scanners/common/result_parser.py` → `backend/app/findings/duplicate_detection.py` → `backend/app/findings/service.py` → `features/findings`; artifacts → `backend/app/evidence/upload.py` + `evidence/redaction.py` → `features/evidence`; execution events → `backend/app/coverage/tracker.py` → `features/coverage`.
- All changes and dispatches → `backend/app/audit/events.py` → `backend/app/audit/logger.py` → `features/audit`.

## 5. EXAMPLE FLOW

1. An admin opens `IntegrationList.tsx` and sees Nmap and Nuclei available; they configure Nmap profiles in `ToolConfiguration.tsx`, referencing a vaulted credential ID rather than entering a secret.
2. `integration_manager.py` validates the profile against `config/scanner-config.json`, rejects unsafe flags, and stores only sanitized config; `audit/logger.py` records the change.
3. A researcher selects an authorized in-scope CIDR and clicks "Run via Nmap"; backend runs `authorization.py`, `scope_validator.py`, `exclusion_checker.py`, and `rate_limits.py`, then enqueues the adapter job in `jobs/queue.py`.
4. The worker invokes the tool with server-constructed arguments; results are returned to `scanners/common/result_parser.py` for normalization.
5. `evidence/redaction.py` removes sensitive banner content and `findings/duplicate_detection.py` checks for existing issues before `findings/service.py` creates candidates.
6. `IntegrationList.tsx` shows the completed sync, `features/findings` shows deduplicated candidates, and `features/coverage` credits only the approved execution.
7. In `ApiConnections.tsx`, the admin tests a webhook connection; backend verifies signatures, redacts response previews, and logs the test.
