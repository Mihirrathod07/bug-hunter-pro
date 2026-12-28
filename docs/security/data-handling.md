# Data Handling, Secrets & Privacy (v2 §3.10, §7 / v3 §19, §25, §30)

## 1. Data Minimization Principle

Store enough detail to reproduce and review an assessment — target/asset, endpoint, test execution, sanitized observation, redacted HTTP evidence, finding, retest, report — without retaining unnecessary secrets or personal data. Default to **sanitized/minimized evidence**; raw traffic only when necessary and authorized.

## 2. secrets and Authentication Profiles

- All secrets (JWT signing keys, evidence encryption key, DB credentials, integration tokens, authorization documents, test-identity credentials) live in `vault/` or environment variables — never in `config/`, `frontend/`, source control, fixtures, or logs.
- Auth profiles (`docs/AUTHENTICATION_PROFILES.md`) store named test identities, roles, tenants, and permission levels in an OS-backed/encrypted secret store where available; otherwise secrets are runtime-only and the limitation is clearly disclosed in the UI.
- Never log passwords, cookies, `Authorization` headers, refresh tokens, CSRF secrets, or private keys. Support expiry, rotation, revocation, and deletion of auth profiles; never collect real users' credentials or auto-create accounts unless program policy permits and the researcher confirms.
- Key rotation procedure: generate new key → re-encrypt evidence and invalidate active refresh sessions → retire old key → audit the rotation event.

## 3. Evidence Vault

- Uploads validate MIME type/magic bytes, size, and filename (UUID storage paths under `storage/`).
- `backend/app/evidence/redaction.py` masks `Authorization`, `Cookie`, `Set-Cookie`, `X-API-Key`, passwords/tokens/secrets in JSON and text, email/phone/PII patterns, and sensitive screenshot regions **before** persistence and export.
- Each evidence file records title, description, author, timestamp, source, test ID, tool version, scope snapshot, provenance, redaction metadata, and SHA-256 hash (`integrity.py`); a hash mismatch blocks download.
- Access is project/RBAC gated; annotated screenshots and request/response excerpts are supported; deletion is audited and uses secure deletion where feasible.

## 4. Privacy Scan Before Export

`backend/app/reporting/report_generator.py` runs a privacy scan before producing any HTML/PDF/JSON/Markdown export: verify secret/PII redaction, exclude unnecessary personal records, check screenshot annotations and minimum proof, and **block unsafe exports pending manual review**. Reports stay drafts until manually reviewed; the researcher submits through the program's official process — AutoVAPT never auto-submits.

## 5. Retention, Backup, Export and Deletion

- Configurable retention per workspace/project (`config/app.json`): raw artifacts (`artifacts/`) expire first; findings, evidence metadata, authorization proofs, coverage, and audit logs are retained for the engagement/legal period and archived rather than deleted.
- Backup/restore procedures must be tested via migrations/backup/restore tests in `tests/integration/`; encrypted backups protect `vault/`, database, and `storage/`.
- Project export packages include sanitized findings/evidence/reports/history; project deletion removes secrets first, records an `audit_logs` deletion event, and respects retention holds.
- Structured redacted logs in `logs/` are rotated and excluded from telemetry/crash reports.

## 6. Threat Model of AutoVAPT Itself

| Threat | Mitigation |
|---|---|
| Malicious target returning huge bodies, redirects, DNS rebinding | Response size caps, redirect/IP revalidation, IP pinning, timeouts, circuit breakers |
| Malicious imported file (HAR, Burp/ZAP XML, Nmap XML, SARIF, OpenAPI) | Strict schema validation, size limits, sanitization, scope check, never auto-replay, no shell interpolation |
| Malicious integration or tool output path traversal | Fixed reviewed adapters, allowlisted arguments, isolated worker filesystem, UUID storage paths |
| Local privilege escalation / cross-tenant access | Non-root containers, least-privilege DB role, RBAC on every API operation, `workspace_id` filters, CSRF protection for cookie sessions, strict CORS/security headers |
| Secret leakage in logs/evidence/reports | Redaction filters, privacy scan before export, no secrets in fixtures, audit on exports |

Related: `docs/SECURITY_MODEL.md`, `docs/SAFE_EXECUTION_BUDGETS.md`, `database/DATABASE_DESIGN.md`.
