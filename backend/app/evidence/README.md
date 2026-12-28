# Evidence Module

## 1. Purpose
The `backend/app/evidence` module manages proof artifacts for findings and manual tests: HTTP captures, screenshots, logs, scanner output snippets, and exported files. It ensures evidence is stored safely, traceable, tamper-evident, and access-controlled.

Evidence often contains secrets/PII and must be treated as sensitive. This module enforces upload validation, redaction support, encrypted storage, and integrity hashing.

## 2. What Goes Here
- `README.md` — This documentation.
- `integrity.py` — SHA-256 hashing and verification utilities for evidence blobs; generates/validates integrity metadata.
- `redaction.py` — Redaction utilities for secrets/PII in text/binary-adjacent representations (tokens, cookies, auth headers, emails, keys) before preview/storage where required.
- `storage.py` — Storage backend abstraction (local/dev encrypted-at-rest path, object-store/S3-compatible later). Handles write/read/delete and encryption/decryption.
- `upload.py` — Upload orchestration: validates request, streams file, computes hash, applies redaction policy, stores blob, persists metadata.

## 3. CONCEPT/LOGIC

### `upload.py`
- **Input:** File stream/multipart upload, workspace/project/finding context, actor, content-type/filename, evidence type.
- **Process:** Validate size/MIME/extension; stream to temp; compute SHA-256; optionally redact text content; encrypt/store via `storage.py`; persist metadata record.
- **Output:** Evidence metadata record (id, hash, size, mime, storage key, redaction status).
- **Validations / security rules:** Enforce max size and allowed MIME types; do not trust filename/Content-Type alone (magic-byte sniff when applicable); workspace RBAC required; disallow executable uploads from being served as active content.

### `integrity.py`
- **Input:** Bytes/stream.
- **Process:** Compute SHA-256 incrementally during upload; verify hash on retrieval or audit check.
- **Output:** Hex digest and verification result.
- **Validations / security rules:** Use constant-time comparison for hash checks; mismatch marks evidence as tampered and blocks trust until reviewed; hash recorded in DB/audit.

### `storage.py`
- **Input:** Encrypted/plain blob (per policy), storage key/path.
- **Process:** Write/read/delete using configured backend; encrypt at rest (envelope encryption or app-level AES-GCM) and decrypt on authorized read.
- **Output:** Storage key and byte stream.
- **Validations / security rules:** Keys scoped by workspace/project; no public URLs by default; server-side authorization before read; secrets/keys come from config, never hardcoded.

### `redaction.py`
- **Input:** Text content, headers, HAR/request-response captures.
- **Process:** Apply pattern- and context-based redaction (Authorization, Cookie, API keys, bearer tokens, passwords, PII patterns); produce redacted preview/copy.
- **Output:** Redacted content + redaction report (what categories were redacted).
- **Validations / security rules:** Redaction is best-effort but mandatory for previews; original may be stored encrypted only when necessary and access-controlled; never log raw secrets.

## 4. How It Connects
- **`app/models/evidence.py`:** Canonical metadata table (hash, storage key, owner, finding linkage).
- **`app/findings/`:** Findings attach evidence IDs; validation may require evidence presence.
- **`app/workbench/`:** Manual request/response captures can be saved as evidence.
- **`app/reporting/`:** Reports include evidence references/previews; exports must respect redaction.
- **`app/audit/events.py`:** Upload/read/delete/export actions emit audit events with actor and evidence ID.
- **`app/workspaces/permissions.py`:** Workspace RBAC gates access.

## 5. Example Flow
1. Analyst uploads a screenshot and an HTTP capture for a finding.
2. `upload.py` validates MIME/size and workspace permissions.
3. `integrity.py` computes SHA-256 while streaming; `redaction.py` redacts tokens/cookies in text previews.
4. `storage.py` encrypts and writes the blob to the configured backend and returns a storage key.
5. Evidence metadata is saved (`models/evidence.py`) and linked to the finding; an `evidence.uploaded` audit event is emitted.
6. On report generation or UI view, authorization is checked, hash can be re-verified, and only redacted previews are shown by default.
