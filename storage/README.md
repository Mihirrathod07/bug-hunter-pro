# Storage

## PURPOSE
The `storage/` folder is the local file-storage root for uploaded and generated sensitive artifacts at runtime: evidence screenshots, HAR/request-response captures, report source files, signed authorization attachments, and encrypted payload blobs. It is separate from `artifacts/` (raw intermediate tool output) and `reports/` (final exported reports), and must never be publicly served by the frontend.

## WHAT GOES HERE
- `.gitkeep` — keeps the empty folder tracked in Git; runtime contents are ignored via `.gitignore`.
- `README.md` — this document.
- Runtime structure in later phases: `evidence/<project_id>/<evidence_id>.enc`, `uploads/<workspace_id>/`, `authorizations/<program_id>/`, and `temp/` for transient processing.

## CONCEPT/LOGIC
- **Input**: evidence uploads from `frontend/src/features/evidence/UploadEvidence.tsx` and `ScreenshotManager.tsx`, request/response captures from `frontend/src/features/workbench/`, and authorization PDFs from program setup.
- **Process**: `backend/app/evidence/upload.py` validates MIME type/magic bytes and size limits, `redaction.py` scrubs secrets/PII, `storage.py` writes encrypted bytes under a UUID-derived path, and `integrity.py` records SHA-256 hash + metadata in PostgreSQL (`backend/app/models/evidence.py`). Retrieval re-verifies the hash before serving an authorized user a redacted copy.
- **Output**: encrypted files on disk plus evidence metadata rows; redacted previews returned to UI and exports to `reports/`.
- **Validations / security rules**: path traversal impossible (server-generated UUID paths only); extension allowlist + magic-byte verification; max file size from `config/app.json`; encryption keys from `vault/`; RBAC/workspace ownership check on every download; integrity mismatch triggers alert and refuses to serve; `.gitkeep` is the only committed file; production should mount an encrypted/managed object store volume.

## HOW IT CONNECTS
- `backend/app/evidence/{upload,storage,redaction,integrity}.py` read/write here; metadata lives in `backend/app/models/evidence.py` and `backend/app/findings/service.py`.
- `frontend/src/features/evidence/*` uploads/views redacted evidence; `backend/app/reporting/*` pulls evidence into exports saved in `reports/`.
- `infra/docker-compose.yml` mounts a persistent volume at `storage/`; `.gitignore` excludes all runtime contents.

## EXAMPLE FLOW
1. Researcher uploads an XSS screenshot in `UploadEvidence.tsx` attached to a finding.
2. `evidence/upload.py` checks MIME/size and calls `evidence/redaction.py` to blur/mask session cookies and tokens.
3. `evidence/storage.py` encrypts the image with the `vault/` key and writes `storage/evidence/<project_id>/<uuid>.enc`.
4. `evidence/integrity.py` computes SHA-256 and stores the hash/path in PostgreSQL.
5. On view/export, the file is decrypted, hash-verified, and served only to authorized workspace members or embedded (redacted) in `reports/`.
