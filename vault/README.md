# Vault

## PURPOSE
The `vault/` folder is the local secret and sensitive-material boundary for BugHunter Pro development/deployment. It holds secrets that must never be committed to version control: database credentials, JWT signing keys, MFA encryption keys, evidence-at-rest encryption keys, API tokens for external integrations, and program authorization documents when they contain confidential data. Production deployments should replace or back this folder with a managed secret service (e.g., Docker/Kubernetes secrets, Vault, AWS Secrets Manager).

## WHAT GOES HERE
- `README.md` — this document explaining secret categories, rotation, and access rules.
- (No code files; runtime secret files are created locally/operationally and ignored by `.gitignore`.) Expected local files/paths in later phases: `jwt_signing.key`, `evidence_master.key`, `db.env`, `integrations.env`, and `authorizations/` for signed scope/authorization artifacts.

## CONCEPT/LOGIC
- **Input**: operator-provided secrets and signed authorization records, or environment variables injected by the container runtime.
- **Process**: `backend/app/config.py` resolves secrets from environment variables or vault-mounted files at startup; `backend/app/core/security.py` loads signing/encryption keys; `backend/app/evidence/storage.py` and `integrity.py` use keys from here to encrypt and hash evidence; `backend/app/integrations/*` reads tool credentials from here rather than from database plain text.
- **Output**: in-memory key material for runtime crypto/API authentication; no secret values are returned through `/api/v1` or written to logs.
- **Validations / security rules**: `vault/*` is in `.gitignore` and excluded by `.dockerignore`; files use restrictive permissions (0600/0400); secrets are never embedded in `config/`, `.env.example`, frontend bundle, READMEs, or tests; keys are rotated periodically with documented re-encryption of evidence and token invalidation; audit logs record secret *usage* events (never secret values); authorization documents must be verified before `backend/app/policies/authorization.py` permits scanning.

## HOW IT CONNECTS
- `backend/app/config.py`, `backend/app/core/security.py`, `backend/app/auth/tokens.py`, `backend/app/evidence/storage.py`, `backend/app/integrations/*`, and `backend/app/policies/authorization.py` read secret material from here/environment.
- `infra/docker-compose.yml` mounts vault secrets read-only into backend and worker containers.
- `.gitignore` and `.dockerignore` keep vault contents out of Git and Docker layers; `scripts/setup_windows.ps1` creates the empty folder structure.
- `docs/SECURITY_MODEL.md` specifies rotation and storage requirements.

## EXAMPLE FLOW
1. Operator generates keys and stores them in `vault/` (or injects via environment/secret manager) before starting services.
2. Backend startup loads `jwt_signing.key` and `evidence_master.key` into memory via `backend/app/config.py` + `backend/app/core/security.py`.
3. `backend/app/auth/tokens.py` signs JWTs with the vault key; `frontend/src/services/api.ts` sends the JWT on subsequent requests.
4. `backend/app/policies/authorization.py` verifies a signed authorization artifact in `vault/authorizations/` before a scan may start.
5. `backend/app/evidence/storage.py` encrypts uploaded evidence with the vault key and stores ciphertext in `storage/`; on rotation, existing evidence is re-encrypted and old keys are retired.
