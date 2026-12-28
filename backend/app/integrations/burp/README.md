# Burp Integration

## 1. Purpose
The `backend/app/integrations/burp` folder adapts Burp Suite data (exports/issues) into BugHunter Pro. It primarily supports importing Burp findings and related HTTP evidence so teams can centralize results in one workspace.

Burp imports may contain sensitive request/response data. Import handling must be safe, scoped, redaction-aware, and audited.

## 2. What Goes Here
- `README.md` — This documentation.
- (Future implementation files, to be added when coding begins) e.g. `importer.py` (Burp XML/JSON import), `parser.py`, `normalizer.py`, `schemas.py`.

> Note: This folder currently contains only this README. The file list above reflects the current state; new files should be added here and documented when implemented.

## 3. CONCEPT/LOGIC

### Importer/Parser (planned)
- **Input:** Burp export file (XML/JSON as supported), project/workspace context, actor.
- **Process:** Parse issues, hosts, paths, severity/confidence, issue detail, and request/response evidence; map to canonical finding/asset/evidence DTOs.
- **Output:** Import summary (created/merged/skipped counts) and artifact refs.
- **Validations / security rules:** Safe parser (no XXE for XML); enforce file size/type limits; workspace RBAC required; sanitize HTML-rich Burp fields before storage/rendering; redact secrets in request/response evidence previews.

### Normalizer (planned)
- **Input:** Parsed Burp issue records.
- **Process:** Map Burp severity/confidence to internal severity/confidence; normalize URLs/assets; construct fingerprints for dedupe.
- **Output:** `FindingCandidate` objects for `findings/service.py`.
- **Validations / security rules:** Do not blindly trust imported severity; preserve original Burp severity/type; imported findings must be associated with in-scope project targets or flagged for review.

## 4. How It Connects
- **`app/integrations/integration_manager.py`:** Registers Burp import capability.
- **`app/jobs/`:** Large imports can run as background jobs.
- **`app/findings/service.py`:** Dedupes/validates/persists imported findings.
- **`app/assets/`:** Creates/links affected assets/endpoints.
- **`app/evidence/`:** Stores request/response proof and original import artifact with integrity hash.
- **`app/audit/events.py`:** Import action and results are audited.

## 5. Example Flow
1. User uploads a Burp issues export to a project.
2. Importer validates file type/size and permissions, then parses issues safely.
3. Normalizer maps each issue to a canonical finding candidate and associated asset.
4. Request/response snippets are redacted as needed and stored as evidence.
5. `findings/service.py` dedupes and persists findings; import summary is returned.
6. Audit event records who imported the file, counts, and timestamp.
