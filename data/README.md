# Data

## PURPOSE
The `data/` folder holds non-secret, version-controlled or seedable data used by BugHunter Pro at startup or during local development: reference catalogs (CWE/CVSS/OWASP mappings), curated learning-lab content metadata, default severity rubrics, and sample fixtures for demos. It is distinct from `storage/` (runtime uploaded files), `payloads/` (active scanner payloads), and `vault/` (secrets).

## WHAT GOES HERE
- `README.md` — this document.
- (Placeholder now; later-phase files may include `cwe_catalog.json`, `owasp_api_top10.json`, `severity_rubric.json`, `learning_lab_catalog.json`, and `seed/` fixtures.)

## CONCEPT/LOGIC
- **Input**: static JSON/CSV reference data maintained by maintainers and reviewed for accuracy/licensing.
- **Process**: loaded by `backend/app/config.py` or specific modules (e.g., `findings/severity.py` for rubric weights, `scanners/api/owasp_api_top10.py` for category mappings, `frontend/src/features/learning-lab/` content via API); used read-only at runtime.
- **Output**: lookup tables for severity/CWE/OWASP classification, guided remediation text, and non-sensitive seed records for local dev.
- **Validations / security rules**: no credentials, real target lists, real findings, or PII in `data/`; JSON schema validated on load; content is read-only to the application process; demo fixtures use documentation-reserved ranges (`example.com`, `192.0.2.0/24`, `203.0.113.0/24`, `198.51.100.0/24`).

## HOW IT CONNECTS
- Referenced by `backend/app/findings/severity.py`, `backend/app/scanners/api/owasp_api_top10.py`, `backend/app/programs/policy_parser.py` (default policy templates), and `scripts/setup_database.py` (optional seeding).
- Exposed to `frontend/src/features/learning-lab/` and `findings/SeverityManager.tsx` through `backend/app/api/routes/*` where appropriate.
- Complements `payloads/` (active probes) and `config/` (tunable settings).

## EXAMPLE FLOW
1. Backend starts and loads reference catalogs from `data/` (or seeding script inserts them into PostgreSQL).
2. A scanner reports a candidate XSS issue; `findings/severity.py` uses the rubric/CWE catalog to compute severity and remediation text.
3. `scanners/api/owasp_api_top10.py` maps a BOLA finding to OWASP API1:2023 using `owasp_api_top10.json`.
4. `frontend/src/features/learning-lab/VulnerabilityGuides.tsx` fetches the corresponding guide metadata and displays it to the researcher.
