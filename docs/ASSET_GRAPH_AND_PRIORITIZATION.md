# Asset Graph, Discovery & Explainable Research Prioritization (v3 §21–§22)

## 1. Asset Graph

```text
Program → Scope Rule → Root Domain → Subdomain → Host → Service
       → Web Application → Endpoint → Parameter → Identity Context → Finding
```

Each node stores normalized value, type, source, timestamp, confidence, scope status, approval state, tags, DNS answers where relevant, and provenance. Graph edges live in `asset_relationships` (`database/DATABASE_DESIGN.md`); UI in `frontend/src/features/assets/*`, `recon/*`; discovery in `backend/app/scanners/recon/*` and `assets/inventory.py`.

**Approval rule:** every newly discovered subdomain, CNAME, IP, service, redirect destination, or endpoint is an **unapproved asset candidate** until it passes scope rules and receives explicit researcher approval. It never silently becomes in-scope.

## 2. Discovery Sources
- Passive DNS/subdomain imports and certificate transparency observations (approved data sources).
- In-scope HTTP/HTTPS probing, redirect-chain recording with scope validation at every hop, and virtual-host observations.
- Technology/server/framework/CMS fingerprinting with confidence labels.
- Sitemap, robots.txt, security.txt, and well-known path review.
- Budgeted in-scope crawling (depth, page, content-type, and rate limits), including authenticated crawling with explicitly supplied test accounts.
- JavaScript/source-map inventory and endpoint/parameter extraction from HTML/JS/OpenAPI/GraphQL/Postman.
- Duplicate asset/endpoint consolidation, tagging, and endpoint change history.

## 3. Historical Snapshots and Change Detection
Snapshots per project preserve the asset/endpoint inventory and response metadata over time. Change detection highlights: new endpoints, changed responses, new parameters, technology changes, and newly exposed services. Every asset displays its scope status and approval state; diffs feed the dashboard, coverage gaps, and prioritization signals.

## 4. Explainable Research Prioritization

Prioritize research using **explainable signals** only:
- Endpoint sensitivity and function type (auth, upload, export, payment, invitation, admin, object by ID).
- Authentication/role context and identity/tenant boundary.
- User-controlled input, trust boundaries, object identifiers, and ownership relationships.
- Changed endpoints and newly exposed services.
- Technology indicators and prior observations / false-positive history.
- Program policy (in-scope status, eligible classes, exclusions, rate limits).

**Every recommendation must explain**: why it was suggested, supporting evidence, uncertainty, and a safe next step. Do **not** invent vulnerabilities, silently execute an exploit, or produce black-box \"exploit probability\" scores. Recommendations surface in `frontend/src/features/dashboard/*`, `assets/*`, and `coverage/CoverageGaps.tsx`; backend logic belongs in `backend/app/assets/*` and `backend/app/coverage/gap_analysis.py`.

## 5. Security Rules
All discovery probes and imported targets pass `backend/app/policies/*` before requests; DNS answers and redirects are re-validated; passive discovery first; no unauthorized asset activation; no sensitive parameter values stored by default (parameter names only).
