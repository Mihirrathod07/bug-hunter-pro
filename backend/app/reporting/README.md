# Reporting Module

## 1. Purpose
The `backend/app/reporting` module generates professional VAPT/bug-bounty reports from canonical project data. It turns findings, evidence, coverage, and asset context into deliverables (HTML/PDF) suitable for technical remediation and executive review.

Reports are security-sensitive documents: they may include exploit details and evidence. Generation and export must be workspace-scoped, permission-gated, redaction-aware, and audited.

## 2. What Goes Here
- `README.md` — This documentation.
- `templates/` — HTML/Jinja-style report templates (full report, single-finding report). See `templates/README.md`.
- `finding_pdf_export.py` — Generates a PDF export for a single finding (or finding bundle) using the finding template and evidence references.
- `html_export.py` — Renders report data to HTML (preview or downloadable artifact) using templates.
- `pdf_export.py` — Renders full/project-level reports to PDF (or converts rendered HTML to PDF via the chosen backend).
- `report_generator.py` — Orchestrates report assembly: gathers data, computes summaries, selects template, applies redaction rules, and calls exporters.

## 3. CONCEPT/LOGIC

### `report_generator.py`
- **Input:** Project/report request (workspace/project ID, report type, date range, include evidence/redacted mode, actor).
- **Process:** Validate permissions; query findings/assets/coverage/evidence metadata; compute executive summary stats (severity counts, coverage %, top risks); build template context; invoke HTML/PDF exporter.
- **Output:** Report artifact metadata (path/storage key, format, checksum) or rendered HTML.
- **Validations / security rules:** Workspace scoping on every query; enforce export permission; exclude false positives unless explicitly requested; apply redaction defaults for sensitive evidence; emit audit event for generation/export.

### `html_export.py`
- **Input:** Template name/path, report context object.
- **Process:** Load template from `templates/`, render with escaped variables, embed safe evidence previews/links.
- **Output:** HTML string/file.
- **Validations / security rules:** Auto-escape template rendering to prevent XSS in generated reports; do not embed raw unredacted secrets; only include authorized evidence references.

### `pdf_export.py` / `finding_pdf_export.py`
- **Input:** Report/finding context, template, output options.
- **Process:** Render template (or structured document) and convert to PDF; attach metadata (title, project, generated time, classification).
- **Output:** PDF bytes/file path.
- **Validations / security rules:** Limit export size/time; sanitize file names; include report watermark/classification when configured; store generated artifacts via controlled storage and audit access.

## 3.1 Mandatory PDF Field Set (Full Report and Single-Finding PDFs)

Every PDF produced by `pdf_export.py` (full/technical/executive report) and `finding_pdf_export.py` (single-finding PDF) must render the following fields from `findings`, `assets`, `projects`, `programs`, `evidence`, and `users`. `report_generator.py` verifies that all required keys are present before calling an exporter; missing values render as `Not recorded` rather than silently omitting a section.

| # | PDF Field | Source (DB / module) | Notes |
|---|---|---|---|
| 1 | Target / scope reference | `projects`, `scope_targets`, `excluded_targets`, `assets`, `programs` | Target URL/host/CIDR, project and program name, inclusion/exclusion summary and policy version. |
| 2 | Vuln title | `findings.title` | Headline of the finding. |
| 3 | Vuln type | `findings.vulnerability_type` | e.g. `xss_reflected`, `sqli_boolean`, `bola`, `tls_weak_cipher`; OWASP/CWE mapping. |
| 4 | Severity | `findings.severity` | `critical` / `high` / `medium` / `low` / `informational`. |
| 5 | CVSS score | `findings.cvss_score`, `findings.cvss_vector` | Base score and vector (provisional until validated). |
| 6 | Description | `findings.description` | Technical explanation and root cause. |
| 7 | Steps to reproduce | `findings.steps_to_reproduce` | Numbered steps, payloads, and conditions required to reproduce. |
| 8 | Request/response evidence | `finding_evidence` + `evidence_files` (`request_response`, `har`, `log`) | **Redacted** HTTP request/response excerpts with `Authorization`/`Cookie`/tokens/PII masked via `evidence/redaction.py`. |
| 9 | Screenshots | `finding_evidence` + `evidence_files` (`screenshot`) | **Redacted** proof images; caption, evidence ID, and SHA-256 integrity hash. |
| 10 | Impact | `findings.impact` | Business/security consequence used in executive summary and finding detail. |
| 11 | Remediation | `findings.remediation` | Concrete fix, configuration change, and verification guidance. |
| 12 | Discovered date | `findings.discovered_at` | UTC timestamp printed in finding metadata and timeline. |
| 13 | Discovered by | `findings.discovered_by` → `users.full_name` / `email` | Researcher attribution; never expose password hashes or private user fields. |
| 14 | Status | `findings.status` | Default reports include only `validated`; candidate/false-positive counts are reported separately. |
| 15 | Program reference | `findings.program_reference` | HackerOne/Bugcrowd/Intigriti report ID or internal engagement ticket. |

Additional mandatory sections in `full_report_template.html`: executive summary (severity counts, top risks), methodology and four-state coverage summary (`tested`, `not_tested`, `inconclusive`, `not_applicable`), evidence appendix (redacted), and a **Scope & Limitations** disclaimer stating that testing was bounded by scope/exclusions and that no scanner or assessment can guarantee discovery of every vulnerability or a bounty award.

**Export rules:** only `VALIDATED` findings by default; `evidence_files.redaction_status` must be `redacted` or `no_sensitive_data`; `finding_evidence.is_redacted` must be true; all template variables auto-escaped; every generation and download emits an `audit/` event.

## 4. How It Connects
- **`app/findings/`:** Primary source of vulnerability data, severity, status, remediation notes.
- **`app/evidence/`:** Provides evidence metadata/previews; integrity hashes can be included in reports.
- **`app/coverage/`:** Supplies coverage matrix/gap summaries for executive/technical sections.
- **`app/projects/` & `app/assets/`:** Provide scope, target inventory, and project metadata.
- **`app/workspaces/permissions.py`:** Gates report generation/export.
- **`app/audit/events.py`:** Report generation/download/export actions are audited.
- **`app/jobs/`:** Large report generation can be queued as a background job.

## 5. Example Flow
1. User requests a full project PDF report.
2. `report_generator.py` checks RBAC and loads project, findings, assets, coverage, and evidence metadata (workspace-scoped).
3. It builds a report context (executive summary, findings by severity, coverage gaps, evidence references) and applies redaction rules.
4. `html_export.py` renders `templates/full_report_template.html`; `pdf_export.py` converts/renders to PDF.
5. Artifact metadata (hash/storage key) is stored/returned; `audit/events.py` records `report.exported`.
6. The user downloads the report through an authorized endpoint.
