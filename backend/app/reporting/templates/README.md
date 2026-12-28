# Reporting Templates

## 1. Purpose
The `backend/app/reporting/templates` folder contains HTML templates used to render BugHunter Pro reports. Templates define presentation structure for full project reports and single-finding exports while the reporting service supplies validated data.

Templates must support clear, professional VAPT deliverables and safe rendering (no XSS, no leaking secrets).

## 2. What Goes Here
- `README.md` — This documentation.
- `finding_report_template.html` — Template for a single-finding report/export (title, severity, affected asset, description, reproduction, impact, remediation, evidence references).
- `full_report_template.html` — Template for full project/engagement reports (executive summary, scope, methodology/coverage, findings summary, detailed findings, evidence appendix).

## 3. CONCEPT/LOGIC

### `full_report_template.html`
- **Input:** Report context from `report_generator.py` (project metadata, scope summary, coverage stats, findings list, evidence refs, generated timestamp).
- **Process:** Render structured sections with loops/conditionals for severity groups, coverage tables, and finding details.
- **Output:** Complete HTML report document.
- **Validations / security rules:** Use auto-escaped templating variables; never render raw untrusted HTML from scanner output without sanitization; omit/redact sensitive evidence by default; include only workspace-authorized data provided by the service.

### `finding_report_template.html`
- **Input:** Single-finding context (finding fields, CVSS/CWE/CVE, asset/location, evidence references, timeline).
- **Process:** Render a focused remediation-oriented document for one finding.
- **Output:** HTML document suitable for PDF conversion.
- **Validations / security rules:** Same escaping/redaction rules as full report; show evidence hashes/IDs rather than raw secret-bearing content when possible.

## 3.1 Full PDF Field Set (Template Contract)

Both `full_report_template.html` and `finding_report_template.html` must provide slots for the complete PDF field set below. `report_generator.py` supplies these fields (plus report cover metadata, executive summary, coverage summary, and the mandatory **Scope & Limitations** disclaimer) and `pdf_export.py` / `finding_pdf_export.py` render them into PDFs. Missing fields display `Not recorded` — they are never silently dropped.

| # | Field | Template context key | Source |
|---|---|---|---|
| 1 | Target / scope reference | `target`, `scope_reference`, `program_name`, `policy_version` | `projects`, `scope_targets`, `excluded_targets`, `assets`, `programs` |
| 2 | Vuln title | `finding.title` | `findings.title` |
| 3 | Vuln type | `finding.vulnerability_type` | `findings.vulnerability_type` |
| 4 | Severity | `finding.severity` | `findings.severity` |
| 5 | CVSS score | `finding.cvss_score`, `finding.cvss_vector` | `findings.cvss_score` / vector |
| 6 | Description | `finding.description` | `findings.description` |
| 7 | Steps to reproduce | `finding.steps_to_reproduce` | `findings.steps_to_reproduce` |
| 8 | Request/response evidence | `finding.evidence.request_response` | `finding_evidence` + `evidence_files`, redacted by `evidence/redaction.py` |
| 9 | Screenshots | `finding.evidence.screenshots` | `finding_evidence` + `evidence_files`, redacted images with caption and SHA-256 |
| 10 | Impact | `finding.impact` | `findings.impact` |
| 11 | Remediation | `finding.remediation` | `findings.remediation` |
| 12 | Discovered date | `finding.discovered_at` | `findings.discovered_at` |
| 13 | Discovered by | `finding.discovered_by` | `findings.discovered_by` → `users` |
| 14 | Status | `finding.status` | `findings.status` (default reports: `validated` only) |
| 15 | Program reference | `finding.program_reference` | `findings.program_reference` |

Rendering rules: auto-escape every variable (no raw untrusted HTML from scanner output or finding notes); render only redacted evidence with `is_redacted = true` and verified SHA-256 hashes; include the four-state coverage table and **Scope & Limitations** disclaimer in full reports; never include unvalidated candidates as confirmed findings.

## 4. How It Connects
- **`app/reporting/report_generator.py`:** Builds the context and selects the template.
- **`app/reporting/html_export.py`:** Loads and renders these templates.
- **`app/reporting/pdf_export.py` / `finding_pdf_export.py`:** Convert rendered HTML/output into PDFs.
- **`app/findings/`, `app/evidence/`, `app/coverage/`:** Source of data rendered into templates (indirectly via report generator).

## 5. Example Flow
1. `report_generator.py` prepares a validated, redacted context for a full report.
2. `html_export.py` loads `full_report_template.html` and renders it with the context.
3. The rendered HTML is returned for preview or passed to `pdf_export.py` for PDF generation.
4. For a single finding export, the same path uses `finding_report_template.html` and `finding_pdf_export.py`.
