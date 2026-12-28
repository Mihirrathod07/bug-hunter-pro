# Integration Adapters & Import/Export Contract (v2 §3.12 / v3 §28)

## 1. Adapter Principles

Integrations are modular, optional, version-aware, and **disabled until explicitly configured and enabled per project**. Every adapter:
- Shows installed version and health status.
- Uses explicit per-project enablement and least privilege with explicit consent.
- Passes scope, exclusion, authorization, and rate-limit controls via `backend/app/policies/*` before any target interaction.
- Records exact command/options (allowlisted, no shell interpolation), tool version, stdout, stderr, exit status, and job timestamps in `tool_runs`.
- Normalizes output into common asset/observation/finding records (`scanners/common/result_parser.py`).
- Never silently executes against an unapproved target, auto-replays imported requests, auto-scans imported targets, or auto-submits reports.

## 2. Supported Tools and Formats

| Tool / Format | Intended Use | Adapter / Folder |
|---|---|---|
| Nmap | Authorized network discovery; XML import | `backend/app/integrations/nmap/*` |
| OWASP ZAP | Web scanner integration and report import | `backend/app/integrations/zap/*` |
| Burp Suite | Manual proxy workflow and supported export import | `backend/app/integrations/burp/*` |
| Nuclei | Approved template-based checks with strict scope/rate limits | `backend/app/integrations/nuclei/*` |
| Subfinder | Passive subdomain discovery | `integrations/` (planned adapter) |
| httpx | HTTP probing | `integrations/` (planned adapter) |
| Katana | In-scope crawling | `integrations/` (planned adapter) |
| ffuf | Controlled content discovery | `integrations/` (planned adapter) |
| SQLmap | Optional, explicitly approved SQLi validation workflow | `integrations/` (planned adapter) |
| Playwright | Browser-driven workflows and recorder | `integrations/` + `workbench/` |
| Semgrep | Source-code security checks | `integrations/` (planned adapter) |
| OpenAPI / Swagger | API inventory import (JSON/YAML) | `scanners/api/*`, `integrations/` |
| Postman | Collection import (Phase 2 enhancement) | `integrations/` (planned adapter) |
| SARIF | Standardized finding import/export where supported | `integrations/`, `reporting/*` |
| SBOM | Software composition analysis import | `integrations/`, `findings/*` |

## 3. Untrusted Import Handling

Imported files (HAR, Burp/ZAP exports, Nmap XML, SARIF, OpenAPI, Postman, scanner JSON) and imported URLs/commands are **untrusted**: validate schemas, enforce size limits, sanitize strings, check every referenced target against scope, strip secrets, record adapter version and provenance, and **never auto-replay or auto-scan**. Imported alerts remain `potential_observation` / `needs_manual_verification` until a researcher validates them.

## 4. Export Formats
Reports: PDF (ReportLab), HTML (templates), JSON, Markdown, and CSV for selected tables (`docs/API_DOCUMENTATION.md`, `backend/app/reporting/*`). All exports pass the report quality gate and privacy scan before download.

## 5. Later Controlled Extensions
Issue trackers, CVE/CWE/CVSS feeds, and notifications may be added only after their threat models and acceptance criteria are defined, and only with explicit consent and least privilege.
