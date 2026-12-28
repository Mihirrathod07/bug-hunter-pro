# BugHunter Pro — API Documentation

## 1. Overview

All REST endpoints are mounted under **`/api/v1`** by `backend/app/api/router.py` and implemented in the 18 route modules under `backend/app/api/routes/`. Interactive OpenAPI/Swagger documentation is served by FastAPI at `/docs` (ReDoc at `/redoc`, raw spec at `/api/v1/openapi.json`).

This document lists **every planned endpoint** with method, path, purpose, and expected request/response shapes. Route logic is still scaffold placeholders; the shapes below are the canonical contract for Phase 1–12 implementation and for `frontend/src/services/api.ts` typed clients.

### Common Conventions
- **Base path:** `/api/v1` (omitted from individual path rows below; prepend `/api/v1` to every path).
- **Authentication:** `Authorization: Bearer <access_token>` on every endpoint except `POST /auth/register`, `POST /auth/login`, `POST /auth/password/forgot`, `POST /auth/password/reset`, and `/health`.
- **Workspace scoping:** `workspace_id`/`project_id` are validated against `workspace_members` in `core/permissions.py`; cross-tenant access returns `403`/`404` without leaking existence.
- **Pagination:** list endpoints accept `?limit=50&offset=0&sort_by=created_at&sort_order=desc` and return `{"items": [...], "total": int, "limit": int, "offset": int}`.
- **Async jobs:** scan/report launch endpoints return `202 Accepted` with `{"job_id": "<uuid>", "status": "queued"}` and stream progress via WebSocket `/ws/jobs/{job_id}`.
- **Error envelope:** `{"detail": {"code": "SCOPE_DENIED", "message": "...", "request_id": "<uuid>", "denial_reason": "..."}}` produced by `core/exceptions.py`. Common codes: `400 VALIDATION_ERROR`, `401 UNAUTHORIZED`, `403 FORBIDDEN` / `SCOPE_DENIED` / `AUTHORIZATION_REQUIRED`, `404 NOT_FOUND`, `409 CONFLICT`, `422 UNPROCESSABLE_ENTITY`, `429 RATE_LIMITED` (with `retry_after_ms`), `500 INTERNAL_ERROR`, `503 DEPENDENCY_UNAVAILABLE`.
- **Audit:** every mutation emits an event through `backend/app/audit/logger.py` with correlation `request_id`.
- **Security gate:** every scan/recon/workbench/tool endpoint runs `policies/target_resolver.py` → `scope_validator.py` → `exclusion_checker.py` → `authorization.py` → `rate_limits.py` before enqueue or outbound traffic.

---

## 2. Endpoint Inventory by Route Module

### 2.1 `auth.py` — Public Authentication & Sessions

| Method | Path | Purpose | Request shape | Response shape |
|---|---|---|---|---|
| `POST` | `/auth/register` | Create account and send verification email | `{"email": "a@b.com", "password": "...", "full_name": "...", "timezone": "UTC"}` | `201 {"id": "<uuid>", "email": "a@b.com", "status": "pending_verification"}` |
| `POST` | `/auth/login` | Verify password + optional TOTP, issue token pair | `{"email": "a@b.com", "password": "...", "totp_code": "123456"}` | `{"access_token": "<jwt>", "refresh_token": "<jwt>", "token_type": "bearer", "expires_in": 900, "mfa_required": false}` |
| `POST` | `/auth/refresh` | Rotate refresh token and issue new access token | `{"refresh_token": "<jwt>"}` | `{"access_token": "<jwt>", "refresh_token": "<jwt>", "token_type": "bearer", "expires_in": 900}` |
| `POST` | `/auth/logout` | Revoke current session/refresh token | `{"refresh_token": "<jwt>"}` (or header only) | `204` / `{"status": "logged_out"}` |
| `POST` | `/auth/password/forgot` | Issue single-use reset token (no account enumeration) | `{"email": "a@b.com"}` | `202 {"status": "if_exists_sent"}` |
| `POST` | `/auth/password/reset` | Set new password and revoke all sessions | `{"token": "<reset_token>", "new_password": "..."}` | `{"status": "password_reset"}` |
| `GET` | `/auth/me` | Current authenticated identity and enabled features | — | `{"id": "<uuid>", "email": "a@b.com", "full_name": "...", "status": "active", "mfa_enabled": true, "workspaces": [{"id": "<uuid>", "name": "...", "role": "researcher"}]}` |

---

### 2.2 `users.py` — User Profiles & Admin User Management

| Method | Path | Purpose | Request shape | Response shape |
|---|---|---|---|---|
| `GET` | `/users/me` | Detailed own profile (Phase 2) | — | `{"id": "<uuid>", "email": "...", "full_name": "...", "timezone": "UTC", "avatar_ref": null, "mfa_enabled": false, "last_login_at": "..."}` |
| `PATCH` | `/users/me` | Update own profile fields | `{"full_name": "...", "timezone": "...", "avatar_ref": "..."}` | Updated user object |
| `GET` | `/users/{id}` | Admin view of a user account | — | `{"id": "...", "email": "...", "status": "active", "failed_login_count": 0, "created_at": "..."}` |
| `GET` | `/workspaces/{wid}/users` | List members of a workspace | `?role=researcher&status=active` | `{"items": [{"user_id": "...", "email": "...", "role": "researcher", "status": "active"}], "total": 1, ...}` |

---

### 2.3 `dashboard.py` — Aggregated Dashboard Views

| Method | Path | Purpose | Request shape | Response shape |
|---|---|---|---|---|
| `GET` | `/dashboard/summary` | Counts of assets, findings by severity, active jobs, coverage % | `?workspace_id=<uuid>&project_id=<uuid>&range=30d` | `{"assets_total": 42, "findings_by_severity": {"critical": 0, "high": 2, "medium": 5, "low": 3, "informational": 1}, "candidate_findings": 4, "jobs_running": 1, "coverage_pct": 68.5}` |
| `GET` | `/dashboard/recent-activity` | Recent audit/job/finding activity feed | `?workspace_id=<uuid>&limit=20` | `{"items": [{"action": "scan_started", "actor": "...", "target": "...", "created_at": "...", "decision": "allow"}], "total": 20}` |
| `GET` | `/dashboard/metrics` | Time-series metrics (findings, jobs, coverage) | `?workspace_id=<uuid>&project_id=<uuid>&from=...&to=...&interval=day` | `{"series": [{"date": "2026-12-01", "findings_validated": 1, "jobs_completed": 3, "coverage_pct": 50.0}]}` |

---

### 2.4 `workspaces.py` — Tenants & Memberships

| Method | Path | Purpose | Request shape | Response shape |
|---|---|---|---|---|
| `POST` | `/workspaces` | Create a workspace (creator becomes `owner`) | `{"name": "Acme Security", "slug": "acme-security", "description": "..."}` | `201 {"id": "<uuid>", "name": "...", "slug": "...", "owner_id": "...", "role": "owner"}` |
| `GET` | `/workspaces` | List workspaces the caller belongs to | `?limit=50&offset=0` | `{"items": [{"id": "...", "name": "...", "slug": "...", "role": "researcher", "status": "active"}], "total": 1}` |
| `GET` | `/workspaces/{id}` | Workspace detail | — | `{"id": "...", "name": "...", "settings": {}, "member_count": 4, "status": "active"}` |
| `PATCH` | `/workspaces/{id}` | Update workspace metadata (admin) | `{"name": "...", "description": "...", "status": "active"}` | Updated workspace object |
| `POST` | `/workspaces/{id}/members` | Invite/add a member with role | `{"email": "a@b.com"}` or `{"user_id": "<uuid>", "role": "researcher"}` | `201 {"workspace_id": "...", "user_id": "...", "role": "researcher", "status": "invited"}` |
| `DELETE` | `/workspaces/{id}/members/{user_id}` | Remove/suspend a membership (admin) | — | `204` / `{"status": "removed"}` |

---

### 2.5 `programs.py` — Bug Bounty Programs & Policy Import

| Method | Path | Purpose | Request shape | Response shape |
|---|---|---|---|---|
| `POST` | `/programs` | Register a HackerOne/Bugcrowd/Intigriti/internal program | `{"workspace_id": "<uuid>", "name": "Acme Public Bounty", "platform": "hackerone", "external_reference": "acme", "policy_url": "https://...", "notes": "..."}` | `201 {"id": "<uuid>", "name": "...", "platform": "hackerone", "status": "draft", "policy_version_id": "<uuid>"}` |
| `GET` | `/programs` | List programs in workspace | `?workspace_id=<uuid>&platform=hackerone&status=active` | `{"items": [{"id": "...", "name": "...", "platform": "...", "status": "active"}], "total": 1}` |
| `GET` | `/programs/{id}` | Program detail incl. active policy version | — | `{"id": "...", "name": "...", "default_rate_limits": {"requests_per_second": 5}, "allowed_test_types": ["passive", "active"], "test_window": {...}, "policy_version": {...}}` |
| `PATCH` | `/programs/{id}` | Update program metadata / trigger policy re-parse | `{"policy_url": "...", "status": "active", "notes": "..."}` | Updated program object |
| `DELETE` | `/programs/{id}` | Archive/delete a program (restricted if projects exist) | — | `204` / `{"status": "archived"}` |

---

### 2.6 `projects.py` — Engagements & Authorization Proofs

| Method | Path | Purpose | Request shape | Response shape |
|---|---|---|---|---|
| `POST` | `/projects` | Create an engagement (starts `awaiting_authorization`) | `{"workspace_id": "<uuid>", "program_id": "<uuid>", "name": "Q4 Web Assessment", "description": "...", "start_date": "2026-12-01", "end_date": "2027-01-31"}` | `201 {"id": "<uuid>", "status": "awaiting_authorization", "program_id": "...", "authorization_valid": false}` |
| `GET` | `/projects` | List projects in workspace | `?workspace_id=<uuid>&program_id=<uuid>&status=active` | `{"items": [{"id": "...", "name": "...", "status": "active", "authorization_valid": true}], "total": 1}` |
| `GET` | `/projects/{id}` | Project detail with scope/authorization summary | — | `{"id": "...", "status": "active", "policy_version_id": "...", "authorization": {"id": "...", "valid_to": "...", "status": "VALID"}, "targets_summary": {"inclusions": 3, "exclusions": 2}}` |
| `PATCH` | `/projects/{id}` | Update project metadata/status (transition to `active` requires valid proof) | `{"name": "...", "status": "active", "lead_user_id": "<uuid>", "settings": {}}` | Updated project object (or `403 AUTHORIZATION_REQUIRED`) |
| `POST` | `/projects/{id}/authorization-proof` | Attach/verify ownership or signed authorization proof | `multipart/form-data`: `type=signed_program_terms`, `issuer=...`, `reference=...`, `valid_from=...`, `valid_to=...`, `allowed_test_types=["passive","active"]`, `file=<doc>` | `201 {"id": "<uuid>", "project_id": "...", "type": "signed_program_terms", "valid_from": "...", "valid_to": "...", "file_hash": "<sha256>", "verification_status": "VERIFIED"}` |

---

### 2.7 `scope.py` — Scope Rules & Preflight Check

| Method | Path | Purpose | Request shape | Response shape |
|---|---|---|---|---|
| `GET` | `/projects/{id}/scope` | Get inclusion/exclusion rules and authorization status | — | `{"inclusions": [{"id": "...", "kind": "wildcard_domain", "pattern": "*.acme.example", "schemes": ["https"], "ports": [443, 8443]}], "exclusions": [{"id": "...", "kind": "exact_host", "pattern": "admin.acme.example"}], "authorization_status": "VALID"}` |
| `POST` | `/projects/{id}/scope/rules` | Add inclusion or exclusion rule (admin/lead; audited) | `{"action": "allow"\|"deny", "type": "domain"\|"cidr"\|"url"\|"ip_range", "pattern": "*.acme.example", "schemes": ["https"], "ports": [443], "notes": "..."}` | `201 {"id": "<uuid>", "action": "allow", "pattern": "...", "is_active": true}` |
| `PATCH` | `/scope/rules/{rule_id}` | Update rule pattern/ports/active flag | `{"pattern": "...", "ports": [443, 8443], "is_active": false}` | Updated rule object |
| `DELETE` | `/scope/rules/{rule_id}` | Deactivate/delete a scope rule | — | `204` / `{"status": "removed"}` |
| `POST` | `/projects/{id}/scope/check` | Dry-run full policy preflight without sending traffic | `{"target": "https://shop.acme.example:8443/search", "test_type": "active"}` | `{"in_scope": true, "excluded": false, "matched_rule": "INC-1", "authorization": "VALID", "rate_limit": {"allowed": true, "requests_per_second": 5}, "resolved_ips": ["203.0.113.10"], "reason": null}` (or `{"in_scope": false, "denial_reason": "excluded", ...}`) |

---

### 2.8 `assets.py` — Asset Inventory

| Method | Path | Purpose | Request shape | Response shape |
|---|---|---|---|---|
| `GET` | `/projects/{id}/assets` | List discovered/manual assets | `?type=subdomain&tag=prod&source=manual&status=active&q=...` | `{"items": [{"id": "...", "type": "subdomain", "value": "shop.acme.example", "resolved_ips": ["203.0.113.10"], "status": "verified", "technologies": ["nginx"], "first_seen_at": "...", "last_seen_at": "..."}], "total": 42}` |
| `POST` | `/projects/{id}/assets` | Manually add an asset (validated against scope) | `{"type": "domain", "value": "acme.example", "tags": ["prod"], "source": "manual"}` | `201 {"id": "<uuid>", "type": "domain", "value": "...", "status": "new"}` (or `403 SCOPE_DENIED`) |
| `GET` | `/assets/{id}` | Asset detail incl. relationships/history | — | `{"id": "...", "value": "...", "relationships": [{"type": "resolves_to", "child": "203.0.113.10"}], "metadata": {}}` |
| `PATCH` | `/assets/{id}` | Update tags/status/metadata | `{"tags": ["prod", "api"], "status": "verified"}` | Updated asset object |
| `POST` | `/projects/{id}/assets/import` | Bulk import from file/reference (scope filtered) | `multipart/form-data`: `file=<csv/json/txt>` or `{"source": "nmap", "raw_ref": "artifacts/..."}` | `202 {"imported": 12, "rejected_out_of_scope": 3, "job_id": "<uuid>"}` |

---

### 2.9 `recon.py` — Reconnaissance Jobs & Results

| Method | Path | Purpose | Request shape | Response shape |
|---|---|---|---|---|
| `POST` | `/projects/{id}/recon/jobs` | Enqueue passive/active recon (policy preflight first) | `{"targets": ["acme.example"], "profile": "passive", "passive_only": true, "checks": ["subdomain", "dns", "technology"]}` | `202 {"job_id": "<uuid>", "status": "queued", "targets_validated": 1}` |
| `GET` | `/projects/{id}/recon/jobs` | List recon jobs | `?status=completed&limit=50&offset=0` | `{"items": [{"job_id": "...", "status": "completed", "progress_pct": 100, "started_at": "...", "finished_at": "..."}], "total": 3}` |
| `GET` | `/recon/jobs/{job_id}` | Recon job status/progress | — | `{"job_id": "...", "status": "running", "progress_pct": 62, "error_summary": null, "results_count": 18}` |
| `GET` | `/projects/{id}/recon/results` | Discovered assets/subdomains/DNS records | `?job_id=<uuid>&check_type=subdomain` | `{"items": [{"asset_id": "...", "type": "subdomain", "value": "api.acme.example", "source": "subdomain.py", "resolved_ips": ["203.0.113.11"]}], "total": 18}` |

---

### 2.10 `web_vapt.py` — Web Application VAPT

| Method | Path | Purpose | Request shape | Response shape |
|---|---|---|---|---|
| `POST` | `/projects/{id}/web-vapt/scans` | Enqueue web scan after scope/authorization/rate checks | `{"target_url": "https://shop.acme.example:8443/search?q=test", "profile": "normal", "depth": 2, "allowed_tests": ["xss", "sqli", "csrf", "ssrf", "idor", "auth", "session", "headers", "config"], "auth_context_ref": null, "high_risk_confirmed": false}` | `202 {"job_id": "<uuid>", "status": "queued", "target": "...", "queued_at": "..."}` (or `403 SCOPE_DENIED` / `AUTHORIZATION_REQUIRED`) |
| `GET` | `/web-vapt/scans/{job_id}` | Scan status, progress, and candidate summary | — | `{"job_id": "...", "status": "running", "progress_pct": 45, "candidate_findings": 2, "coverage": {"tested": 12, "inconclusive": 1, "not_applicable": 2}}` |
| `GET` | `/projects/{id}/web-vapt/scans` | List web VAPT jobs | `?status=completed&module=xss` | `{"items": [{"job_id": "...", "check_type": "xss", "status": "completed", "target": "..."}], "total": 4}` |
| `POST` | `/web-vapt/scans/{job_id}/cancel` | Request cancellation of a running/queued scan | `{"reason": "operator_stop"}` | `{"job_id": "...", "status": "cancelled"}` |

---

### 2.11 `api_vapt.py` — API VAPT

| Method | Path | Purpose | Request shape | Response shape |
|---|---|---|---|---|
| `POST` | `/projects/{id}/api-vapt/scans` | Enqueue API tests (OpenAPI/GraphQL/endpoint/BOLA/JWT/rate-limit) | `{"base_url": "https://api.acme.example", "spec_url_or_file": "https://api.acme.example/openapi.json", "auth_scheme_ref": "vault/...", "profile": "normal", "allowed_tests": ["bola", "jwt", "auth", "rate_limit", "owasp_api_top10"]}` | `202 {"job_id": "<uuid>", "status": "queued", "endpoints_discovered": 0}` |
| `GET` | `/api-vapt/scans/{job_id}` | API scan status and endpoint findings summary | — | `{"job_id": "...", "status": "running", "progress_pct": 30, "endpoints_tested": 14, "candidate_findings": 1}` |
| `GET` | `/projects/{id}/api-vapt/scans` | List API VAPT jobs | `?status=completed` | `{"items": [{"job_id": "...", "base_url": "...", "status": "completed"}], "total": 2}` |

---

### 2.12 `network_vapt.py` — Network VAPT

| Method | Path | Purpose | Request shape | Response shape |
|---|---|---|---|---|
| `POST` | `/projects/{id}/network-vapt/scans` | Enqueue safe-profile network assessment | `{"targets": ["203.0.113.0/24"], "ports": "top100", "profile": "safe", "safe_mode": true, "checks": ["host_discovery", "port_scan", "service_detection", "ssl_tls", "vuln_assessment"]}` | `202 {"job_id": "<uuid>", "status": "queued", "targets_validated": 1}` |
| `GET` | `/network-vapt/scans/{job_id}` | Network scan status/progress | — | `{"job_id": "...", "status": "running", "progress_pct": 20, "hosts_found": 3}` |
| `GET` | `/projects/{id}/network-vapt/scans` | List network VAPT jobs | `?status=completed` | `{"items": [{"job_id": "...", "profile": "safe", "status": "completed"}], "total": 1}` |

---

### 2.13 `findings.py` — Candidate & Validated Findings

| Method | Path | Purpose | Request shape | Response shape |
|---|---|---|---|---|
| `GET` | `/projects/{id}/findings` | List findings (filter by status/severity) | `?status=validated&severity=high&asset_id=<uuid>&q=xss` | `{"items": [{"id": "...", "title": "Reflected XSS in /search", "severity": "high", "cvss_score": 6.1, "status": "validated", "program_reference": "H1-123456"}], "total": 8}` |
| `GET` | `/findings/{id}` | Full finding detail incl. evidence refs | — | `{"id": "...", "title": "...", "vulnerability_type": "xss_reflected", "severity": "high", "cvss_score": 6.1, "cvss_vector": "CVSS:3.1/...", "cwe": "CWE-79", "description": "...", "steps_to_reproduce": "...", "impact": "...", "remediation": "...", "status": "validated", "discovered_by": "<uuid>", "discovered_at": "...", "program_reference": "...", "evidence": [{"id": "...", "type": "request_response", "is_redacted": true}]}` |
| `POST` | `/findings` | Manually create a candidate/new finding | `{"project_id": "<uuid>", "asset_id": "<uuid>", "title": "...", "vulnerability_type": "...", "severity": "medium", "description": "...", "steps_to_reproduce": "...", "impact": "...", "remediation": "..."}` | `201 {"id": "<uuid>", "status": "candidate", "fingerprint": "<sha256>"}` |
| `PATCH` | `/findings/{id}` | Edit finding content/severity/CVSS/program reference | `{"title": "...", "severity": "high", "cvss_score": 7.4, "cwe": "CWE-89", "description": "...", "steps_to_reproduce": "...", "impact": "...", "remediation": "...", "program_reference": "..."}` | Updated finding object |
| `POST` | `/findings/{id}/status` | Transition lifecycle (`candidate` → `triaged` → `validated`/`false_positive`/`duplicate`/`fixed`) | `{"status": "validated", "comment": "Confirmed in browser with researcher account", "duplicate_of_id": null}` | `{"id": "...", "status": "validated", "validated_by": "<uuid>", "validated_at": "..."}` |
| `POST` | `/findings/{id}/evidence` | Attach an already-uploaded evidence file | `{"evidence_file_id": "<uuid>", "evidence_type": "screenshot", "caption": "...", "is_redacted": true}` | `201 {"id": "...", "finding_id": "...", "evidence_file_id": "..."}` |

---

### 2.14 `evidence.py` — Encrypted Redacted Evidence

| Method | Path | Purpose | Request shape | Response shape |
|---|---|---|---|---|
| `POST` | `/evidence/upload` | Upload and redact evidence (size/MIME checked, encrypted, hashed) | `multipart/form-data`: `file=<png/har/txt/json>`, `project_id=<uuid>`, `finding_id=<uuid>`, `evidence_type=request_response` | `201 {"id": "<uuid>", "original_filename": "...", "content_type": "image/png", "size_bytes": 48210, "sha256_hash": "...", "redaction_status": "redacted", "storage_ref": "..."}` |
| `GET` | `/evidence/{id}` | Evidence metadata or redacted preview (RBAC + integrity verified) | `?preview=true` | `{"id": "...", "content_type": "...", "sha256_hash": "...", "is_redacted": true, "download_url": "/api/v1/evidence/{id}/content"}` |
| `GET` | `/findings/{id}/evidence` | List evidence attached to a finding | — | `{"items": [{"id": "...", "evidence_type": "screenshot", "caption": "...", "is_redacted": true}], "total": 2}` |
| `DELETE` | `/evidence/{id}` | Soft-delete evidence (admin/owner; audited) | — | `204` / `{"status": "deleted"}` |

---

### 2.15 `reports.py` — Report Generation & Download

| Method | Path | Purpose | Request shape | Response shape |
|---|---|---|---|---|
| `POST` | `/projects/{id}/reports` | Queue/generate technical, executive, finding, or coverage report | `{"template": "full_report", "format": "pdf"\|"html", "scope_sections": ["executive_summary", "scope", "coverage", "findings", "appendix"], "severities": ["critical", "high", "medium"], "include_evidence": true, "include_redacted_evidence_only": true}` | `202 {"report_id": "<uuid>", "job_id": "<uuid>", "status": "queued", "download_url": "/api/v1/reports/{report_id}/download"}` |
| `GET` | `/reports/{id}` | Report status and metadata | — | `{"id": "...", "report_type": "technical", "format": "pdf", "status": "ready", "sha256_hash": "...", "generated_at": "...", "generated_by": "<uuid>"}` |
| `GET` | `/projects/{id}/reports` | List generated reports | `?format=pdf&status=ready` | `{"items": [{"id": "...", "format": "pdf", "status": "ready", "generated_at": "..."}], "total": 3}` |
| `GET` | `/reports/{id}/download` | Download redacted report artifact (RBAC gated, audited) | — | `200 application/pdf` or `text/html` with `Content-Disposition: attachment; filename="..."`; `409` if integrity mismatch |

---

### 2.16 `coverage.py` — Four-State Coverage

| Method | Path | Purpose | Request shape | Response shape |
|---|---|---|---|---|
| `GET` | `/projects/{id}/coverage` | List coverage records with states and reasons | `?module=web_vapt&state=inconclusive&asset_id=<uuid>` | `{"items": [{"asset_id": "...", "module": "web_vapt", "check_name": "xss_dom", "state": "inconclusive", "reason": "WAF blocked probe", "updated_at": "..."}], "total": 25}` |
| `GET` | `/projects/{id}/coverage/matrix` | `module × target` coverage matrix + gaps | — | `{"matrix": [{"asset": "shop.acme.example", "web_vapt": {"tested": 6, "not_tested": 1, "inconclusive": 1, "not_applicable": 2}}], "totals": {"tested": 40, "not_tested": 5, "inconclusive": 3, "not_applicable": 7}, "gaps": [...]}` |
| `POST` | `/projects/{id}/coverage/items` | Record/update manual coverage state | `{"asset_id": "<uuid>", "module": "workbench", "check_name": "manual_authz", "state": "tested"\|"not_tested"\|"inconclusive"\|"not_applicable", "reason": "...", "notes": "..."}` | `201 {"id": "<uuid>", "state": "tested", "updated_at": "..."}` |

---

### 2.17 `integrations.py` — External Tool Adapters

| Method | Path | Purpose | Request shape | Response shape |
|---|---|---|---|---|
| `GET` | `/integrations` | List configured integrations and health state | `?workspace_id=<uuid>` | `{"items": [{"id": "...", "name": "nuclei", "display_name": "Nuclei", "status": "connected", "safe_profile": "safe", "last_health_check_at": "..."}], "total": 2}` |
| `POST` | `/integrations/{name}/connect` | Configure tool/API connection (secret stored as `vault/` ref) | `{"workspace_id": "<uuid>", "display_name": "...", "endpoint_url": "http://127.0.0.1:8080", "secret_ref": "vault/integrations/nuclei", "safe_profile": "safe", "config": {"timeout": 300}}` | `201 {"id": "<uuid>", "name": "nuclei", "status": "connected"}` |
| `POST` | `/integrations/{name}/import` | Import Nmap/Nuclei/Burp/ZAP results (normalized to assets/candidates) | `multipart/form-data`: `file=<xml/json/har>` or `{"raw_ref": "artifacts/...", "project_id": "<uuid>"}` | `202 {"job_id": "<uuid>", "assets_created": 5, "candidates_created": 2, "rejected_out_of_scope": 1}` |
| `POST` | `/integrations/webhooks` | Register webhook for scan/finding events | `{"url": "https://...", "events": ["scan.completed", "finding.validated"], "secret_ref": "vault/webhooks/..."}` | `201 {"id": "<uuid>", "status": "connected", "events": [...]}` |
| `DELETE` | `/integrations/{id}` | Remove an integration/webhook | — | `204` / `{"status": "removed"}` |

---

### 2.18 `settings.py` — Global & Workspace Settings

| Method | Path | Purpose | Request shape | Response shape |
|---|---|---|---|---|
| `GET` | `/settings` | Effective non-secret application/scanner settings | — | `{"default_rate_limits": {"requests_per_second": 5, "max_concurrent_jobs": 4}, "scan_defaults": {"passive_only": false}, "notification_prefs": {}, "retention": {"artifact_days": 30}, "payload_set_version": "1.0.0"}` |
| `PATCH` | `/settings` | Platform-admin setting changes (bounded by safe ceilings; audited) | `{"default_rate_limits": {"requests_per_second": 3}, "retention": {"artifact_days": 14}}` | Updated settings object |
| `GET` | `/workspaces/{id}/settings` | Workspace-level settings | — | `{"workspace_id": "...", "default_rate_limits": {...}, "notification_prefs": {...}}` |
| `PATCH` | `/workspaces/{id}/settings` | Workspace-admin setting changes (audited) | `{"notification_prefs": {"scan_completed": true}, "scan_defaults": {"profile": "normal"}}` | Updated workspace settings object |

---

## 3. Non-REST Endpoints

| Method | Path | Purpose | Shape |
|---|---|---|---|
| `GET` | `/health` | Liveness probe (DB/Redis readiness reported in `/ready` if enabled) | `200 {"status": "ok"}` |
| `GET` | `/api/v1/openapi.json` | Generated OpenAPI 3 spec | JSON schema document |
| `GET` | `/docs`, `/redoc` | Interactive API documentation | HTML |
| `WS` | `/ws/jobs/{job_id}` | Live job progress and console output for authorized workspace members (`frontend/src/services/websocket.service.ts` → `ConsolePanel.tsx`) | Messages: `{"event": "progress", "progress_pct": 45, "message": "..."}`, `{"event": "completed", "job_id": "..."}` |
| `WS` | `/ws/notifications` | In-app notifications stream | `{"event": "notification", "id": "...", "title": "..."}` |

---

## 4. Security Enforcement by Endpoint Category

| Category | Auth / RBAC | Policy preflight | Audit |
|---|---|---|---|
| `auth.py` public endpoints | No JWT (rate-limited, anti-enumeration) | N/A | Login, failure, logout, reset |
| User/workspace/scope/program/project CRUD | JWT + role (`admin`, `lead`, `researcher`, `viewer`) | Scope edits validated for syntax/ambiguity; `projects` activation requires valid proof | All mutations |
| `assets.py` writes/import | JWT + `asset:write` | `target_resolver` + `scope_validator` + `exclusion_checker` | Create/update/import |
| `recon.py`, `web_vapt.py`, `api_vapt.py`, `network_vapt.py` launch | JWT + `scan:run` | **Full pipeline** (at enqueue **and** per outbound request in worker) | `SCAN_STARTED`, `POLICY_DENIED`, `SCAN_COMPLETED` |
| `findings.py`, `evidence.py` | JWT + `finding:write` / `evidence:write` | Workspace-scoped queries; redaction before storage/display | Status changes, uploads, downloads |
| `reports.py` | JWT + `report:export` | Only `VALIDATED` findings, redacted evidence, limitations disclaimer | `REPORT_EXPORTED`, download |
| `coverage.py`, `dashboard.py` | JWT + `read` | Workspace/project filtering | Manual coverage changes |
| `integrations.py`, `settings.py` | JWT + `admin` | Tool targets through policy pipeline; secrets as `vault/` refs | Connect/import/config changes |

Reference: `backend/app/api/routes/README.md` (route-to-module mapping), `docs/SCOPE_VALIDATION.md` (preflight detail), `database/DATABASE_DESIGN.md` (persisted shapes), `docs/SECURITY_MODEL.md` (12 rules).

---

## 5. v3 Extension Endpoints (Planned Interfaces)

The 18 scaffold route modules in §2 implement the baseline `/api/v1` contract. The v3.0 Bug Bounty research expansion (`docs/PROGRAM_POLICY_REGISTRY.md`, `docs/AUTHENTICATION_PROFILES.md`, `docs/COVERAGE_MATRIX.md`, `docs/SAFE_EXECUTION_BUDGETS.md`, `docs/RESULT_CLASSIFICATION.md`) adds the following endpoints when those milestones are implemented. They are **planned contracts**, not active scaffold routes; each inherits the same JWT/RBAC, `workspace_id` filter, policy preflight, redaction, and audit rules as §4.

| Method | Path | Purpose | Request shape | Response shape |
|---|---|---|---|---|
| `POST` | `/programs/{id}/policies/import` | Import pasted policy text or structured scope file; extract candidate domains, URLs, IP ranges, exclusions, prohibited actions, rate limits, report instructions | `{"source_url": "...", "policy_text": "...", "format": "text\|json\|csv"}` | `{"policy_version_id": "...", "status": "pending_review", "extracted": {"in_scope": [], "exclusions": [], "prohibited": [], "rate_limits": {}, "report_instructions": ""}, "uncertain_rules": []}` |
| `GET` | `/programs/{id}/policies` | List immutable policy snapshots with capture timestamp, content hash, source confidence, activation state | — | `{"versions": [{"id": "...", "captured_at": "...", "hash": "...", "active": true}]}` |
| `GET` | `/programs/{id}/policies/diff?from={v1}&to={v2}` | Show policy/scope differences between two snapshots | — | `{"added": [], "removed": [], "modified": [], "material_change": true}` |
| `POST` | `/programs/{id}/policies/{version}/activate` | Explicit researcher approval/activation of extracted rules; pauses affected scheduled jobs on material change | `{"approved_by": "...", "confirm": true}` | `{"policy_version_id": "...", "active": true, "paused_jobs": []}` |
| `POST` | `/projects/{id}/reportability-check` | Evaluate a finding against the approved policy snapshot; guidance only | `{"finding_id": "...", "policy_version_id": "..."}` | `{"label": "Likely eligible\|Likely excluded\|Unclear", "reason": "...", "policy_reference": "..."}` |
| `GET` | `/projects/{id}/policy-decisions` | Query allow/deny decision log with reasons, request/job IDs, and snapshot IDs | `?outcome=deny&job_id=...` | `{"decisions": [{"outcome": "deny", "reason": "...", "target": "...", "policy_snapshot_id": "..."}]}` |
| `GET` / `POST` | `/projects/{id}/auth-profiles` | List / create named authorized test identities and roles (encrypted secret reference, never plaintext secrets) | `{"name": "...", "role": "...", "tenant": "...", "secret_ref": "..."}` | `{"id": "...", "name": "...", "role": "...", "expires_at": "...", "revoked": false}` |
| `DELETE` | `/projects/{id}/auth-profiles/{profile_id}` | Revoke and delete an auth profile (audited) | — | `{"revoked": true}` |
| `GET` / `POST` | `/projects/{id}/coverage-matrix` | Read or update endpoint × role × vulnerability-family coverage states (`not_applicable`, `not_tested`, `tested`, `potential`, `confirmed`, `blocked_by_policy`, `needs_manual_review`) | `{"endpoint_id": "...", "test_id": "...", "state": "...", "reason": "..."}` | `{"cells": [{"endpoint_id": "...", "test_id": "...", "state": "...", "heuristic": false, "reason": "..."}], "catalogue_version": "..."}` |
| `POST` | `/projects/{id}/jobs/{job_id}/emergency-stop` | Global/project kill switch for active jobs (audited; safe cancellation) | `{"reason": "..."}` | `{"cancelled_jobs": ["..."], "emergency_stop": true}` |
| `GET` | `/projects/{id}/asset-graph` | Asset graph and change detection (candidate/approved status, new endpoints, new parameters, technology/service changes) | `?include_candidates=true` | `{"nodes": [], "edges": [], "changes": [], "recommendations": [{"reason": "...", "evidence": [], "uncertainty": "...", "safe_next_step": "..."}]}` |

**Rules for all §5 endpoints:** policy extraction is advisory until explicitly approved; recommendations must explain supporting evidence, uncertainty, and a safe next step (no black-box exploit probability); no endpoint may auto-authorize assets, auto-replay imported requests, auto-scan imported targets, or auto-submit reports.
