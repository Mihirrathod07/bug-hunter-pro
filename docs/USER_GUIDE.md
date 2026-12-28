# BugHunter Pro — User Guide

This guide walks an authorized researcher through day-to-day use of BugHunter Pro: logging in, navigating the sidebar, setting up an authorized engagement, running a scan, triaging findings, viewing evidence, tracking coverage, and downloading a PDF report.

> **Before you begin:** BugHunter Pro is only for assets you own or are explicitly authorized to test (your own lab, an internal VAPT engagement with written sign-off, or a bug bounty program whose policy you have read and accepted). All targets are validated by the backend before any request is sent. Automated output is a **candidate** until you validate it, and no tool can guarantee finding every vulnerability or receiving a bounty. See `docs/SECURITY_MODEL.md`.

---

## 1. Sign In and Choose a Workspace

1. Open the frontend URL (local dev: `http://127.0.0.1:5173`).
2. Register or sign in with your email and password; complete email verification and TOTP MFA enrollment if enabled by your workspace.
3. After login you land on the **Dashboard** (`frontend/src/features/dashboard/`).
4. Use the **workspace selector** in the top-left/sidebar header to choose the workspace for your engagement. Your role (`owner`, `admin`, `lead`, `researcher`, `viewer`) determines which controls are visible; the backend enforces the same permissions.

---

## 2. Navigate the Sidebar

The sidebar (`frontend/src/components/layout/Sidebar.tsx`) groups modules by workflow:

| Sidebar Group / Item | Feature Folder | What you do there |
|---|---|---|
| **Dashboard** | `features/dashboard/` | Overview of assets, findings by severity, running jobs, coverage %, recent activity |
| **Workspaces** | `features/workspaces/` | Members and roles (admin/owner) |
| **Programs** | `features/programs/` | Add a HackerOne/Bugcrowd/Intigriti/internal program, inspect its policy, scope, and rate limits |
| **Projects** | `features/projects/` | Create an engagement, attach authorization proof, set status to `active` |
| **Scope & Authorization** | `features/scope/` | Review allowed/excluded targets and authorization status (`VALID`, `EXPIRED`, `MISSING`, `AMBIGUOUS`); run a dry-run scope check |
| **Assets & Recon** | `features/assets/`, `features/recon/` | View asset inventory, import assets, run subdomain/DNS/technology recon and watch live console output |
| **Web VAPT** | `features/web-vapt/` | XSS, SQLi, CSRF, SSRF, IDOR, Authentication, Session, Security Headers, Configuration views |
| **API VAPT** | `features/api-vapt/` | Endpoint discovery, Auth/Authz, BOLA/IDOR, JWT, Rate Limit, OWASP API Top 10 views |
| **Network VAPT** | `features/network-vapt/` | Host discovery, port/service scanning, SSL/TLS, CVE/NVT, configuration audit |
| **Workbench** | `features/workbench/` | Manual request editor, response viewer/repeater, research notes |
| **Findings** | `features/findings/` | Candidate list, severity/CVSS/CWE, triage and validation, duplicate detection |
| **Evidence** | `features/evidence/` | Upload, preview, redact, and verify evidence files |
| **Coverage** | `features/coverage/` | Four-state coverage matrix (`TESTED`, `NOT_TESTED`, `INCONCLUSIVE`, `NOT_APPLICABLE`) and gap analysis |
| **Reports** | `features/reports/` | Generate and download technical, executive, or per-finding PDF/HTML reports |
| **Audit, Integrations, Settings, Learning Lab** | `features/{audit,integrations,settings,learning-lab}/` | Audit trail, external tools, preferences, methodology guides |

---

## 3. Set Up an Authorized Engagement (One-Time per Project)

1. **Add a Program** → `Programs` → **New Program**: choose platform (`hackerone`, `bugcrowd`, `intigriti`, `internal`), enter the program name and policy URL/reference. The platform parses the policy into versioned inclusions, exclusions, test windows, allowed test types, and rate limits (`ProgramPolicy.tsx`).
2. **Create a Project** → `Projects` → **New Project**: select the program, give the engagement a name and dates. The project starts as `awaiting_authorization`.
3. **Attach Authorization Proof** → open the project → **Authorization Proof**: upload the signed authorization/ownership document and fill in type, issuer, reference, `valid_from`, `valid_to`, and `allowed_test_types`. An admin/lead verifies it. Only then can the project become `active`.
4. **Review Scope** → `Scope & Authorization`: confirm `AllowedTargets.tsx` and `ExcludedTargets.tsx` reflect the program policy and check `AuthorizationStatus.tsx` shows **`VALID`**. Use `ScopeCheck.tsx` for a dry run on a target before launching anything.

If authorization is `MISSING`, `EXPIRED`, or `AMBIGUOUS`, scan launch buttons are disabled — and even if a request were sent directly to the API, the backend would deny it.

---

## 4. Run a Scan (Main Workflow)

**Example: XSS scan of an in-scope web target**

1. Click **Web VAPT** in the sidebar → select **XSS Analysis** (`XSSAnalysis.tsx`).
2. Pick the active **Project** and enter the target URL (e.g., `https://shop.acme.example:8443/search?q=test`).
3. Choose a **profile** (`normal` vs. high-impact) and select checks (e.g., reflected, stored, DOM XSS).
4. Read and tick the **scope/authorization confirmation** checkbox. If you selected disruptive or intrusive checks, an additional explicit **high-risk confirmation** is required, and it only works if the authorization proof permits those test types.
5. Click **Start Scan**. The browser sends the request to FastAPI — it does **not** contact the target.
6. The backend runs `policies/*`: target resolution, scope inclusion, exclusion precedence, authorization proof, rate limits, and redirect/IP validation. On denial you see a clear reason (`excluded`, `out_of_scope`, `authorization_expired`, `rate_limit_exceeded`, …) and nothing is sent.
7. On approval, the job is queued. Watch live progress and scanner output in `ConsolePanel.tsx` (WebSocket) and the job status card (`progress_pct`, `status`, candidate count). You can **Cancel** a running job.
8. When the job completes, the view lists **candidate findings** with severity badges and links to the Findings module; coverage states (`TESTED`, `INCONCLUSIVE`, `NOT_APPLICABLE`) are updated automatically.

The same pattern applies to **Recon**, **API VAPT**, and **Network VAPT**; for manual exploration use **Workbench → Request Editor**, which sends every request through the identical backend policy gate.

---

## 5. View and Validate Findings

1. Click **Findings** in the sidebar → filter by project, status (`candidate`, `triaged`, `validated`, `false_positive`, `duplicate`, `fixed`), severity, or asset.
2. Open a candidate finding (`FindingDetail.tsx`) to see title, vulnerability type, severity, CVSS score/vector, CWE, description, steps to reproduce, impact, remediation, target/scope reference, discovered date, discovered by, and status.
3. **Manually verify** the issue against the target (or with the Workbench). Complete or correct the reproduction steps and impact statement.
4. Set status via `FindingValidation.tsx`: `candidate` → `triaged` → **`validated`** (or `false_positive`/`duplicate`, linking to the canonical finding via `DuplicateDetection.tsx`).
5. Only **`validated`** findings appear in default reports. Every status change is recorded in `audit_logs` with your identity and timestamp.

> Automated scanner output is a lead, not a confirmed vulnerability. False positives are normal (WAF decoys, generic error pages, shared objects), and severity/CVSS suggestions are provisional until validated.

---

## 6. Work with Evidence

1. From a finding, click **Add Evidence** or go to **Evidence → Upload** (`EvidenceVault.tsx`, `EvidenceUpload.tsx`).
2. Upload a redacted HTTP request/response excerpt, HAR, log, or screenshot. The backend checks MIME/magic bytes and size, masks secrets/PII (`Authorization`, `Cookie`, tokens, passwords, emails/phone numbers, sensitive screenshot regions), encrypts the file in `storage/`, and records its SHA-256 hash.
3. Preview the redacted evidence; use `EvidenceRedaction.tsx` to apply additional manual masking if anything sensitive remains.
4. Integrity is verified on every download; a hash mismatch blocks the download and raises an audit alert.

---

## 7. Check Coverage and Gaps

Open **Coverage** (`CoverageDashboard.tsx`, `TestedModules.tsx`, `CoverageGaps.tsx`):
- The **matrix** shows `TESTED`, `NOT_TESTED`, `INCONCLUSIVE`, and `NOT_APPLICABLE` per target/module/check, with reasons for skips (excluded redirect, WAF block, timeout, rate limit).
- Use **Gap Analysis** to decide what to test next. **Zero findings does not mean \"secure\"** — an inconclusive or skipped check provides no assurance.

---

## 8. Download a PDF Report

1. Go to **Reports** → **Generate Report** (`ReportGenerator.tsx`, `ReportTemplates.tsx`).
2. Choose report type (**Technical**, **Executive**, **Single Finding**, or **Coverage**), format (**PDF** or **HTML**), severities to include, and whether to include redacted evidence.
3. Click **Generate**. Large reports are queued through `jobs/queue.py`; watch status in `ReportList.tsx` until `ready`.
4. Click **Download** (`ReportDownload.tsx`). The generated file in `reports/` contains:
   - Target/scope reference and coverage summary
   - For each validated finding: title/type, severity, CVSS score, description, steps to reproduce, request/response evidence, screenshots, impact, remediation, discovered date, discovered by, status, program reference
   - A mandatory **Scope & Limitations** section stating the engagement boundaries and that no scanner or assessment guarantees discovery of every vulnerability or a bounty award
5. Downloads are RBAC-gated and audit-logged. Only `validated` findings and redacted evidence are included by default.

---

## 9. End-to-End Quick Path

```text
Sidebar → Programs (import policy)
        → Projects (create + attach authorization proof → active)
        → Scope & Authorization (confirm VALID, run dry-run check)
        → Web VAPT / API VAPT / Network VAPT / Recon / Workbench
          (choose target → confirm scope → run scan → watch ConsolePanel)
        → Findings (review candidates → manually validate)
        → Evidence (upload/redact proof)
        → Coverage (review tested / not-tested / inconclusive / not-applicable)
        → Reports → Generate → Download PDF
```

---

## 10. Tips and Troubleshooting

| Symptom | What to check |
|---|---|
| Scan button disabled | `AuthorizationStatus.tsx` is not `VALID`, or your role lacks `scan:run`; attach/renew proof or ask a workspace admin. |
| `SCOPE_DENIED` / `excluded` | Target is outside inclusions or matches an exclusion (including a redirect/CNAME). Check `Scope & Authorization` and `docs/SCOPE_VALIDATION.md`. |
| `AUTHORIZATION_REQUIRED` / `authorization_expired` | Proof missing, expired, revoked, or does not permit the selected test type; renew and re-verify. |
| `429 RATE_LIMITED` | Program or global rate limit reached; wait for `retry_after_ms` or reduce profile intensity. |
| Job stuck in `QUEUED` | Celery worker or Redis is down; see `docs/RUN_GUIDE.md`. |
| Check marked `INCONCLUSIVE` | WAF block, timeout, or ambiguous response — review coverage gaps; do not treat as \"no vulnerability\". |
| Evidence upload rejected | File type/size not allowed, or unredacted secrets detected; redact and retry. |
| Report missing a finding | Only `VALIDATED` findings are included by default; validate the finding first. |
| Denied high-impact option | Authorization proof does not include `intrusive`/`destructive` test types. |

For setup and service commands see `docs/SETUP_GUIDE.md` and `docs/RUN_GUIDE.md`; for full API contracts see `docs/API_DOCUMENTATION.md`.
