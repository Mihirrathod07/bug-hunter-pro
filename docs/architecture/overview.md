# AutoVAPT Professional — Architecture Overview (v2.0 / v3.0)

## 1. Product Shape and Architectural Principles

AutoVAPT Professional is a **one-platform / multiple-engines / one-source-of-truth** assessment system. Web VAPT (Phase 1), API VAPT (Phase 2), and Network VAPT (Phase 3) are sequential phases built on a shared foundation: program/policy registry, central scope enforcement, asset/endpoint inventory, job orchestration, manual workbench, finding database, evidence vault, coverage matrix, CVSS/risk engine, history, and reporting.

Principles:
1. **Central control plane:** one policy decision service gates every scanner, HTTP client, browser worker (Playwright), replay tool, scheduled task, and integration.
2. **Shared canonical data model:** projects, scope snapshots, assets, endpoints, test cases, observations, findings, evidence, retests, and reports are shared across all engines.
3. **Normalized result format:** every scanner and imported tool output is normalized into observations/candidates before correlation; no imported alert is ever auto-confirmed.
4. **Local-first, Windows + VS Code:** defaults to a local `localhost` web application; Docker Compose provides repeatable services; PostgreSQL is the shared/production store (SQLite allowed only for a simple local prototype).
5. **Fail closed:** unknown, ambiguous, expired, or conflicting scope denies the request.

## 2. Layered Component View

```text
Browser UI (React + TypeScript + Tailwind CSS, dark-first + light theme)
  ├── Shell: sidebar (15 items), top bar, project context, dialogs, notifications
  ├── Programs / Projects / Scope & Assets / Recon
  ├── Web VAPT / API VAPT / Network VAPT
  ├── Manual Workbench / Coverage / Findings / Evidence / Reports
  └── Learning Lab (isolated local labs) / Integrations / Settings / Audit
            │  HTTPS /api/v1 + WebSocket (no direct tool or target access)
            ▼
FastAPI Backend (Pydantic validation, Auth/RBAC, CSRF for cookie sessions)
  ├── Shared services: workspace/client/project, program policy registry, scope engine
  ├── Policies control plane: target_resolver, scope_validator, exclusion_checker,
  │   authorization, rate_limits, redirect_validator, safe_execution_budgets, decision log
  ├── Job orchestrator: queue, worker, scheduler, status, budgets, cancellation,
  │   checkpoints, policy-change pause, emergency stop
  ├── Engines (isolated modules): scanners/{recon,web,api,network}, workbench
  ├── Integrations (fixed versioned adapters): Nmap, ZAP, Burp, Nuclei, Subfinder,
  │   httpx, Katana, ffuf, SQLmap, Playwright, Semgrep, OpenAPI, SARIF, Postman
  └── Normalization & correlation → findings, evidence, coverage, retests, reporting
            │
      +-----+------------------+
      ▼                        ▼
PostgreSQL (+ Alembic)     Evidence vault / Storage
(also: Redis broker,      (encrypted files, hashes, redaction metadata)
 sanitized logs, reports)
```

## 3. Central Policy Decision Control Plane (`backend/app/policies/*`)

For **every** outbound request — including redirects, DNS answers, discovered child assets, Playwright navigations, workbench replays, scheduled tasks, and tool invocations — the control plane evaluates:

1. Workspace/project/program authorization and testing window (`authorization.py`).
2. Normalized hostname, URL, scheme, port, path, IP, and CIDR (`target_resolver.py`).
3. Allow and deny rules with **deny wins** (`scope_validator.py`, `exclusion_checker.py`).
4. Wildcard boundaries, conditional scope, scope source/approval status/expiry.
5. Allowed methods and vulnerability/test classes; prohibited categories.
6. Request budgets, concurrency caps, per-host and per-project limits (`rate_limits.py`).
7. Redirect destination at **every hop** (`redirect_validator.py`) and resolved destination IP / proxy egress policy.
8. Job cancellation state and policy-change state (pause if policy changed mid-job).

Allow/deny decisions are stored with reasons and `policy_snapshot_id`, and emitted to `audit_logs`. See `docs/SAFE_EXECUTION_BUDGETS.md` and `docs/SCOPE_VALIDATION.md`.

## 4. Asset Graph and Discovery (`docs/ASSET_GRAPH_AND_PRIORITIZATION.md`)

```text
Program → Scope Rule → Root Domain → Subdomain → Host → Service
       → Web Application → Endpoint → Parameter → Identity Context → Finding
```

Discovered subdomains, CNAMEs, IPs, endpoints, and redirect destinations are **asset candidates**, never automatically authorized. They carry source, timestamp, confidence, scope decision, and approval state; researchers explicitly approve additions to scope. Historical snapshots enable change detection (new endpoints, changed responses, new parameters, technology changes, newly exposed services).

## 5. Shared Result, Finding, and Evidence Pipeline

1. **Execution:** scanner/adapter runs inside a bounded job with a saved scope snapshot, test-plan ID, tool/ruleset version, and request budget.
2. **Observation:** `scanners/common/result_parser.py` normalizes raw output into structured observations with check/test-case ID, affected asset/endpoint, confidence, evidence pointers, and verification status.
3. **Classification:** v3 result taxonomy — `not_tested`, `tested_no_issue_observed`, `potential_observation`, `needs_manual_verification`, `confirmed_finding`, `not_reproducible_false_positive`, `accepted_risk_informational`, `out_of_scope_prohibited`, `duplicate_known_issue`, plus researcher-maintained program outcomes (`submitted`, `triaged`, `accepted`, `resolved`, `paid`, `closed`). Never infer reward or acceptance.
4. **Correlation:** normalize URLs, parameters, stack traces, and response signatures to suggest duplicates and group by root cause; researcher confirms merges/splits.
5. **Severity:** CVSS 4.0 vector/score/rationale plus business severity; confidence is separate from severity; documented manual override required.
6. **Evidence:** encrypted, hashed, redacted before storage and export; privacy scan before export blocks unsafe exports.
7. **Reporting:** draft HTML/PDF/JSON/Markdown with a report quality gate; researcher submits manually through official program channels.

## 6. Job Orchestration and Safety Budgets

Queue/worker/scheduler live in `backend/app/jobs/*` on Redis/Celery. Each job stores configuration, scope snapshot, rate-limit profile, tool versions, sanitized logs, start/end timestamps, and output references. Budgets include requests/second and minute, concurrency, crawl depth, URL count, response size, runtime, redirects, retries, payload/upload size, per-endpoint test count, pause-on-error thresholds, circuit breakers, quiet hours, emergency stop, worker quotas, and isolated temp storage. Jobs support pause/resume/cancel/retry, deterministic IDs, duplicate-job prevention, checkpoint recovery, and policy-change pause.

## 7. Authenticated Testing and Multi-Account Comparison

`backend/app/auth/*` plus v3 auth profiles support researcher-approved browser login workflows and permitted session-state imports, multiple named identities/roles/tenants, OS-backed/encrypted secret stores (or disclosed runtime-only secrets), expiry/rotation/revocation/deletion, and redaction of cookies/tokens/passwords in all logs and evidence. An authorization matrix (`actor × role × tenant × object ownership × action`) compares anonymous, low-privilege, and higher-privilege views using only authorized test accounts and researcher-supplied test objects. See `docs/AUTHENTICATION_PROFILES.md`.

## 8. Data and Storage Boundaries

| Store | Contents | Controls |
|---|---|---|
| PostgreSQL (`database/DATABASE_DESIGN.md`) | Users, workspaces, clients, programs/policy snapshots, projects, authorizations, scope rules, assets, endpoints, scan jobs, tool runs, test cases, observations/scan results, findings, evidence metadata, retests, coverage, reports, audit logs, notifications | UUID PKs, `workspace_id` on owned records, parameterized queries, migrations, optional RLS |
| Redis | Celery broker/result backend, rate-limit token buckets, job state cache | Auth, network isolation, fail-closed when unavailable |
| `storage/` + `vault/` | Encrypted evidence and secrets/authorization documents | Key rotation, hash integrity, never committed |
| `reports/`, `artifacts/`, `logs/` | Generated deliverables, raw tool output, redacted logs | Retention, RBAC, redaction filters |

## 9. Local-First Deployment and Security of AutoVAPT Itself

Windows 10/11 + VS Code dev environment (`docs/SETUP_GUIDE.md`, `docs/RUN_GUIDE.md`), `localhost` target deployment, `infra/Dockerfile.*` and `docker-compose*.yml` for repeatable stacks. Application security controls: strong local auth, RBAC on every API operation, CSRF protection for cookie sessions, strict CORS/security headers, parameterized queries, validated Pydantic schemas, SSRF-resistant outbound broker, no shell interpolation, fixed reviewed adapters, isolated least-privilege workers, resource quotas, encrypted secrets/evidence, key rotation, secure deletion where feasible, dependency review, audit events, and a threat model covering malicious targets, malicious imports, malicious integrations, and local privilege boundaries (`docs/SECURITY_MODEL.md` §7).

## 10. Related Documents
`docs/SYSTEM_ARCHITECTURE.md`, `docs/SECURITY_MODEL.md`, `docs/SAFE_EXECUTION_BUDGETS.md`, `docs/SCOPE_VALIDATION.md`, `docs/decisions/*`, `docs/THREE_PHASE_ROADMAP.md`.
