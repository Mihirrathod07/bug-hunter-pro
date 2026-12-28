# BugHunter Pro — Testing Strategy

## 1. Purpose and Principles

BugHunter Pro can send active traffic to external systems, so its test suite is a **safety release gate**, not merely a quality check. Tests must prove that no outbound request can occur without valid ownership/authorization, unambiguous in-scope targets, exclusion precedence, redirect/IP validation, and rate-limit tokens — and that tenant isolation and evidence redaction hold under adversarial input.

Core principles:
1. **Fail-closed verification:** every security test asserts *zero outbound requests* on denial, not merely an HTTP error code.
2. **No real targets:** all tests use local mock HTTP/DNS services, loopback-only fixtures bound to test servers, and documentation ranges (RFC 5737 `192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`, `example.com`). Never point tests at live third-party hosts.
3. **Test the exact code paths** used in production: `policies/*`, `workbench/request_handler.py`, `scanners/common/base_scanner.py`, `jobs/worker.py`, and `integrations/*`.
4. **CI blocks merges and releases** on any failed scope, tenant-isolation, or redaction test (`docs/DEVELOPMENT_ROADMAP.md` Phase 4 hard gate).
5. **Determinism:** mock time (`freezegun`/clock fixture) for authorization expiry and test windows; use an isolated PostgreSQL test DB (`bughunter_pro_test`) and a dedicated Redis DB index.

---

## 2. Test Layers and Locations

| Layer | Location | Tooling | Purpose | Typical runtime |
|---|---|---|---|---|
| Backend unit | `backend/tests/unit/` | `pytest`, `pytest-asyncio` | Pure logic: parsers, validators, severity, redaction rules, config bounds | < 30 s |
| Backend scope unit | `backend/tests/scope/` | `pytest` | Every `policies/*` module and denial code | < 30 s |
| Backend integration | `backend/tests/integration/` | `pytest`, FastAPI `TestClient`/`httpx`, test DB + Redis | Route → service → policy → queue → worker → findings → report pipeline | 1–3 min |
| Backend security | `backend/tests/security/` | `pytest` | Auth/MFA/JWT, RBAC, tenant isolation, upload safety, secret leakage | 1–3 min |
| Frontend unit/component | `tests/frontend/`, `frontend/src/**/*.test.ts(x)` | Vitest, React Testing Library, MSW | Components, API client (401 refresh), typed contracts, safe rendering | < 60 s |
| System integration | `tests/integration/` | `pytest` + docker-compose test stack | Full stack with real PostgreSQL, Redis, Celery worker, mock target server | 3–10 min |
| System security / adversarial | `tests/security/` | `pytest` + local mock HTTP/DNS | End-to-end bypass attempts asserting zero forbidden outbound traffic and audit events | 3–10 min |
| Static security | `scripts/` CI jobs | Bandit, pip-audit, npm audit, secret scanning, ESLint/Tailwind CSP checks | Dependency and code-level hygiene | 1–3 min |

Environment separation: `.env` points at `bughunter_pro`; tests use `TEST_DATABASE_URL` (`bughunter_pro_test`) and Redis DB index `15`, with fixtures that create/truncate schema per test session.

---

## 3. Per-Module Test Approach

### 3.1 `core/` and `config.py`
- Unit: config schema bounds (`max_concurrent_jobs`, `max_requests_per_target`, `rate_limit_per_second`, `payload_set_version`, `enabled_checks`), env override clamping, safe error envelope mapping in `core/exceptions.py`, redaction filters in `core/logging.py`, JWT signing/expiry/rotation in `core/security.py`, RBAC matrix in `core/permissions.py`.
- Security: crafted JWTs (alg=none, wrong audience, expired, revoked `jti`), request-ID propagation via `core/middleware.py`, no secret values in logs or error responses.
- Integration: `/health` liveness/readiness with DB/Redis up and down.

### 3.2 `auth/` and `users/`
- Unit: password hashing/verification, TOTP generation/validation, recovery-code single-use hashing, token rotation chain.
- Integration: register → verify email → login → refresh → logout → password reset revokes sessions; MFA enrollment and challenge flow.
- Security: brute-force lockout (`failed_login_count`, `locked_until`), user enumeration resistance on forgot-password, no plaintext password/TOTP secret in DB or logs, admin-only user endpoints.

### 3.3 `workspaces/`, `programs/`, `projects/`
- Unit: `programs/policy_parser.py` and `scope_parser.py` normalization of HackerOne/Bugcrowd/Intigriti-style policy text into structured rules; `projects/lifecycle.py` state-machine guards.
- Integration: workspace create/invite/role change; program import creates versioned `program_policy_versions`; project cannot move to `active` without a valid `authorizations` row.
- Security (**tenant isolation**): workspace A cannot GET/PATCH/DELETE workspace B's members, programs, projects, or dashboards; forged `workspace_id` in request body is ignored/denied; `403`/`404` responses reveal no cross-tenant data.

### 3.4 `policies/` — Critical Gate (Phase 4)
`backend/tests/scope/` and `tests/security/` must cover every module and denial code in `docs/SCOPE_VALIDATION.md`:
- `target_resolver.py`: URL parsing, userinfo/control-char rejection, IDN/punycode, IPv6 canonicalization, CNAME chain, denial of loopback/RFC1918/link-local/`169.254.169.254`, explicit internal-scope exception only with matching authorization proof.
- `scope_validator.py`: default deny; exact host, wildcard (`*.example.com` must not match `example.com` or `evil-example.com`), URL prefix boundary (`/api/` vs `/apiv2/`), CIDR/IP range; all resolved IPs must match; ambiguous/partial resolution denied.
- `exclusion_checker.py`: **exclusion precedence** over inclusion for host, path, CIDR, IP, and CNAME exclusions; exclusions on every resolved IP and CNAME.
- `authorization.py`: missing, expired, revoked, wrong-program/workspace/project, wrong `test_type`, outside test window; `intrusive`/`destructive` requires explicit proof + confirmation flag; every decision emits an audit event.
- `rate_limits.py`: burst → `DELAY`/`DENY`, `retry_after_ms`, concurrency cap, `max_requests_per_target` budget, stricter-of-program-vs-global limit, atomic Redis consumption under parallel workers.
- `redirect_validator.py`: multi-hop chain (in-scope → excluded/private host) blocked before hop request; scheme downgrade; credential forwarding to new host; DNS rebinding between validation and connection; IP pinning; max redirect depth.
- **Zero-traffic assertion:** point `target_resolver`/HTTP client at a local mock target and count received requests; denied cases must produce count `0` plus a `POLICY_DENIED` audit row.

### 3.5 `assets/` and `scanners/common/`, `scanners/recon/`
- Unit: asset deduplication (`UNIQUE(project_id, type, value)`), relationship graph idempotency, `result_parser.py` normalization of synthetic Nmap/Nuclei/DNS output, `safety_checks.py` budget/circuit-breaker limits.
- Integration: enqueue recon job → worker runs against local mock DNS/HTTP → assets + relationships persisted → WebSocket progress messages → coverage states recorded.
- Security: `base_scanner.py` cannot be instantiated or run without policy preflight; raw `artifacts/` output path cannot escape `artifacts/` (path traversal).

### 3.6 `scanners/web/`, `scanners/api/`, `scanners/network/` and `payloads/`
- Unit (parsers/detectors with recorded synthetic fixtures):
  - XSS: reflected (payload echoed in HTML context), stored (injected via mock write endpoint then observed on read view), DOM-based (source→sink trace in JS fixture); context escaping avoids false positives.
  - SQLi: error-based (DB error signature), boolean-based (true/false response differential vs baseline), time-based (statistical delay threshold over repeated samples), UNION (column-count inference); destructive statements never in default payload set.
  - CSRF, SSRF, IDOR, auth/session, headers/config: expected detection and false-positive bounds.
  - API: BOLA/IDOR cross-identity object comparison, JWT `alg=none`/algorithm confusion/claim checks, OWASP API Top 10 mapping, rate-limit probe ceilings.
  - Network: safe Nmap/Nuclei argument allowlist, SSL/TLS grading rules, CIDR/port scope enforcement.
- Integration: each scanner against controlled mock app with known planted issues → candidate findings created with `status=candidate`, confidence, payload, redacted request/response evidence, and per-check coverage state.
- Security: every probe runs `policies/*` preflight; no destructive/high-impact payload emitted without explicit proof + confirmation; total requests ≤ configured budget; rate-limit `DELAY`/`DENY` honored.

### 3.7 `workbench/`
- Unit: request/response parsing and redaction (`request_handler.py`, `response_handler.py`), notes markdown safe rendering.
- Integration: editor send → policy preflight → mock target → redacted response viewer; replay and fuzz iteration enforce the same gate.
- Security: browser cannot reach target directly; manual request to excluded host, private IP, or redirect escape returns denial and zero mock-target hits; injected `Host`/`Location` headers cannot bypass `redirect_validator.py`.

### 3.8 `findings/` and `evidence/`
- Unit: lifecycle state-machine transitions (candidate → triaged → validated/false_positive/duplicate/fixed), fingerprint-based `duplicate_detection.py`, `severity.py` CVSS/CWE suggestions, `redaction.py` for headers (`Authorization`, `Cookie`, `Set-Cookie`, `X-API-Key`), JSON keys (`password`, `token`, `secret`), email/phone patterns, and screenshot region masking.
- Integration: candidate created by scanner → manual validation → redacted evidence upload → encrypted storage in `storage/` → SHA-256 verification → RBAC-gated download → audit events.
- Security: automated output never becomes `VALIDATED` without a user transition; unredacted evidence refused by report exporter; integrity mismatch blocks download; MIME/magic-byte/size validation on upload; path traversal in filenames blocked.

### 3.9 `coverage/` and `reporting/`
- Unit: four-state transitions (`tested`, `not_tested`, `inconclusive`, `not_applicable`) and matrix/gap computation from `coverage/tracker.py`, `coverage_matrix.py`, `gap_analysis.py`; template auto-escaping.
- Integration: full technical PDF/HTML and single-finding PDF generation from validated findings + redacted evidence + coverage summary into `reports/`; verify PDF field set (target/scope reference, title/type, severity, CVSS, description, steps to reproduce, request/response evidence, screenshots, impact, remediation, discovered date, discovered by, status, program reference) and mandatory **Scope & Limitations** disclaimer (no guarantee of finding every vulnerability or a bounty).
- Security: reports never contain `candidate`/`false_positive` findings by default, unredacted secrets, or cross-workspace data; template injection/XSS payloads in finding text are escaped; export/download audited.

### 3.10 `integrations/` and `audit/`
- Unit: allowlisted argument construction (no shell interpolation), output normalization, `audit/events.py` schemas.
- Integration: connect adapter with `vault/` secret ref → import synthetic Nmap/Nuclei/Burp/ZAP output → assets/candidates created with scope filtering.
- Security: tool invocation via `policies/*`; denied targets never passed to subprocess; no secrets in subprocess args, logs, or audit metadata; `audit_logs` has no update/delete API path and hash chain verifies.

### 3.11 Frontend (`frontend/`, `tests/frontend/`)
- Unit/component (Vitest + React Testing Library + MSW): route guards, RBAC/scope gating disabling scan buttons when authorization status ≠ `VALID`, `api.ts` JWT attach + single 401 refresh retry, `websocket.service.ts` reconnect and unsubscribe on unmount, safe Markdown/HTML rendering, chart rendering with empty states.
- Security assertions: no `VITE_*` secret usage, no direct target URLs from browser code, no `dangerouslySetInnerHTML` with untrusted content, CSP compliance, sanitized download filenames.

---

## 4. CI Pipeline and Release Gates

```text
1. Lint & typecheck: ruff/black --check, mypy (backend), eslint + tsc --noEmit (frontend)
2. Unit tests:       pytest backend/tests/unit backend/tests/scope; npm test
3. Security checks:  bandit, pip-audit, npm audit, gitleaks/secret scan
4. Integration:      pytest backend/tests/integration tests/integration (compose stack)
5. Adversarial:      pytest backend/tests/security tests/security (zero-traffic asserts)
6. Build:            npm run build; docker compose -f infra/docker-compose.yml build
7. Release gate:     all steps green + coverage thresholds met + no high/critical advisories
```

Thresholds (target for Phase 12): ≥ 90% line coverage on `backend/app/policies/*`, `core/permissions.py`, `auth/*`, `evidence/redaction.py`, `findings/validation.py`; **100% pass rate** (no skipped/xfailed allowed) on `backend/tests/scope/` and `tests/security/`; zero critical/high untriaged Bandit or dependency findings.

Phase 4 hard rule: **no scanner module (`scanners/recon|web|api|network`) may be enabled until every scope bypass test passes** (`docs/DEVELOPMENT_ROADMAP.md` Step 5).

---

## 5. Test Data and Fixtures

- Mock HTTP target server serving deterministic pages: reflected/stored/DOM XSS fixtures, SQLi error/boolean/time/UNION endpoints, redirect chain to an excluded host, rebinding DNS fixture, CSRF/SSRF/IDOR endpoints, OpenAPI spec with JWT/BOLA cases, TLS fixture with weak cipher.
- Synthetic scope/authorization fixtures using `example.com` and RFC 5737 addresses (`192.0.2.10`, `198.51.100.0/24`, `203.0.113.10`), valid/expired/revoked/wrong-program proofs.
- Two synthetic workspaces (`WS-A`, `WS-B`) with users of differing roles for isolation tests.
- All fixture payloads and responses are scrubbed of real secrets/PII; use obviously fake tokens (`FAKE_TEST_TOKEN_...`).

---

## 6. Running the Suites Locally

```powershell
# Backend unit + scope + integration + security
Set-Location "D:\VAPT PROJECT\BugHunter-Pro\backend"
.\.venv\Scripts\Activate.ps1
pytest -q tests/unit tests/scope
pytest -q tests/integration
pytest -q tests/security

# System-level adversarial tests (requires compose test stack up)
Set-Location "D:\VAPT PROJECT\BugHunter-Pro"
pytest -q tests/security tests/integration

# Frontend
Set-Location "D:\VAPT PROJECT\BugHunter-Pro\frontend"
npm test
npm run lint
```

See `docs/SETUP_GUIDE.md` for environment setup and `docs/RUN_GUIDE.md` for startup order. Every failing security test must be treated as a release-blocking incident per `docs/SECURITY_MODEL.md` §6.
