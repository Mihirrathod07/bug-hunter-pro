# Scope Validation in BugHunter Pro

## 1. Purpose

Scope validation is the safety gate that stands between every outbound action of BugHunter Pro and the outside world. No scanner, manual workbench request, or external tool integration may send traffic to a target unless the backend has proven that the target is **owned or explicitly authorized**, **in scope**, **not excluded**, **safe to resolve**, and **within rate limits**.

This document explains how the six files in `backend/app/policies/` work together, the decision order, the data structures they exchange, how code enforces them, and a complete step-by-step example of a scan request being validated before execution.

For the overarching rules and rationale, see `docs/SECURITY_MODEL.md`.

---

## 2. The Policy Pipeline at a Glance

```
Raw target (URL / host / IP / CIDR) + project context + test type
        │
        ▼
┌───────────────────────────────────────────────────────────┐
│ 1. target_resolver.py                                     │
│    parse → canonicalize → DNS resolve → ResolvedTarget    │
│    deny loopback/link-local/private unless explicitly in  │
└───────────────────────────┬───────────────────────────────┘
                            ▼
┌───────────────────────────────────────────────────────────┐
│ 2. scope_validator.py                                     │
│    default-deny inclusion match (domain/wildcard/CIDR/    │
│    URL prefix/port/scheme) → IN_SCOPE or DENY             │
└───────────────────────────┬───────────────────────────────┘
                            ▼
┌───────────────────────────────────────────────────────────┐
│ 3. exclusion_checker.py                                   │
│    exclusion precedence: any exclusion wins over includes │
└───────────────────────────┬───────────────────────────────┘
                            ▼
┌───────────────────────────────────────────────────────────┐
│ 4. authorization.py                                       │
│    valid proof covering (workspace, program, project,     │
│    target, test_type, time window, confirmation flags)    │
└───────────────────────────┬───────────────────────────────┘
                            ▼
┌───────────────────────────────────────────────────────────┐
│ 5. rate_limits.py                                         │
│    Redis token bucket: ALLOW / DELAY / DENY + reservation  │
└───────────────────────────┬───────────────────────────────┘
                            ▼
┌───────────────────────────────────────────────────────────┐
│ 6. redirect_validator.py + scanners/common/safety_checks  │
│    per-hop re-validation, IP pinning, budget/circuit stop │
└───────────────────────────┬───────────────────────────────┘
                            ▼
                  OUTBOUND REQUEST PERMITTED
        (audit decision + coverage state recorded)
```

**Invoked from:** `backend/app/api/routes/*` (at job creation), `backend/app/scanners/common/base_scanner.py` + `safety_checks.py` (before every outbound request), `backend/app/workbench/request_handler.py` (before every manual send/replay), and `backend/app/integrations/*` (before invoking external tools).

---

## 3. Module-by-Module Explanation

### 3.1 `target_resolver.py` — normalize and resolve the target

**Input.** Raw target string (e.g., `https://Shop.Example.com:8443/cart?id=7`, `api.example.com`, `198.51.100.10`, `203.0.113.0/24`), optional scheme/port context, project ID.

**Process.**
1. Parse URL components (scheme, host, port, path, query). Reject userinfo (`user@host`), malformed URLs, control characters, and non-HTTP(S) schemes when the module is HTTP-based (allow tcp/udp/icmp for network modules only).
2. Normalize the host: lowercase, strip trailing dot, convert IDN to punycode, reject bare wildcards (`*`), and collapse path traversal (`/../`) in path-scoped rules.
3. Resolve DNS A/AAAA and record the CNAME chain. Canonicalize IPv6 (compressed form) for consistent CIDR matching.
4. Classify resolved IPs: global unicast vs loopback (`127.0.0.0/8`, `::1`), link-local (`169.254.0.0/16`, cloud metadata `169.254.169.254`), private/RFC1918 (`10/8`, `172.16/12`, `192.168/16`), multicast, unspecified (`0.0.0.0`, `::`).
5. Produce a `ResolvedTarget` descriptor:
   ```json
   {
     "original": "https://shop.example.com:8443/cart?id=7",
     "scheme": "https",
     "host": "shop.example.com",
     "port": 8443,
     "path": "/cart",
     "ips": ["203.0.113.10"],
     "cname_chain": ["shop.example.com", "edge.example.net"],
     "ip_classes": ["global"],
     "normalized_url": "https://shop.example.com:8443/cart"
   }
   ```

**Output.** `ResolvedTarget` or `DENY` with reason (`invalid_target`, `disallowed_scheme`, `unresolvable_host`, `private_ip_not_authorized`).

**Security rules.** Deny local/metadata/private addresses by default; a private range is only permitted when that exact CIDR is explicitly listed in the program scope *and* the authorization proof covers internal/active testing. Reject ambiguous targets that resolve to multiple unrelated ownership domains. Store resolution results for auditability and pin the connection to the validated IP.

---

### 3.2 `scope_validator.py` — default-deny inclusion matching

**Input.** `ResolvedTarget`, normalized inclusion rules from `backend/app/programs/scope_parser.py`, program/project ID.

**Process.**
1. Filter rules to those belonging to the active `program_id`/`project_id`.
2. Evaluate each inclusion rule by kind:
   - `exact_host`: exact canonical hostname match.
   - `wildcard_domain`: `*.example.com` matches `shop.example.com` but **not** `example.com` or `evil-example.com`; nested wildcards are rejected as ambiguous.
   - `url_prefix`: scheme + host + optional port + path prefix, with path boundary checks (`/api/` does not match `/apiv2/`).
   - `ip` / `cidr`: `ipaddress.ip_address in ip_network` for every resolved IP.
   - `ip_range`: inclusive start–end range check.
3. Require **all** resolved IPs to satisfy at least one inclusion rule (if a hostname resolves to one in-scope and one out-of-scope IP, deny as ambiguous).
4. Honor scheme and port constraints declared on the rule; an unspecified port uses the scheme default and refuses non-default ports unless explicitly included.

**Output.** `IN_SCOPE` with `matched_rule_id`, or `DENY` with `out_of_scope` / `ambiguous_scope`.

**Security rules.** **Default deny** — no rule match means no access. Wildcards never match parent domains. Ambiguous or partially matching targets are denied, never "warned through".

---

### 3.3 `exclusion_checker.py` — exclusion precedence

**Input.** `ResolvedTarget`, normalized exclusion rules (from program policy and workspace/project overrides), plus resolved IP/CNAME chain.

**Process.**
1. Evaluate the same matching primitives as `scope_validator.py` against exclusion entries: exact host, wildcard, URL prefix/path, CIDR/IP range, and **CNAME-based exclusions** (e.g., exclude a CDN host even if the origin domain is in scope).
2. Evaluate exclusions against **every** resolved IP and every CNAME in the chain.
3. If any exclusion matches, immediately return `EXCLUDED`, regardless of inclusion matches.

**Output.** `ALLOW` (not excluded) or `DENY` with `excluded` + `matched_exclusion_id`.

**Security rules.** **Exclusion always wins over inclusion.** Program-level exclusions (e.g., `*.hackerone.com`, payment/checkout paths, production DB hosts) override workspace- or project-level inclusions. The checker runs again on each redirect hop and before high-impact checks.

---

### 3.4 `authorization.py` — proof of permission

**Input.** `workspace_id`, `program_id`, `project_id`, `ResolvedTarget`, requested `test_type` (`passive`, `active`, `intrusive`, `destructive`), `confirmation_flags`, authorization proof records from `backend/app/projects/models.py` and `vault/authorizations/`.

**Process.**
1. Load the active, unrevoked authorization proof attached to the project.
2. Confirm `valid_from <= now <= valid_to` and that the proof's platform/program identifier matches the project's program.
3. Confirm the proof's asset coverage includes the `ResolvedTarget` (ownership document, signed program terms, or written authorization covering the CIDR/domain).
4. Confirm `test_type` is in `allowed_test_types`; `intrusive`/`destructive` additionally require the operator's explicit confirmation flag recorded in the request and logged.
5. Confirm the engagement's test window (e.g., permitted hours/dates from program policy parsed by `backend/app/programs/policy_parser.py`).

**Output.** `AUTHORIZED` with `proof_id`, or `DENY` with `authorization_missing`, `authorization_expired`, `authorization_mismatch`, `test_type_not_permitted`, or `outside_test_window`.

**Security rules.** No proof = no active testing. Missing, expired, ambiguous, or revoked proof always denies. Every decision — especially denials — is emitted to `backend/app/audit/events.py`.

---

### 3.5 `rate_limits.py` — throttle and reserve capacity

**Input.** Rate-limit key `(target, project_id, workspace_id)`, `test_type`, effective limits from `config/scanner-config.json` and program policy (stricter wins), request cost weight.

**Process.**
1. Compute effective `requests_per_second`, `burst`, `max_concurrent_jobs`, and `max_requests_per_target` (take `min` of global and program values).
2. Atomically consume tokens in Redis using a Lua script / sorted-set sliding window to avoid race conditions across workers.
3. If tokens are available and concurrency is below cap → `ALLOW` and return a `reservation_id`.
4. If the window is exhausted but backoff is acceptable → `DELAY` with `retry_after_ms`; worker sleeps and retries within job deadline.
5. If hard cap (`max_requests_per_target`, repeated denials, or circuit breaker) is reached → `DENY` (`rate_limit_exceeded`, `budget_exhausted`) and abort the job/check.
6. Release reservations when a request completes or fails; emit throttle metrics/events.

**Output.** `ALLOW` / `DELAY` / `DENY` with `retry_after_ms` and `reservation_id`.

**Security rules.** Applies uniformly to scanners, `workbench/request_handler.py`, and `integrations/*`. Conservative defaults when config is missing. Workers must back off on `DELAY` and never ignore `DENY`.

---

### 3.6 `redirect_validator.py` — per-hop validation and rebinding defense

**Input.** Redirect candidate URL (from `Location` header) or planned hop chain, original `ResolvedTarget`, scope/exclusion/proof context, max redirect depth from `config/scanner-config.json`.

**Process.**
1. Reject automatic HTTP client redirects; the scanner inspects `3xx` responses itself.
2. For each hop (up to `max_redirects`, default 3–5):
   - Run `target_resolver.py` on the hop URL (resolving DNS fresh).
   - Verify resolved IPs still match the **same validated IP set or another explicitly in-scope IP** — rebinding from an allowed IP to a forbidden IP is denied.
   - Run `scope_validator.py` → `exclusion_checker.py` → `authorization.py` → `rate_limits.py`.
   - Reject scheme downgrades (HTTPS → HTTP) unless explicitly allowed in scope rules, and reject cross-origin credential leaks (`Authorization` header forwarding to a different host).
3. Return the validated final hop or deny with `redirect_out_of_scope` / `dns_rebinding_detected` / `redirect_depth_exceeded`.
4. Pin the HTTP connection to the validated IP for the actual request, setting `Host`/SNI to the canonical host.

**Output.** Validated connection descriptor `{url, host, pinned_ip, port}` or `DENY`.

**Security rules.** Never follow a hop that was not explicitly validated; never forward credentials to a new host; re-validate DNS immediately before connecting. `scanners/common/safety_checks.py` performs a final check of the pinned descriptor before socket use.

---

## 4. Where the Pipeline Is Enforced in Code

| Call site | Checks performed | On failure |
|---|---|---|
| `api/routes/{recon,web_vapt,api_vapt,network_vapt}.py` (job creation) | `target_resolver` → `scope_validator` → `exclusion_checker` → `authorization` → `rate_limits` (job-level) | HTTP `403`/`422` with `denial_reason`; audit event; no job enqueued |
| `scanners/common/base_scanner.py` + `safety_checks.py` (each outbound request) | Full pipeline + `redirect_validator` + safety budget | Skip request, mark check `NOT_APPLICABLE` or `INCONCLUSIVE`, abort job on hard denial; audit event |
| `workbench/request_handler.py` (every manual send/replay) | Full pipeline + `redirect_validator` | Reject request with denial reason; no outbound socket; audit event |
| `integrations/{nmap,nuclei,burp,zap}/*` (tool invocation) | Target list through `target_resolver` → `scope_validator` → `exclusion_checker` → `authorization` → `rate_limits` | Tool not launched; audit event |
| `jobs/worker.py` (before task execution and on scope changes) | Re-verify project `authorization` and active scope snapshot | Cancel job; mark `CANCELLED_POLICY`; audit event |

**Important:** `frontend/src/features/scope/*` displays scope status and disables launch buttons for UX, but the backend pipeline is authoritative. Any client can be bypassed; the backend cannot.

---

## 5. Step-by-Step Example: Validating a Web XSS Scan Request

**Scenario.** Researcher is authorized for program `Acme Public Bounty` in workspace `WS-1`, project `PRJ-42`. Program scope includes `*.acme.example` (HTTPS, ports 443/8443), excludes `admin.acme.example`, `payments.acme.example`, and `198.51.100.0/24`, has a program policy limit of **5 req/s** and forbids active testing on weekends. Global config ceiling is **10 req/s**, so **5 req/s** wins. Authorization proof `AUTH-99` is valid for passive + active testing until `2027-06-01` and does not permit destructive tests.

The researcher triggers an XSS scan on `https://shop.acme.example:8443/search?q=test` from `frontend/src/features/web-vapt/XSSAnalysis.tsx`.

1. **UI gating (non-authoritative).** `XSSAnalysis.tsx` checks `AuthorizationStatus.tsx` (`VALID`) and requires the scope-confirmation checkbox; it POSTs `{project_id: PRJ-42, target_url: "https://shop.acme.example:8443/search?q=test", module: "xss", profile: "normal"}` to `POST /api/v1/web-vapt/scans` via `frontend/src/services/api.ts` with the researcher's JWT.
2. **Route authentication & RBAC.** `backend/app/core/middleware.py` attaches `request_id`; `core/security.py` validates the JWT; `core/permissions.py` verifies the user is an active member of `WS-1` with `scan:run` permission.
3. **Job-creation preflight — `target_resolver.py`.** Parses scheme `https`, host `shop.acme.example`, port `8443`, path `/search`; resolves DNS → `203.0.113.10` (global unicast); CNAME chain `shop.acme.example → edge.acme.example`; no private/metadata IPs; returns `ResolvedTarget`.
4. **Job-creation preflight — `scope_validator.py`.** `*.acme.example` matches `shop.acme.example`, port `8443` and scheme `https` are allowed, and resolved IP `203.0.113.10` is not constrained to another rule → `IN_SCOPE` (`rule_id: INC-1`).
5. **Job-creation preflight — `exclusion_checker.py`.** No exclusion matches `shop.acme.example` or `203.0.113.10`; excluded hosts `admin.acme.example` and `payments.acme.example` do not match → `ALLOW`.
6. **Job-creation preflight — `authorization.py`.** Proof `AUTH-99` exists, is unexpired, matches `WS-1`/`PRJ-42`/program, covers `shop.acme.example`, permits `active` testing for `xss`, and the current day is within the allowed test window → `AUTHORIZED`.
7. **Job-creation preflight — `rate_limits.py`.** Computes effective `5 req/s`, burst `10`, `max_requests_per_target = 2000`; confirms job concurrency cap is not reached; reserves job slot → `ALLOW`.
8. **Enqueue.** `api/routes/web_vapt.py` creates a `ScanJob` row (`QUEUED`) via `backend/app/models/scan_job.py` and pushes the task to `backend/app/jobs/queue.py` (Redis/Celery). `audit/logger.py` records `SCAN_STARTED` with `request_id`, `project_id`, target, and policy decision IDs.
9. **Worker start.** `backend/app/jobs/worker.py` loads the job, refreshes the active scope/authorization snapshot, and re-runs `authorization.py` (proof still valid) before initializing `backend/app/scanners/web/xss.py` via `scanners/common/base_scanner.py`.
10. **Before the first payload request.** `base_scanner.py` runs the full pipeline again on `https://shop.acme.example:8443/search?q=<payload>`: `target_resolver` (fresh DNS) → `scope_validator` → `exclusion_checker` → `authorization` → `rate_limits` (token consumed) → `safety_checks.py` (request budget, timeout, no destructive payloads).
11. **Redirect handling.** Suppose the target returns `302 Location: https://admin.acme.example/login`. `redirect_validator.py` resolves the hop, runs `scope_validator` (matches inclusion `*.acme.example`) then `exclusion_checker` (matches `admin.acme.example` exclusion) → **`DENY: excluded`**. The scanner does **not** follow the redirect; the check is recorded as `NOT_APPLICABLE` / `SKIPPED_EXCLUDED_REDIRECT` by `coverage/tracker.py`, and `audit/logger.py` logs `POLICY_DENIED`.
12. **Continuation.** Scanner proceeds only with validated non-redirecting requests, consuming rate-limit tokens per request, loading context-appropriate payloads from `payloads/web/xss_payloads.json` filtered by `safety_tier`. If `rate_limits.py` returns `DELAY`, the worker sleeps `retry_after_ms`; if the request budget is exhausted, it stops cleanly.
13. **DNS rebinding attempt.** If a later resolution of `shop.acme.example` returns `127.0.0.1` or `169.254.169.254`, `target_resolver.py` denies `private_ip_not_authorized`; if DNS flips from `203.0.113.10` to `198.51.100.7` (excluded CIDR), `redirect_validator.py`/`safety_checks.py` deny `dns_rebinding_detected`. No socket is opened.
14. **Result handling.** Candidate reflections are normalized by `scanners/common/result_parser.py`, deduplicated/severity-scored by `findings/*`, and stored with `status=CANDIDATE` until a researcher validates them in `frontend/src/features/findings/FindingValidation.tsx`. Coverage records `TESTED` for executed checks and `NOT_APPLICABLE` for skipped ones; job status becomes `COMPLETED`; progress and results render in `XSSAnalysis.tsx` via `websocket.service.ts`.

**Outcome:** one in-scope scan completed safely, one excluded redirect blocked before any request, all decisions auditable end-to-end.

---

## 6. Scope Rule Data Contract

Rules produced by `backend/app/programs/scope_parser.py` and stored via `backend/app/models/program.py`:

```json
{
  "program_id": "Acme Public Bounty",
  "policy_version": "2026-11-01",
  "inclusions": [
    {"id": "INC-1", "kind": "wildcard_domain", "pattern": "*.acme.example",
     "schemes": ["https"], "ports": [443, 8443]},
    {"id": "INC-2", "kind": "cidr", "pattern": "203.0.113.0/24", "ports": [443]}
  ],
  "exclusions": [
    {"id": "EXC-1", "kind": "exact_host", "pattern": "admin.acme.example"},
    {"id": "EXC-2", "kind": "exact_host", "pattern": "payments.acme.example"},
    {"id": "EXC-3", "kind": "cidr", "pattern": "198.51.100.0/24"},
    {"id": "EXC-4", "kind": "url_prefix", "pattern": "https://shop.acme.example:8443/admin/"}
  ],
  "rate_limits": {"requests_per_second": 5, "burst": 10, "max_requests_per_target": 2000},
  "test_window": {"allowed_days": ["Mon", "Tue", "Wed", "Thu", "Fri"], "timezone": "UTC"},
  "allowed_test_types": ["passive", "active"],
  "forbidden_techniques": ["dos", "credential_bruteforce", "destructive_sqli"]
}
```

---

## 7. Denial Reason Codes

| Code | Raised by | Meaning |
|---|---|---|
| `invalid_target` | `target_resolver.py` | Malformed URL, userinfo, control chars, unsupported scheme |
| `unresolvable_host` | `target_resolver.py` | DNS resolution failed or ambiguous |
| `private_ip_not_authorized` | `target_resolver.py` | Loopback/link-local/metadata/RFC1918 IP not explicitly in scope |
| `out_of_scope` / `ambiguous_scope` | `scope_validator.py` | No unambiguous inclusion match |
| `excluded` | `exclusion_checker.py` | Exclusion matched (always overrides inclusion) |
| `authorization_missing` / `authorization_expired` / `authorization_mismatch` | `authorization.py` | Proof absent, expired, or does not cover target/action |
| `test_type_not_permitted` / `outside_test_window` | `authorization.py`, `programs/policy_parser.py` | Technique or time disallowed by program |
| `rate_limit_exceeded` / `budget_exhausted` | `rate_limits.py` | Throttle or request ceiling hit |
| `redirect_out_of_scope` / `dns_rebinding_detected` / `redirect_depth_exceeded` | `redirect_validator.py` | Hop or DNS answer failed validation |
| `safety_budget_exceeded` / `disruptive_check_blocked` | `scanners/common/safety_checks.py` | Runtime/request budget or high-impact check not permitted |

All denial codes map to safe HTTP `403`/`422` responses in `backend/app/core/exceptions.py` and are emitted as `POLICY_DENIED` / `SCOPE_DENIED` events in `backend/app/audit/`.

---

## 8. Testing Requirements

`backend/tests/scope/` must prove, with automated tests, at minimum:
1. Wildcard `*.example.com` matches `a.example.com` but not `example.com` or `evil-example.com`.
2. Exclusion precedence: an excluded host/IP inside an included domain is denied.
3. Default deny on empty, missing, or ambiguous scope.
4. Expired, revoked, wrong-program, and wrong-test-type authorization proofs are denied.
5. Redirect chain to an excluded host or private IP is blocked before the hop request.
6. Rebinding between validation and connection is blocked by IP pinning.
7. Rate limit burst produces `DELAY`/`DENY` and scanner backs off.
8. Workbench manual requests and external tool integrations cannot bypass any of the above.
9. Every denial produces an audit event and zero outbound requests to forbidden targets.

System-level adversarial tests in `tests/security/` extend these against local mock targets and are release-blocking per `docs/TESTING_STRATEGY.md`.
