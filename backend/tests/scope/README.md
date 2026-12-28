# Scope Safety Tests (`backend/tests/scope`)

## 1. PURPOSE
This folder contains tests dedicated to BugHunter Pro's most important safety rule: **no outbound target interaction without explicit scope approval**. It validates the scope engine, exclusion precedence, authorization-proof gating, and rate-limit enforcement that protect users from accidental or unauthorized scanning.

These tests exist as a separate suite because scope failures are high-impact. A regression here could cause out-of-scope scanning, which is unacceptable for an authorized bug-bounty/VAPT platform.

## 2. WHAT GOES HERE
| Path | What it will contain |
|---|---|
| `test_scope_matching.py` (planned) | Core allow/deny matching: exact domains, wildcards, subdomains, URLs, IPs/CIDRs, ports, scheme normalization, case normalization, trailing-slash handling. |
| `test_exclusions_precedence.py` (planned) | Asserts deny/exclusion rules override allow rules; nested exclusions; conflicting rule resolution. |
| `test_authorization_proof_gate.py` (planned) | Scan requests blocked when authorization proof is missing/expired/invalid; allowed when valid proof metadata exists. |
| `test_rate_limit_gate.py` (planned) | Per-project/target/workspace rate-limit enforcement; retry-after behavior; no job enqueue on limit exceed. |
| `test_scan_routes_scope_enforcement.py` (planned) | Integration-style checks for `recon.py`, `web_vapt.py`, `api_vapt.py`, `network_vapt.py` ensuring routes call/obey policy gates before `jobs/queue.py`. |
| `README.md` | This file; scope-test scope and conventions. |

(Names are indicative; add files as policies/routes are implemented.)

## 3. CONCEPT/LOGIC
**Input**
- Scope rule sets (allow/deny patterns) stored per project.
- Candidate targets (URLs, domains, IPs, CIDRs, API base URLs).
- Project authorization-proof metadata (valid/missing/expired).
- Rate-limit state (current counters/windows).

**Process**
- Evaluate targets through `policies/scope_validator.py` and related policy checks.
- For route-level tests, submit scan requests and observe the full decision path.
- Assert both the decision result and the side effects (enqueue/no-enqueue, audit event, error code).

**Output**
- Deterministic proof that scope/exclusion/proof/rate-limit gates block unsafe actions and allow safe ones.

**Validations / security rules**
- Deny by default when no allow rule matches.
- Exclusion/deny rules always take precedence over allow rules.
- Authorization proof is required for active scanning; missing/expired proof blocks enqueue.
- Rate limit exceedance blocks enqueue and returns 429-style error metadata.
- A blocked target must result in **no outbound scanner call** and **no queued scan job**.
- Policy decisions should be auditable (blocked attempts recorded with target, reason, actor, request_id).
- Normalization must prevent bypasses (`HTTPS://EXAMPLE.COM/`, trailing dots, equivalent ports, encoded paths where applicable).

## 4. HOW IT CONNECTS
- Directly targets `backend/app/policies/scope_validator.py` and `backend/app/policies/rate_limits.py`.
- Verifies scan-launch routes in `backend/app/api/routes/recon.py`, `web_vapt.py`, `api_vapt.py`, and `network_vapt.py`.
- Confirms routes delegate to `backend/app/jobs/queue.py` only after policy approval.
- Confirms `backend/app/jobs/worker.py` (when tested) re-validates scope before executing scanners.
- Relates to `backend/app/projects/` (authorization proof) and `backend/app/audit/` (blocked-action audit events).
- Complements `tests/unit/` (pure matching) and `tests/security/` (auth/RBAC/IDOR).

## 5. EXAMPLE FLOW
1. Seed a project with allow rule `*.example.com`, deny rule `admin.example.com`, and valid authorization proof.
2. Submit a web scan for `https://admin.example.com`.
3. `scope_validator.py` matches allow but also matches deny; the deny takes precedence.
4. The route returns a scope-violation error, does not call `jobs/queue.py`, and records a blocked audit event.
5. Submit `https://app.example.com`; policy passes, rate limit passes, a job is enqueued, and the queued payload includes the validated target and project context.
