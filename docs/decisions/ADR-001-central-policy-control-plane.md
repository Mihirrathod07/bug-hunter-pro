# ADR-001: Central Fail-Closed Policy Control Plane

- **Status:** Accepted
- **Date:** 2026-12-22
- **Related:** `docs/SECURITY_MODEL.md`, `docs/SCOPE_VALIDATION.md`, `docs/SAFE_EXECUTION_BUDGETS.md`

## Context
AutoVAPT can issue HTTP requests, drive a browser, invoke external tools, and replay manual requests across phases (Web, API, Network) and integrations. If each scanner implements its own scope check, drift and omissions are inevitable; a single missed check can produce unauthorized traffic.

## Decision
Implement **one** policy decision service in `backend/app/policies/*` that every outbound action must call immediately before execution:
- `target_resolver.py` → `scope_validator.py` → `exclusion_checker.py` → `authorization.py` → `rate_limits.py` → `redirect_validator.py` → `scanners/common/safety_checks.py`.
- Deny wins; unknown, ambiguous, malformed, expired, or conflicting scope fails closed.
- Re-validate DNS, destination IP, and every redirect hop; pin connections to the validated IP.
- Evaluate workspace/project/program authorization, allowed methods/test classes, conditional scope, testing windows, request budgets, concurrency caps, and job/policy-change state.
- Persist allow/deny decisions with reasons, `policy_snapshot_id`, `request_id`, and `job_id` to `policy_decisions` and `audit_logs`.
- The frontend is never a security boundary; UI scope checks are UX only.

## Consequences
- **Positive:** uniform enforcement across scanners, workbench, Playwright, scheduled tasks, and integrations; provable audit trail; easier security testing.
- **Negative:** every new engine or adapter must integrate with the control plane before it can run; slightly more latency per request; policy bugs affect all modules (mitigated by 100% pass gate on `backend/tests/scope/`).

## Alternatives Considered
Per-scanner scope checks (rejected: drift risk); frontend-only scope gating (rejected: trivially bypassed); post-hoc log review (rejected: prevention required).

## Verification
`backend/tests/scope/` and `tests/security/` assert zero outbound requests to out-of-scope, excluded, redirected, rebinding, or expired-scope targets, plus a matching `POLICY_DENIED` audit row. Phase 4 / Foundation exit criterion blocks scanner enablement until all pass.
