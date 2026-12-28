# Scope Enforcement Control Plane (v2 §3.3, §7 / v3 §18)

## 1. Core Rule

Scope validation is a **server-side control**, never a frontend warning. Every job, every outbound request, every discovered child asset, every redirect hop, every Playwright navigation, every workbench replay, every scheduled task, and every integration target is checked against the approved scope immediately before it is used. **Unknown, ambiguous, malformed, expired, or conflicting scope fails closed.**

## 2. Single Policy Decision Service

Implemented in `backend/app/policies/*` and invoked by `backend/app/scanners/common/base_scanner.py`, `safety_checks.py`, `workbench/request_handler.py`, `integrations/*`, `jobs/worker.py`, and all target-facing API routes.

Evaluation order for every outbound action:

1. Workspace/project/program authorization and active rules-of-engagement confirmation (`authorization.py`).
2. Normalize hostname, URL, scheme, port, path, and IP (`target_resolver.py`; IDN/punycode, IPv6 canonicalization, CNAME chain).
3. Apply allow and deny rules with **deny wins** (`scope_validator.py`, `exclusion_checker.py`); exclusions, conditional-scope constraints, and prohibited test categories always override inclusions.
4. Check scope source, approval status, owner, expiry date, and allowed testing window against the immutable policy snapshot.
5. Check allowed HTTP methods/test classes and safe-test profile.
6. Apply request budgets, per-host and per-project concurrency caps, and quiet hours (`rate_limits.py`, `safety_checks.py`).
7. Validate redirect destination at **every hop** and re-resolve DNS/destination IP immediately before connecting; pin to the validated IP to defeat DNS rebinding (`redirect_validator.py`).
8. Enforce proxy/egress policy (SSRF-resistant outbound broker) and job cancellation / policy-change state.
9. Persist the allow/deny decision with reason, target, actor, job ID, request ID, and `policy_snapshot_id` to `policy_decisions` and `audit_logs`.

## 3. Scope Entry Features

Asset types: domains/subdomains, exact URLs and path prefixes, IP addresses and CIDR ranges, API base URLs and specifications, ports/services, and mobile app identifiers (future extension).

Entry attributes: in-scope, out-of-scope, or **conditional-scope**; exact host, wildcard host, URL, IP, CIDR matching; scope source, approval status, owner, expiry date; explicit exclusions and prohibited test categories; per-host request limits and concurrency limits; redirect destination checks; **DNS resolution history**; **scope decision log** explaining why an asset was allowed or blocked; CSV/JSON import/export and manual entry; duplicate detection and normalization.

Wildcard rules must respect boundaries: `*.example.com` matches `shop.example.com` but never `example.com` or `evil-example.com`. Ambiguous or partially matching rules deny.

## 4. Asset Candidates and Policy Changes

- A discovered subdomain, CNAME, IP, redirect destination, or endpoint is an **asset candidate**, not authorization. It remains unapproved until reviewed and explicitly added to scope.
- Imported targets (CSV/JSON, tool output, proxy history) are untrusted: validate, sanitize, normalize, deduplicate, and check against scope; **never auto-replay or auto-scan**.
- Policy snapshots are immutable with capture timestamp and content hash. When material scope/policy changes occur, affected scheduled jobs are paused and require review before resuming (`programs/policy_parser.py`, `jobs/scheduler.py`). Snapshot diffs are shown in the Programs area.
- Conditional scope (e.g., "only GET requests", "only with written approval", "no production writes") is evaluated as additional predicates in the control plane; unmet conditions deny.

## 5. Prohibited Capabilities

No destructive exploitation, DoS/stress testing, credential stuffing, password spraying, uncontrolled brute force, persistence, arbitrary internal-network access, bulk data extraction, platform SSRF proxy abuse, or arbitrary shell command input from the UI. High-impact checks are opt-in, separately approved, and use safe non-destructive validation modes by default.

## 6. Testing Requirements

`backend/tests/scope/` and `tests/security/` must cover in-scope, out-of-scope, expired-scope, conditional-scope, redirect, DNS-change/rebinding, ambiguous-scope, excluded-CIDR, imported-target, and policy-change-pause cases, asserting **zero outbound requests** on denial plus an audit decision. Full pipeline detail and worked example: `docs/SCOPE_VALIDATION.md`.
