# Policies Module

## 1. Purpose
The `backend/app/policies` module is the safety gate for BugHunter Pro. It enforces authorization and scope rules before any outbound interaction with a target. This is non-negotiable: scanners, workbench request handlers, integrations, and job workers must consult this module before sending traffic.

The module answers: "Is this target allowed, proven-authorized, within rate limits, and safe to contact right now?" It prevents out-of-scope scanning, DNS-rebinding/redirect escapes, and unauthorized active testing.

## 2. What Goes Here
- `README.md` — This documentation.
- `authorization.py` — Verifies authorization proof for a target/program/project (e.g., bug bounty program membership, written authorization record, approved asset ownership evidence).
- `exclusion_checker.py` — Checks targets against explicit out-of-scope/exclusion rules; exclusions take precedence over inclusions.
- `rate_limits.py` — Defines and enforces per-target/per-project/per-workspace rate limits and concurrency caps for active testing.
- `redirect_validator.py` — Validates HTTP redirect chains to ensure every hop remains in-scope and not excluded; blocks open-redirect-driven scope escapes.
- `scope_validator.py` — Matches URLs/hosts/IPs/CIDRs/wildcards against normalized program scope.
- `target_resolver.py` — Normalizes and resolves targets (URL parsing, DNS resolution, IP canonicalization) into a comparable target descriptor used by validators.

## 3. CONCEPT/LOGIC

### `target_resolver.py`
- **Input:** Raw target string (URL, hostname, IP, CIDR), optional context (port, scheme).
- **Process:** Parse and normalize; extract host/port/scheme/path; resolve DNS A/AAAA records; canonicalize IPs (IPv6 normalization); produce a `ResolvedTarget` descriptor.
- **Output:** Structured descriptor: `{original, scheme, host, port, ips, cidr_matches, normalized_url}`.
- **Validations / security rules:** Reject invalid/ambiguous input; block local/metadata addresses by default (127.0.0.0/8, ::1, RFC1918/link-local/169.254.169.254 unless explicitly authorized); record DNS results for auditability.

### `scope_validator.py`
- **Input:** `ResolvedTarget`, program scope entries.
- **Process:** Evaluate inclusion rules by kind: exact host, wildcard (`*.example.com`), URL prefix/path rules, IP/CIDR containment. A target is in-scope only if it matches an explicit inclusion.
- **Output:** Allow/deny with match reason.
- **Validations / security rules:** Default deny; wildcard must not match unrelated parent domains; scheme/port constraints honored when specified; path-scoped rules must not allow parent traversal.

### `exclusion_checker.py`
- **Input:** `ResolvedTarget`, exclusion entries.
- **Process:** Apply the same matching logic as scope validation but for exclusions.
- **Output:** Excluded/not-excluded with reason.
- **Validations / security rules:** **Exclusion precedence:** if any exclusion matches, the target is denied even if an inclusion matches. This check is mandatory after inclusion match and again on redirect hops.

### `redirect_validator.py`
- **Input:** Redirect chain (list of URLs/status codes), scope/exclusion context.
- **Process:** For each hop, resolve target, run scope_validator + exclusion_checker; also detect cross-scheme/host escapes and excessive redirects.
- **Output:** Safe final URL or denial reason (e.g., `redirect_out_of_scope`).
- **Validations / security rules:** Validate every hop, not just the first and last; cap redirect depth; block redirects to private/internal IPs (DNS rebinding defense by re-resolving).

### `authorization.py`
- **Input:** Workspace/program/project/target context, authorization proof records.
- **Process:** Confirm an active authorization proof exists and covers the target and action type (passive/active). May require manual confirmation flag for high-risk modules.
- **Output:** Authorized/denied decision with proof reference.
- **Validations / security rules:** No proof = no active scan; proof must be unexpired and scoped; all checks logged for audit.

### `rate_limits.py`
- **Input:** Workspace/project/target key, action type, configured limits.
- **Process:** Token-bucket/sliding-window counters (Redis-backed) for request rate and concurrency; reserve/release slots around scanner requests.
- **Output:** Allow/delay/deny decision and retry-after metadata.
- **Validations / security rules:** Default conservative limits; per-target caps prevent accidental DoS; workers must back off on deny; limits apply to integrations and workbench requests too.

## 4. How It Connects
- **`app/programs/scope_parser.py`:** Produces normalized scope/exclusion data consumed by validators.
- **`app/projects/service.py`:** Calls resolver/validators/authorization before project activation and before enqueueing jobs.
- **`app/jobs/worker.py` and all `app/scanners/*`:** Must call `target_resolver` + `scope_validator` + `exclusion_checker` + `rate_limits` (and `redirect_validator` for HTTP flows) before every outbound request.
- **`app/workbench/request_handler.py`:** Manual replay/fuzz requests go through the same policy gate.
- **`app/integrations/*`:** External tool runs/imports that trigger active probing must be policy-checked.
- **`app/audit/events.py`:** Policy decisions (especially denials) are emitted as audit events for compliance.

## 5. Example Flow
1. A scanner job receives a target URL from a project.
2. `target_resolver.py` normalizes the URL and resolves DNS to IPs.
3. `authorization.py` confirms active authorization proof covers the program/target.
4. `scope_validator.py` confirms an inclusion match; `exclusion_checker.py` confirms no exclusion match (exclusion wins).
5. `rate_limits.py` reserves a request slot; if exceeded, worker backs off.
6. For HTTP requests, `redirect_validator.py` re-checks every redirect hop (including DNS re-resolution) before following.
7. Only then does the scanner send the request; the decision is auditable via `app/audit/events.py`.
