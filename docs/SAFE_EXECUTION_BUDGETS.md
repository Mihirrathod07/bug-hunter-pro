# Safe Execution Budgets & Central Control Plane (v3 §18)

## 1. One Central Decision Service

`backend/app/policies/*` is the **only** path to outbound traffic. It gates every scanner, browser/Playwright worker, HTTP client, replay tool, scheduled task, and integration. The frontend never executes tools or sends direct target traffic. See `docs/SCOPE_VALIDATION.md` for the step-by-step decision pipeline and `docs/decisions/ADR-001-central-policy-control-plane.md`.

Evaluated per outbound request: workspace/project/program authorization; normalized URL/scheme/port/path/hostname/IP; allow & deny rules (**deny wins**); wildcard boundaries; expiry and testing window; allowed methods/test classes; request budgets; redirect destination at every hop; DNS resolution and destination IP; proxy/egress policy; job cancellation and policy-change state. Unknown, ambiguous, malformed, expired, or conflicting scope **fails closed**.

## 2. Safe Execution Budgets (Config Keys)

Defined in `config/scanner-config.json`, `config/web-vapt.json`, `config/api-vapt.json`, `config/network-vapt.json`, program policy, and project settings; **the strictest value wins**.

| Budget / Control | Example Key / Value | Purpose |
|---|---|---|
| Requests per second & minute | `rate_limit_per_second: 5`, `rate_limit_per_minute: 200` | Throttle outbound traffic |
| Concurrency | `max_concurrent_jobs: 4`, `max_concurrent_per_host: 1` | Cap parallel load |
| Crawl depth & URL count | `crawl_depth: 2`, `max_urls_per_target: 100` | Bound discovery |
| Response size | `max_response_bytes: 2097152` | Prevent memory exhaustion / huge responses |
| Runtime | `max_job_runtime_seconds: 1800`, `request_timeout_seconds: 15` | Bound job duration |
| Redirects & retries | `max_redirects: 3`, `max_retries: 1` | Prevent redirect escapes / loops |
| Payload & upload size | `max_payload_bytes: 65536`, `max_upload_bytes: 5242880` | Bound input size |
| Per-endpoint test count | `max_tests_per_endpoint: 25` | Limit intrusive coverage per endpoint |
| Pause-on-error thresholds | `pause_on_error_count: 5`, `pause_on_429: true` | Back off on WAF/rate/errors |
| Circuit breakers | `circuit_breaker_enabled: true`, `error_rate_threshold: 0.25` | Stop degraded jobs |
| Quiet hours & test windows | `quiet_hours: {"start": "22:00", "end": "07:00", "tz": "UTC"}` | Respect program/project windows |
| Emergency stop | `emergency_stop: false` (global kill switch) | Immediately cancel all active jobs |
| Worker resource quotas | `worker_memory_mb: 1024`, `worker_cpu_quota: 1.0` | Isolate worker containers |
| Isolated temporary storage | `temp_dir: "./artifacts/tmp/<job_id>"` | Prevent cross-job leakage / path traversal |
| Request budget per target | `max_requests_per_target: 2000` | Hard cap; `safety_checks.py` halts on exhaustion |

## 3. SSRF-Resistant Outbound Broker

`target_resolver.py` resolves DNS and classifies IPs; loopback, link-local (`169.254.169.254`), RFC1918, multicast, and unspecified addresses are denied unless explicitly in authorized internal scope and proof. The HTTP client disables blind automatic redirects and **pins the connection to the validated IP** with the original `Host`/SNI to defeat DNS rebinding. `redirect_validator.py` re-validates each hop; `safety_checks.py` performs a final pre-socket check. A platform SSRF proxy cannot be created by feeding internal URLs to any scanner, workbench replay, or Playwright navigation.

## 4. Prohibited Capabilities

No DoS/stress testing, credential stuffing, password spraying, uncontrolled brute force, destructive writes, persistence, arbitrary internal-network access, bulk data extraction, or arbitrary shell command input from the UI. High-impact checks are opt-in, separately approved, and use non-destructive verification by default.

## 5. Decision Logging and Cancellation

Every allow/deny decision is stored in `policy_decisions` and `audit_logs` with reason, policy snapshot ID, `request_id`, `job_id`, and actor. A policy change or emergency stop pauses/cancels affected jobs immediately; jobs support pause/resume/cancel/retry and checkpoint recovery (`backend/app/jobs/*`). Backend and worker fail closed if Redis or policy configuration is unavailable.

## 6. Verification
`backend/tests/scope/` and `tests/security/` cover budgets, quiet hours, redirect/IP escapes, DNS rebinding, policy-change pause, emergency stop, and zero-traffic assertions on denial.
