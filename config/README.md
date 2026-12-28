# Configuration

## PURPOSE
The `config/` folder stores environment-agnostic JSON configuration that tunes application behavior and scanner defaults without embedding secrets or hardcoded target lists. It separates policy knobs (timeouts, concurrency, rate limits, payload families) from code so operators can adjust safe defaults per deployment.

## WHAT GOES HERE
- `app.json` — global application settings: API pagination defaults, request timeouts, JWT lifetime defaults, allowed upload MIME types/max sizes, coverage thresholds, audit retention, feature flags, and safe scan defaults.
- `scanner-config.json` — cross-scanner execution settings: max concurrent jobs per worker, per-target request budgets, user-agent, DNS resolver, proxy settings, redirect policy, stop-on-scope-violation flag, and outbound allow/deny safety guardrails.
- `web-vapt.json` — Web VAPT module defaults: enabled test families (XSS, SQLi, CSRF, SSRF, IDOR, auth/session, headers, configuration), payload set paths under `payloads/web/`, detection heuristics, and false-positive thresholds.
- `api-vapt.json` — API VAPT defaults: OpenAPI/GraphQL discovery settings, JWT and BOLA test options, OWASP API Top 10 category mapping, and rate-limit probe ceilings.
- `network-vapt.json` — Network VAPT defaults: host discovery method, port ranges, Nmap/Nuclei profile arguments (read-only/safe profiles), service fingerprinting options, and SSL/TLS grading rules.
- `README.md` — this document.

## EXAMPLE CONFIG KEYS (Implementation Contract)

The four JSON files are currently scaffold placeholders (`{"todo": "define configuration"}`). Implement them with the following example keys — these names are consumed by `backend/app/config.py`, `policies/rate_limits.py`, `scanners/common/base_scanner.py`, `safety_checks.py`, and the module scanners. No credentials, tokens, or private keys belong in these files (use `vault/` or environment variables).

### `scanner-config.json` (cross-scanner defaults)
| Key | Example value | Meaning |
|---|---|---|
| `rate_limit_per_second` | `5` | Global per-target request ceiling (program policy may set a stricter value; stricter wins). |
| `burst_size` | `10` | Token-bucket burst allowance for `policies/rate_limits.py`. |
| `max_concurrent_jobs` | `4` | Max concurrent scan jobs per worker / global ceiling. |
| `max_requests_per_target` | `2000` | Hard request budget per target and job; `safety_checks.py` halts on exhaustion. |
| `max_job_runtime_seconds` | `1800` | Wall-clock timeout per job. |
| `request_timeout_seconds` | `15` | Per-request HTTP timeout. |
| `max_redirects` | `3` | Hop limit for `policies/redirect_validator.py`. |
| `stop_on_scope_violation` | `true` | Abort the job immediately when any hop/IP fails policy. |
| `user_agent` | `"BugHunterPro/0.1 (authorized-testing)"` | Default HTTP User-Agent. |
| `dns_resolver` | `"1.1.1.1"` | Resolver used by `policies/target_resolver.py`. |
| `proxy_url` | `null` | Optional outbound proxy; never override policy validation. |
| `allow_private_ips` | `false` | Default-deny RFC1918/loopback/link-local targets. |
| `allow_destructive` | `false` | Default-off high-impact checks (Security Rule 6). |
| `payload_set_version` | `"1.0.0"` | Version tag for `payloads/*` catalogs. |
| `enabled_checks` | `["recon", "web_vapt", "api_vapt", "network_vapt"]` | Enabled scanner families; Phase 4 gate must pass before enabling. |

### `web-vapt.json` (Web VAPT defaults)
| Key | Example value | Meaning |
|---|---|---|
| `rate_limit_per_second` | `5` | Web-specific per-target request cap (stricter of global and program applies). |
| `max_concurrent_jobs` | `2` | Concurrent web scan jobs. |
| `max_requests_per_target` | `1500` | Per-target request budget. |
| `payload_set_version` | `"1.0.0"` | Version of `payloads/web/*` catalogs. |
| `payload_sets` | `{"xss": "payloads/web/xss_payloads.json", "sqli": "payloads/web/sqli_payloads.json", "csrf": "payloads/web/csrf_payloads.json"}` | Payload file mapping. |
| `enabled_checks` | `["xss", "sqli", "csrf", "ssrf", "idor", "authentication", "session", "headers", "config"]` | Web check families (`scanners/web/*`). |
| `allowed_safety_tiers` | `["passive", "normal"]` | Payload tiers allowed by default; `intrusive`/`destructive` require proof + confirmation. |
| `crawl_depth` | `2` | Max link traversal depth. |
| `max_urls_per_target` | `100` | Crawl ceiling. |
| `false_positive_threshold` | `0.7` | Minimum confidence before emitting a candidate. |
| `time_delay_threshold_seconds` | `5` | Time-based SQLi delay threshold with repeated-sample confirmation. |

### `api-vapt.json` (API VAPT defaults)
| Key | Example value | Meaning |
|---|---|---|
| `rate_limit_per_second` | `3` | Conservative cap for API probing. |
| `max_concurrent_jobs` | `2` | Concurrent API scan jobs. |
| `max_requests_per_target` | `1000` | Per-API request budget. |
| `payload_set_version` | `"1.0.0"` | Version of `payloads/api/*` catalogs. |
| `enabled_checks` | `["endpoint_discovery", "auth", "authz", "bola", "jwt", "rate_limit", "owasp_api_top10"]` | API check families (`scanners/api/*`). |
| `discovery_sources` | `["openapi", "graphql", "swagger", "crawl"]` | Spec/discovery inputs. |
| `bola_identities` | `2` | Max provisioned test identities for cross-object comparison. |
| `rate_limit_probe_ceiling` | `50` | Maximum requests for `scanners/api/rate_limit.py`; stop on `429`. |
| `allowed_http_methods` | `["GET", "POST", "PUT", "PATCH", "DELETE"]` | Methods considered; write methods gated by proof + confirmation. |
| `allowed_safety_tiers` | `["passive", "normal"]` | Default payload safety tiers. |

### `network-vapt.json` (Network VAPT defaults)
| Key | Example value | Meaning |
|---|---|---|
| `rate_limit_per_second` | `2` | Conservative network probe rate. |
| `max_concurrent_jobs` | `1` | Limit concurrent network scans to target stability. |
| `max_hosts_per_job` | `256` | Cap on `/24`-scale scans. |
| `max_requests_per_target` | `500` | Probe budget per host. |
| `payload_set_version` | `"1.0.0"` | Version of `payloads/network/*` rules. |
| `enabled_checks` | `["host_discovery", "port_scan", "service_detection", "ssl_tls", "vuln_assessment", "config_audit"]` | Network check families (`scanners/network/*`). |
| `port_profile` | `"top100"` | Allowlisted port set (`top100`, `top1000`, or explicit authorized range). |
| `nmap_profile` | `"safe"` | Read-only/safe Nmap argument profile; aggressive/DoS scripts disallowed. |
| `nuclei_profile` | `"safe"` | Allowlisted Nuclei template set from `config/`. |
| `allow_exploitation` | `false` | No exploitation or brute force by default. |
| `ssl_checks_ref` | `"payloads/network/ssl_checks.json"` | TLS/protocol/cipher grading rules. |

## CONCEPT/LOGIC
- **Input**: JSON documents loaded at backend startup by `backend/app/config.py` and overridden by environment variables / `vault/` secrets where sensitive.
- **Process**: `config.py` parses and validates schema (types, ranges, enum values like severity or scan profile), merges with environment overrides, and exposes typed settings to `backend/app/core/*`, `backend/app/policies/*`, and `backend/app/scanners/*`. Scanner base classes read `scanner-config.json` for request budgets and timeout ceilings.
- **Output**: validated configuration objects consumed by services, queue workers, and scanner modules; no configuration is written back to disk at runtime.
- **Validations / security rules**: values are bounded (e.g., `max_requests_per_target` cannot be disabled/unbounded); no credentials, API keys, or private keys in `config/` (those live in `vault/` or environment secret stores); dangerous Nmap/Nuclei flags (e.g., aggressive scripts causing denial of service) are disallowed by profile allowlist; configuration is never user-editable through the UI except admin-approved settings persisted in DB through `backend/app/api/routes/settings.py`.

## HOW IT CONNECTS
- `backend/app/config.py` loads all files here; `backend/app/core/security.py` reads JWT/upload settings; `backend/app/policies/rate_limits.py` reads limits.
- `backend/app/scanners/common/base_scanner.py` and `safety_checks.py` enforce budgets from `scanner-config.json` and module-specific profiles from `web-vapt.json`, `api-vapt.json`, `network-vapt.json`.
- `backend/app/scanners/{web,api,network}/*` select payload families from `payloads/*` as referenced by config.
- `backend/app/integrations/*` uses tool argument profiles defined in `scanner-config.json` and `network-vapt.json`.
- `docs/SETUP_GUIDE.md` documents operator overrides; `.env.example` lists environment-level overrides.

## EXAMPLE FLOW
1. FastAPI starts and `backend/app/config.py` loads `config/app.json` and `scanner-config.json`, validating numeric bounds.
2. A web XSS job starts; `scanners/web/xss.py` reads `web-vapt.json` for enabled payload families and `scanner-config.json` for `max_requests_per_target` and timeout.
3. `policies/rate_limits.py` applies the configured per-target delay; `scanners/common/safety_checks.py` halts the job if the request budget is reached.
4. A deployment overrides `SCANNER_MAX_CONCURRENCY` via environment variable; config validation clamps it to the safe maximum.
5. Effective (non-secret) settings are surfaced to admins via `frontend/src/features/settings/GeneralSettings.tsx`.
