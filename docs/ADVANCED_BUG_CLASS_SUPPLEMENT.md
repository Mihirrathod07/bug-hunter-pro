# Advanced Web Bug-Class Supplement — Modern & High-Value Reportable Classes

> **Purpose:** Close the remaining coverage gaps in `docs/WEB_VULNERABILITY_CATALOGUE.md` and `docs/WEB_VAPT_ENGINE.md` for modern web architectures (CDN/cache, HTTP/2–3, client-side JS frameworks, GraphQL, cloud/DNS). Every class below has a stable test ID, safe validation method, CWE/OWASP mapping, required evidence, and reportability guidance.
>
> **Status:** Design/specification (scaffold code is `not_started`). Automated signals are **hypotheses** — manual verification and program-policy review are mandatory (`docs/RESULT_CLASSIFICATION.md`). No destructive, disruptive, or exfiltration behavior is permitted.

---

## 1. Master Supplement Matrix

| Test ID | Bug Class | Mode | Safe Detection Method / Oracle | Primary Module | CWE | OWASP 2025 / 2021 |
|---|---|---|---|---|---|---|
| `WEB-A-14` | Server-Side Includes (SSI) / Edge-Side Includes (ESI) injection | Semi | Benign directive marker (e.g. harmless echo/date syntax) in controlled field; confirm server-side expansion in response without reading files or executing commands | `workbench/*`, `scanners/web/configuration.py` | CWE-611, CWE-74 | A05:2025 / A03:2021 |
| `WEB-A-15` | CSV / spreadsheet formula injection | Semi | Controlled benign formula marker (`=`, `+`, `-`, `@` prefix) in exported test row; check whether export preserves raw formula vs neutralizes; never deliver malicious workbook to real users | `workbench/*`, `scanners/web/configuration.py` | CWE-1236 | A05:2025 / A03:2021 |
| `WEB-A-16` | Template / email / SMS message injection & header splitting in outbound messages | Manual | Authorized test-account workflow only; inspect separator/header handling in outbox or controlled test sink; no mass messaging | `workbench/*` | CWE-93, CWE-74 | A05:2025 / A03:2021 |
| `WEB-B-13` | CSS injection & style-based attribute leakage | Semi | Controlled attribute-selector proof marker on a test element; verify CSS-controlled exfiltration surface exists without extracting real user data | `scanners/recon/js_analysis.py`, `workbench/*` | CWE-79, CWE-1021 | A05:2025 / A03:2021 |
| `WEB-B-14` | XS-Leaks / cross-origin information leaks | Manual | Check COOP/COEP/CORP/CORB, frame-ancestors, `Cross-Origin-Resource-Policy`, cache partitions, error-event/timing differentials on **public test objects only**; no real-user inference | `scanners/web/headers.py`, `workbench/*` | CWE-200, CWE-352 | A01:2025 / A01:2021, A05:2021 |
| `WEB-B-15` | Prototype pollution (client-side & server-side JSON) | Semi | Inert `__proto__` / `constructor.prototype` canary on a disposable test object; observe property/behavior divergence or safe object-key inspection; **no gadget execution, no auth bypass automation** | `workbench/*`, `scanners/api/endpoint_testing.py`, `scanners/recon/js_analysis.py` | CWE-1321, CWE-915 | A05:2025 / A03:2021, A08:2021 |
| `WEB-B-16` | XSSI (Cross-Site Script Inclusion) & JSONP callback abuse | Semi | Passive inspection of script-served dynamic endpoints and JSONP callback reflection; confirm sensitive data exposure in script context with redacted snippet | `scanners/recon/js_analysis.py`, `scanners/web/headers.py` | CWE-200, CWE-79 | A05:2025 / A03:2021 |
| `WEB-E-11` | Deserialization gadget & unsafe-object-graph indicators | Manual | Passive library/endpoint fingerprint + safe type-confusion indicator on test object; **never send gadget chains or trigger code execution** | `workbench/*`, `scanners/api/endpoint_testing.py` | CWE-502 | A08:2025 / A08:2021 |
| `WEB-F-13` | LFI / file-upload → code-execution chain planning | Manual | Document precondition chain from controlled canary fixture (read-only proof or benign upload marker) to theoretical impact; stop before execution | `workbench/*`, `payloads/web/*` | CWE-98, CWE-434 | A05:2025 / A03:2021 |
| `WEB-G-14` | SMS / phone pumping, automated workflow & cost-abuse logic | Manual | Policy-gated only; conservative low-volume observation of missing throttling/captcha/verification on test account; **no bulk requests or cost generation** | `workbench/*`, `policies/rate_limits.py` | CWE-770, CWE-799 | A06:2025 / A04:2021 |
| `WEB-H-18` | Web cache poisoning & web cache deception | Semi | Controlled benign cache-key / unkeyed-header / path-normalization canary on a test-only URL; observe via a second clean request whether the response was cached; **no poisoned response served to real users, no CP-DoS** | `scanners/web/headers.py`, `scanners/web/configuration.py`, `workbench/*` | CWE-524, CWE-444 | A02:2025 / A05:2021 |
| `WEB-H-19` | HTTP/1.1, HTTP/2 & HTTP/3 request smuggling / desync (CL.TE, TE.CL, TE.TE, H2.CL, H2.TE) | Manual | **Isolated local lab only** by default; passive detection of conflicting `Content-Length`/`Transfer-Encoding` handling and proxy/fingerprint indicators; never queue poisoned requests on shared production frontends | `workbench/*`, `docs/RESEARCH_ACADEMY.md` | CWE-444 | A02:2025 / A05:2021 |
| `WEB-H-20` | Host-header poisoning & absolute-URL link generation | Semi | Controlled allowlisted test domain in Host/X-Forwarded-Host; observe password-reset/link generation behavior **only in a controlled flow that never emails/delivers to third parties** | `scanners/web/headers.py`, `authentication.py`, `workbench/*` | CWE-20, CWE-444 | A02:2025 / A05:2021 |
| `WEB-K-09` | GraphQL alias/batch amplification & depth/complexity abuse indicators | Semi | Passive introspection/schema review where authorized plus a single low-complexity query to observe enforcement; **no depth/cost amplification or resource exhaustion** | `scanners/api/endpoint_testing.py`, `scanners/api/rate_limit.py` | CWE-770, CWE-400 | A06:2025 / A04:2021 |
| `WEB-M-09` | Dangling DNS / subdomain takeover | Semi | Passive DNS CNAME/NXDOMAIN + provider fingerprint match against known takeover signatures; verify via **controlled DNS proof owned by the researcher** only when program policy explicitly allows takeover validation; never register/claim third-party infrastructure | `scanners/recon/dns.py`, `scanners/recon/subdomain.py` | CWE-350, CWE-284 | A02:2025 / A05:2021, A01:2021 |
| `WEB-M-10` | OAuth/OIDC & SSO advanced flows (device code, PKCE downgrade, refresh-token rotation/replay, redirect-URI wildcard) | Manual | Authorized test-account flow review, redirect-URI and state/nonce/PKCE enforcement, refresh-token replay detection; no token forgery against third-party IdPs | `scanners/web/authentication.py`, `scanners/api/authentication.py`, `workbench/*` | CWE-287, CWE-601 | A07:2025 / A07:2021 |

---

## 2. Reportability Guidance (What Is Actually Worth Reporting)

A class above is reportable **only** when the researcher demonstrates realistic attacker capability, security impact, and compliance with the program's immutable policy snapshot (`docs/PROGRAM_POLICY_REGISTRY.md`, `docs/RESULT_CLASSIFICATION.md`, `docs/BOUNTY_PLATFORM_PLAYBOOK.md`).

| High-signal reportable patterns | Usually NOT rewarded (record as observation) |
|---|---|
| Prototype pollution reaching a real security-sensitive sink (auth/role/privilege overwrite) proven on an authorized test object; validated subdomain takeover with clear control proof; cache poisoning that reliably affects other users' responses on a test-only URL; XS-Leak enabling cross-origin sensitive data inference; SSI/ESI expansion proving server-side command/include execution capability; host-header poisoning producing attacker-controlled reset links in a controlled flow; BOLA/IDOR chains with demonstrated cross-user data/action impact | Prototype pollution with no reachable gadget or security impact; theoretical cache poisoning with unkeyed header that never reaches a cache; dangling CNAME with no exploitable provider; CSS/XS-Leak without sensitive data; HTTP/2 smuggling "indicator" without a reproducible lab-safe proof; missing headers/best-practice gaps; self-XSS; version banners; policy-excluded test classes |

**Mandatory evidence set per advanced finding:** program/policy snapshot ID, in-scope asset + resolved IP, deterministic test ID and catalogue version, sanitized request/response excerpt, impact demonstration (minimal and reversible), preconditions and attacker capability, confidence separate from severity, CVSS 4.0 vector/score + written rationale, CWE + OWASP 2021/2025 mapping, duplicate/root-cause check, and limitations (`docs/WEB_VAPT_ENGINE.md` §5–6, `docs/WEB_VULNERABILITY_CATALOGUE.md` §N).

---

## 3. Integration Into the Existing Build

1. Add these test IDs to `test_cases` with the same metadata contract as `docs/COVERAGE_MATRIX.md` §2 (safe method, prohibited method, budget, side-effect risk, evidence requirements, manual verification, false-positive patterns, limitations).
2. Map classes to modules exactly as in §1; where a class is `Manual`, implement the test-case + workbench workflow rather than an autonomous exploit module.
3. Gate every check through `backend/app/policies/*` before any outbound request; the high-impact classes (`WEB-H-19`, `WEB-F-13`, `WEB-E-11`, `WEB-M-09`, `WEB-M-10`) default to **`manual_workflow` / `lab_only`** with explicit researcher approval.
4. Update coverage states (`tested`, `potential`, `confirmed`, `blocked_by_policy`, `needs_manual_review`, `not_applicable`, `not_tested`) honestly in `backend/app/coverage/tracker.py`; never show a "100% secure" score.
5. Build order: `docs/STEP_BY_STEP_BUILD_GUIDE.md` Step 5 (fail-closed scope gate) → Step 6B (`docs/WEB_VAPT_ENGINE.md` + this supplement) → Step 7 (validation/evidence/reports).

---

## 4. Cross-Domain Completeness Statement

| Domain | Concept & Specification | Depth |
|---|---|---|
| **Web VAPT** | `docs/WEB_VULNERABILITY_CATALOGUE.md` (families A–N), `docs/WEB_VAPT_ENGINE.md` (OWASP Top 10 2021 + 2025, ~100+ classes), this supplement (+16 modern classes) | Complete (design-level) |
| **API VAPT** | `backend/app/scanners/api/README.md` (7 modules: `endpoint_testing`, `authentication`, `authorization`, `bola`, `jwt`, `rate_limit`, `owasp_api_top10`), `frontend/src/features/api-vapt/README.md` (10 views), OWASP API Security Top 10 2023 API1–API10, `payloads/api/*`, OpenAPI/GraphQL/Postman import | Complete (design-level) |
| **Network VAPT** | `backend/app/scanners/network/README.md` (6 modules: `host_discovery`, `port_scan`, `service_detection`, `vulnerability_assessment`, `ssl_tls`, `configuration_audit`), `frontend/src/features/network-vapt/README.md` (7 views), Nmap/Nuclei adapters, `payloads/network/ssl_checks.json`, explicit CIDR authorization | Complete (design-level) |
| **Bug Bounty Ops** | `docs/BOUNTY_PLATFORM_PLAYBOOK.md` (HackerOne / Intigriti / Bugcrowd / private), `docs/PROGRAM_POLICY_REGISTRY.md`, `docs/RESULT_CLASSIFICATION.md`, `docs/SAFE_EXECUTION_BUDGETS.md` | Complete (design-level) |

**What remains:** actual code implementation (all 12 phases `not_started` in `STARTER_MANIFEST.json`) and validation against a local deliberately vulnerable lab. Documentation specifies *how* to build a professional, advanced platform; it is not an executing scanner yet.
