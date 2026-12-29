# BugHunter Pro ? Goal, Hacker-Style Workflow & Progress Tracker

> Last updated: 2026-12-29  
> Status legend: **? Complete** | **?? In Progress / MVP** | **? Pending** | **?? Blocked/Needs decision**

## 1) Goal (hamara aim)

**BugHunter Pro** ka goal ek authorized bug-hunting/VAPT tool banana hai jo website/API targets par step-by-step security testing me help kare:
- sirf **authorized / in-scope** targets (VDP/bug bounty/program rules ke saath)
- recon se lekar vuln detection, validation, evidence aur report tak workflow
- safe-by-default (scope guard, rate limit, no-DoS/no-exfiltration, redacted evidence)
- hacker-style process follow kare, lekin **100% bugs/detection guarantee nahi** (manual validation zaroori)

## 2) Hacker-style step-by-step workflow (jo hum follow karenge)

| Step | Hacker phase | Tool module (BugHunter Pro) | Status | Notes / Evidence |
|---:|---|---|---:|---|
| 0 | Authorization + scope confirm | Project/target setup, policy snapshot, scope rules, authorization checkbox | ?? In Progress / MVP | Policy snapshots + scope checks + recon auth-confirm guard exist. DB scope-rules engine added (tests pass) but needs unification + UI + auth/RBAC. Never scan out-of-scope. |
| 1 | Recon (passive) ? subdomains/certs/DNS | `subdomain`, `certificate`, `dns` stages, recon DB tables, runner/UI | ?? In Progress / MVP | Subfinder/amass/crtsh/dnspython adapters + persist + UI view work. DNS single-host fix done. Tool install/health checks missing. |
| 2 | Live host / HTTP probing (bounded active) | `http` stage (httpx), rate cap, max hosts, custom VDP header | ?? In Progress / MVP | Bounded probing + `X-BugBounty` header support added. Needs better WAF/rate handling, screenshots, tech fingerprint depth. |
| 3 | Content/endpoint discovery | `url` stage (gau/katana), endpoint storage | ?? In Progress / MVP | Basic URL discovery/crawl works when selected. JS parsing/secret-endpoint extraction/params mining still pending. |
| 4 | Attack surface mapping & triage | Recon results + diff/changes + prioritization | ?? In Progress / MVP | **Recon diff/change records + UI panel added (new asset/change tracking)**. Missing: risk scoring, dedupe/normalization, notify channels, ignore/ack, scheduler. |
| 5 | Vulnerability scanning (web) | W0-W6 scanner modules, coverage matrix | ?? In Progress / MVP | W0-W6 implemented (bounded heuristics). VDP-hardening needed (strict per-program rate/header/guard integration). No 100% coverage. |
| 6 | API security testing | API deep checks (OWASP API Top 10 oriented) | ?? In Progress / MVP | API deep module exists/verified earlier. Needs stricter scope/rate presets and deeper authz/business tests. |
| 7 | Auth/session/access control | Auth profiles, form/manual auth, role matrix, IDOR/BOLA heuristics | ?? In Progress / MVP | Auth profiles + role matrix + DVWA fix verified earlier. Needs better session handling/MFA/workflow and safer real-target controls. |
| 8 | Network / infra checks (safe) | Network scanner (passive/head/TLS) | ?? In Progress / MVP | Safe network module exists. Real VDP use needs strict scope/port/rate rules. |
| 9 | Validation, evidence & reporting | Findings, manual validation, PDF/report pack, redaction | ?? In Progress / MVP | Findings + PDF + bounty-ops report pack/redaction/quality gate exist. Needs stronger evidence vault, reproducible PoC workflow, manual workbench. |
| 10 | Retest & monitoring | Bounded retest, recon diff watch, new-asset notify | ?? In Progress / MVP | Bounded retest exists. Recon diff MVP added; **new asset/bounty change notify (alerts/schedule/webhook)** pending. |
| 11 | Platform hardening (production-ready) | Multi-user auth/RBAC, workspaces/programs, jobs/WS, audit, vault, UI | ? Pending | Foundation selected but paused. Needed for real multi-user/advanced use. |

## 3) Recon phase ? detailed tracker (abhi focus)

| Recon item | Status | Details |
|---|---:|---|
| Subdomain enum (subfinder/amass/crtsh) | ? Basic done | Adapters + merge/dedupe + DB persist |
| Certificate intel | ? Basic done | Module + persist |
| DNS resolution (dnspython) | ? Basic done | Works after dnspython install; single-host seed fix applied |
| HTTP probing (httpx) | ? Basic done | Bounded probing, custom header support |
| URL discovery (gau/katana) | ? Basic done | Bounded crawl/discovery stage |
| Recon DB tables + services | ? Basic done | `recon_*` + executions |
| Recon runner script | ? Basic done | `scripts/recon/recon_runner.py` (URL domain extraction added) |
| Recon API (run/status/results) | ? Basic done | `/api/v1/recon/v2/...` |
| VDP-safe guards on run | ? MVP done | project/scope/policy check, auth-confirm, domain normalize, max_rps/max_hosts, header, duplicate-run block |
| UI Recon tab | ? MVP done | run/view/results/executions |
| Scope engine (DB rules) | ?? In Progress | New `scope_rules` model/service/API/policies added by user; tests pass; **not unified with policy/target scope + no auth guard + no UI** |
| Recon diff / new asset change records | ?? In Progress (MVP) | `recon_changes` table/service + API + UI panel added; detects new subdomain/http/endpoint and some HTTP changes. Needs real-run verification after restart + more change types. |
| New asset/bounty notify alerts | ? Pending | Webhook/Telegram/Discord/email/schedule + dedupe/ack rules |
| Background jobs/progress/cancel | ? Pending | Current run is sync/blocking |
| Tool health panel | ? Pending | Check installed binaries/versions/API keys |
| JS mining / screenshots / takeover / prioritization | ? Pending | Advanced recon intelligence |

## 4) What was checked/fixed now (2026-12-29)

- ? **New scope-engine additions (user-added) checked:** compile clean; scope engine/rules slices passed.
- ? **Root cleanup:** moved `_test_scope_engine_slice.py`, `_test_scope_rules_api_slice.py` to `scripts/tests/` and fixed imports; moved `PROJECT_STRUCTURE.txt` to `docs/PROJECT_STRUCTURE.txt`.
- ? **Small regression fixed:** restored `scanner_recon.py` fallback (`probe_hosts/crawl_hosts`) that was accidentally overwritten during diff/notify work.
- ?? **DB split warning:** `bughunter.db` reappeared in root (newer timestamp). Active app DB is `backend/bughunter.db`. Do not use root DB; keep one canonical DB.
- ?? **Backend restart needed** to load new Python/UI changes on port 8000.

## 5) Kitna baki hai (honest estimate)

- **Recon phase:** ~45?55% done (basic foundation ready). Advanced recon still needs diff/notify automation, jobs, tool health, JS intel, prioritization.
- **Full BugHunter Pro (web+API+network+auth+reporting+platform):** ~35?45% overall. Scanner modules exist, but advanced/production features (RBAC, jobs, vault, real VDP hardening, monitoring, workbench) pending.

## 6) Next safe order (recommended)

1. ?/?? Recon diff MVP (done) ? verify after restart
2. ? Notify/scheduler (new asset change alerts)
3. ? Unify scope systems (DB scope_rules + policy snapshot + target scope) + guard scope APIs
4. ? Background recon jobs + tool health panel
5. ? VDP hardening for active scanners (strict rate/header/scope presets, no risky modules by default)
6. ? Auth/RBAC/workspaces/audit/vault

## 7) Safety rules (always)

- Only authorized/in-scope targets.
- No DoS/bruteforce/exfiltration/social engineering.
- Rate limits and program rules first.
- Findings are candidates until manually validated.
- No ?100% secure? / ?all bugs found? claims.
