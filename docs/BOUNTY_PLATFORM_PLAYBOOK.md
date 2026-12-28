# Bug Bounty Platform Playbook — HackerOne, Intigriti, Bugcrowd & Private Programs

> **Purpose:** How to use AutoVAPT Professional / BugHunter Pro safely and effectively on popular bug bounty platforms. This is an **operating guide**, not a promise of findings or rewards. AutoVAPT never auto-submits reports and never guarantees acceptance or payment.
>
> Related: `docs/PROGRAM_POLICY_REGISTRY.md`, `docs/RESULT_CLASSIFICATION.md`, `docs/SAFE_EXECUTION_BUDGETS.md`, `docs/WEB_VAPT_ENGINE.md`, `docs/workflows/finding-lifecycle.md`, `docs/USER_GUIDE.md`.

---

## 1. Platform-Agnostic Rule (Most Important)

Every platform has its **own** policy, safe-harbor terms, scope, exclusions, rate limits, duplicate rules, and disclosure rules. Therefore:

1. Read the official policy on the platform **before** configuring anything in AutoVAPT.
2. Import that exact policy/scope into `Programs` → `ProgramPolicy.tsx` / `ScopeOverview.tsx`; store policy URL, capture timestamp, and content hash as an immutable `program_policy_versions` snapshot (`database/DATABASE_DESIGN.md`).
3. Review extracted rules side-by-side; uncertain/conflicting rules stay `pending_review` until explicitly approved. **Never silently authorize a discovered asset.**
4. Attach authorization proof (program enrollment + policy acceptance) to the project; `projects/lifecycle.py` blocks active testing without it.
5. Run passive discovery first, approve asset candidates, then run bounded safe checks — every outbound request passes `backend/app/policies/*` (`ADR-001`).
6. Use only the program's own submission process to submit a manually reviewed, redacted report. AutoVAPT is the **system of record and report builder**, not the submitter.

### Platform field mapping (`programs.platform`)
| Platform | Typical Scope Source | Policy Snapshot Notes | Report Reference |
|---|---|---|---|
| `hackerone` | Program policy page + `.txt`/JSON scope attachments (`*.example.com`, wildcard rules, ineligible domains) | Capture safe-harbor, disclosure Guidelines, prohibition list, and any program-specific rate/volume limits; note "Broad / Narrow / No bounty" scope tiers | HackerOne report ID stored in `findings.program_reference` |
| `intigriti` | Program scope & assets list, T&Cs, bundled scope files | Capture Intigriti-specific rules on automation, OOB testing, account creation, and disclosure NDA terms; snapshot exact version/date | Intigriti submission/ticket ID in `findings.program_reference` |
| `bugcrowd` | Program brief, target list, priority tiers, out-of-scope & exclusions | Capture Priority/Reward tier definitions, safe-harbor, "in-scope vulnerability categories", and prohibited test classes | Bugcrowd submission ID in `findings.program_reference` |
| `internal` / `private` | Signed rules of engagement / authorization letter | Store signed RoE attachment, test window, contacts, and emergency stop contact | Internal ticket / engagement reference |

`backend/app/programs/policy_parser.py` and `scope_parser.py` normalize all four into the same structured rules; platform-specific quirks are captured as review notes and immutable snapshots rather than hard-coded allowances.

---

## 2. Safe Workflow on a Programs Platform (Step-by-Step)

1. **Select & snapshot policy** (`features/programs/ProgramPolicy.tsx`): paste/import policy text and scope files → review extracted inclusions, exclusions, prohibited actions, rate limits, eligible classes, account rules, and report instructions → mark uncertain rules → approve → immutable snapshot created.
2. **Create project + authorization** (`features/projects/CreateProject.tsx`): link program, attach authorization proof, set testing window and quiet hours, configure stricter of program vs. global rate limits (`docs/SAFE_EXECUTION_BUDGETS.md`).
3. **Validate scope preview** (`features/scope/AuthorizationStatus.tsx`): confirm final target list, deny-wins exclusions, and conditional rules before launching anything.
4. **Passive recon first** (`features/recon/*`, `features/assets/*`): DNS/CT/passive subdomains, HTTP probing, JS/source-map, endpoint/parameter inventory. Every new subdomain/CNAME/IP is an **unapproved asset candidate** — never auto-scanned.
5. **Coverage-aware safe testing** (`features/web-vapt/*`, `features/coverage/*`): pick test IDs from `docs/WEB_VAPT_ENGINE.md`, review dry-run target/budget/safe profile, run bounded checks, then use `features/workbench/*` and authorized multi-account identities for manual verification.
6. **Verify & document** (`features/findings/*`, `features/evidence/*`): reproduce with minimal reversible proof on authorized test accounts; separate confidence from severity; assign CVSS 4.0 vector/score/rationale + realistic impact; redact secrets/PII; store SHA-256 evidence hash.
7. **Check reportability** (`POST /projects/{id}/reportability-check`, §5 of `docs/API_DOCUMENTATION.md`): consult the approved policy snapshot for `Likely eligible`, `Likely excluded`, or `Unclear` + reason and policy reference. Check duplicates/known issues and minimize impact claims.
8. **Pass report quality gate** (`backend/app/reporting/report_generator.py`): scope check against saved snapshot, reproducibility, demonstrated impact, redaction/privacy scan, screenshot quality, duplicate check, title accuracy, severity rationale, Scope & Limitations disclaimer. Reports remain **drafts until manually reviewed**.
9. **Submit manually** on the platform's official UI with sanitized evidence; record the returned report ID in `findings.program_reference`; track `submitted`, `triaged`, `accepted`, `resolved`, `paid`, `closed` as **researcher-maintained** outcomes only — never inferred by the tool.
10. **Retest & learn** (`features/findings/*`, `features/learning-lab/*`): retest after fix with before/after evidence; practice weak spots in isolated local labs.

---

## 3. What Actually Helps Earn Bounties (and What Does Not)

**Helps:**
- Fast, disciplined **scope-safe recon** and asset/endpoint change tracking (find forgotten subdomains, new endpoints, new parameters before others).
- **Coverage matrix** showing what was tested, skipped, blocked, or needs manual reasoning — reduces avoidable misses.
- **Identity-aware authorization comparison** (anonymous vs. low vs. high privilege, tenant A vs B, object ownership) — IDOR/BOLA/BFLA and authz chains are among the highest-value real-world findings.
- **Manual workbench + evidence vault** — clean, reproducible, redacted proof and accurate CVSS/severity rationale produce credible reports.
- **Policy snapshot + reportability guardrail** — avoids wasted/invalid/duplicate submissions and policy violations.

**Does not help (and is intentionally absent):**
- "One-click auto-hack / auto-submit" — prohibited and unsafe.
- Destructive payloads, DoS/stress testing, credential stuffing, password spraying, uncontrolled brute force, persistence, or bulk data extraction.
- Treating automated alerts as confirmed bounty bugs; informational headers, version banners, self-XSS, impact-free clickjacking, theoretical issues, and policy-excluded classes are usually not rewarded.
- Claiming a target is "100% secure" because a scan returned nothing.

**Honest reality:** Bounty outcomes depend on program rules, uniqueness, demonstrated impact, duplicate timing, and researcher skill. Many valuable bugs (business logic, chained exploits, subtle auth/state flaws) require human creativity and source/design insight that no automated scanner can replace. This platform makes a disciplined researcher faster, safer, and more systematic — **it cannot guarantee a bounty** (`docs/SECURITY_MODEL.md` Rule 12, `docs/decisions/ADR-003-reportability-guardrail.md`).

---

## 4. Platform-Specific Safety Checklist (Before Every Job)

- [ ] Policy snapshot is current (capture timestamp + hash) and no material scope/policy change occurred since approval.
- [ ] Target hostname, resolved IP, port, scheme, path, and every redirect destination are inside approved scope; exclusions win.
- [ ] Testing window / quiet hours, concurrency, request rate, request budget, and per-endpoint test cap respected.
- [ ] No prohibition violated (automation limits, OOB/collaborator restrictions, production writes, social engineering, DoS, credential attacks).
- [ ] Only explicitly authorized test accounts and researcher-supplied test objects used; no real user data.
- [ ] Secrets, cookies, tokens, and PII redacted in logs, evidence, and exports; privacy scan passed.
- [ ] Emergency stop / cancellation path known before high-impact or authenticated workflows.

## 5. Current Implementation Status

All of the above is **documented and designed**; the code modules are still scaffold placeholders (`STARTER_MANIFEST.json`: all 12 phases `not_started`). Build in the order given by `docs/STEP_BY_STEP_BUILD_GUIDE.md`, and complete **Step 5 (central fail-closed scope engine + zero-outbound-traffic tests)** before enabling any scanner. Only then implement `docs/WEB_VAPT_ENGINE.md` (Step 6B) and validate against a local deliberately vulnerable lab (`docs/RESEARCH_ACADEMY.md`) before pointing anything at an authorized program.
