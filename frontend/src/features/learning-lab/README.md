# Learning Lab

## 1. PURPOSE

This feature folder provides **in-platform security education and safe practice** for researchers using BugHunter Pro: vulnerability guides, OWASP API/Web Top 10 learning tracks, and deliberately isolated practice labs. It helps researchers understand test methodology, CVSS/CWE classification, and remediation without touching live client targets.

The Learning Lab is strictly separated from active scanning: no guide or lab may send traffic to a production or engagement asset, and lab exercises run only against platform-provided, isolated targets (or purely local/static exercises). Completion may be reflected in researcher profiles, but it never grants scope permission or credits engagement coverage.

## 2. WHAT GOES HERE

- `README.md` — This architecture and implementation guide for the Learning Lab feature.
- `LearningDashboard.tsx` — Learner home: enrolled tracks, progress bar, completed guides/labs, recommended content mapped to modules the researcher uses (API VAPT, Web VAPT, Network VAPT), skill badges, and quick links to guides and labs.
- `VulnerabilityGuides.tsx` — Searchable knowledge base for specific vulnerability classes (BOLA/IDOR, SQLi, XSS, SSRF, JWT flaws, rate-limit bypass, TLS misconfiguration): definition, root cause, detection methodology, safe test payloads, CVSS/CWE/OWASP references, impact, and remediation code/config examples.
- `OWASPLearning.tsx` — Structured curriculum for OWASP API Security Top 10 (`API1:2023`–`API10:2023`) and OWASP Web Top 10: category cards, learning objectives, mapped BugHunter Pro test modules, checklists, and knowledge-check quizzes.
- `PracticeLabs.tsx` — Isolated hands-on lab catalog and session launcher: vulnerable-by-design API/web/network scenarios (e.g., a BOLA challenge with two synthetic users, a JWT `alg=none` exercise, a TLS weak-cipher challenge), step-by-step objectives, hint system, submission of the lab flag/proof, and solution walkthroughs unlocked on completion or request.

## 3. CONCEPT/LOGIC

**Cross-cutting rules for every component in this folder:**
- **Input:** authenticated learner identity, track/guide/lab selection, and (for labs) a session request for an isolated lab container/target.
  - **Process:** static content is served through `backend/app/api/routes/` content endpoints; lab session provisioning is requested via `frontend/src/services/api.ts` and only targets platform-managed isolated environments orchestrated through `backend/app/jobs/queue.py` / infrastructure, never engagement assets. Progress is persisted per user in `backend/app/users/` and workspace/user models.
  - **Output:** rendered guides, quizzes, isolated lab instances, progress/completion records, and audit events for session launches/submissions.
  - **Validations / security rules:** the Learning Lab **never bypasses backend scope checks** and is never a path to live targets: lab URLs are generated server-side from an allowlisted internal lab registry, and any user-supplied URL pointing at an external/engagement host is rejected. Lab exercises do not call `workbench/request_handler.py` against real targets, and lab completions do not create engagement findings or coverage. Lab containers are ephemeral, resource-limited, and network-isolated from client environments. Sensitive example payloads are educational and must not contain real customer data or live credentials. Lab launches, submissions, and progress changes are recorded in `backend/app/audit/logger.py`.

**Component-specific logic:**

- `LearningDashboard.tsx` — **Input:** user progress from `users/service.py` and content catalog metadata.
  - **Process:** computes completion percentages, next recommended items, and module-aligned learning paths.
  - **Output:** personalized dashboard.
  - **Validations:** progress display is scoped to the authenticated user unless viewing team training stats with permission.
- `VulnerabilityGuides.tsx` — **Input:** vulnerability slug, search query, and filter (module, CWE, OWASP, severity).
  - **Process:** renders structured articles linking concepts to the corresponding `features/api-vapt` / `features/web-vapt` / `features/network-vapt` test views.
  - **Output:** guide page with methodology, safe payload examples, CVSS/CWE/OWASP references, and remediation.
  - **Validations:** content is static/trusted markdown rendered safely (no raw HTML/script execution); no links to arbitrary untrusted domains; examples are sanitized.
- `OWASPLearning.tsx` — **Input:** framework selection (API Top 10 2023, Web Top 10 2021) and category ID.
  - **Process:** tracks per-category read/quiz completion and maps categories to test modules and `scanners/api/owasp_api_top10.py` coverage semantics.
  - **Output:** curriculum map, checklists, quiz scores.
  - **Validations:** quiz answers and progress validated server-side; completion cannot be self-asserted by the client to unlock restricted training material.
- `PracticeLabs.tsx` — **Input:** lab ID and optional hint level; optional submitted flag/proof for a lab objective.
  - **Process:** backend provisions an isolated lab instance with synthetic users/tokens, returns a temporary lab URL, and grades submitted proof against the expected objective (e.g., demonstrating BOLA by reading synthetic user B's order with user A's token).
  - **Output:** interactive lab session, hints, solution walkthrough, completion record.
  - **Validations:** lab URL must come from the internal allowlist; no arbitrary host input; sessions time out and are torn down; grading/flag checks happen server-side; lab actions are audit-logged and never counted as authorized real-world testing.

## 4. HOW IT CONNECTS

- `features/learning-lab/LearningDashboard.tsx` → `services/api.ts` → `backend/app/api/routes/users.py` → `backend/app/users/service.py` + `backend/app/users/repository.py` (progress records).
- `features/learning-lab/VulnerabilityGuides.tsx` → `services/api.ts` → `backend/app/api/routes/` learning content endpoints → curated static content referenced alongside `payloads/api/`, `payloads/web/`, `payloads/network/` examples; cross-links to `features/api-vapt`, `features/web-vapt`, `features/network-vapt`, `features/findings/SeverityManager.tsx`.
- `features/learning-lab/OWASPLearning.tsx` → `backend/app/scanners/api/owasp_api_top10.py` category taxonomy (for conceptual mapping only; no live scan calls) → `backend/app/users/service.py` (quiz/progress) → `backend/app/audit/logger.py`.
- `features/learning-lab/PracticeLabs.tsx` → `services/api.ts` → `backend/app/api/routes/` lab endpoints → `backend/app/jobs/queue.py` / isolated lab orchestration → `backend/app/audit/logger.py`; enforced separately from `policies/scope_validator.py`, `policies/authorization.py`, and `backend/app/workbench/request_handler.py` so lab traffic can never reach engagement assets.

## 5. EXAMPLE FLOW

1. A new researcher opens `LearningDashboard.tsx`, which recommends the "API1:2023 — Broken Object Level Authorization" track before their first API VAPT engagement.
2. `OWASPLearning.tsx` presents the API Top 10 category objectives and maps API1 to `features/api-vapt/BOLA_IDOR.tsx` and `scanners/api/bola.py`.
3. `VulnerabilityGuides.tsx` explains object-ID comparison, horizontal vs vertical escalation, CVSS/CWE-639, and remediation, with safe illustrative payloads.
4. In `PracticeLabs.tsx`, the researcher launches the isolated BOLA lab; the backend provisions a synthetic two-user API in a network-isolated container and returns an allowlisted lab URL.
5. The researcher experiments with swapping object IDs and submits the observed synthetic proof; the backend grades the objective server-side and unlocks the walkthrough.
6. Progress is saved in `users/service.py` and shown on `LearningDashboard.tsx`; `audit/logger.py` records the lab session.
7. The researcher then moves to `features/api-vapt/BOLA_IDOR.tsx`, where the real engagement still requires authorization proof, scope validation, exclusion check, and rate limits before any live request is sent.
