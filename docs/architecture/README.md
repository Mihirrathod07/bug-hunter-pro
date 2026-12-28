# Architecture Documentation (`docs/architecture`)

## 1. PURPOSE
This folder holds the authoritative architecture documentation for AutoVAPT Professional / BugHunter Pro: component boundaries, data flow, the central policy control plane, and architectural decision records. It is the implementation contract for the frontend, backend, job system, and integrations.

## 2. WHAT GOES HERE
- `README.md` — this index and scope of architecture documentation.
- `overview.md` — v2.0/v3.0 architecture: layers, central policy decision service, job orchestration, normalization/correlation, storage, local-first deployment, and threat-model boundaries.

Architecture decision records (ADRs) live in `docs/decisions/`.

## 3. CONCEPT/LOGIC
- **Input:** Product requirements (`docs/PRODUCT_REQUIREMENTS.md`), security rules (`docs/SECURITY_MODEL.md`), and the three-phase delivery plan (`docs/THREE_PHASE_ROADMAP.md`).
- **Process:** Define stable module boundaries and interfaces first; every outbound interaction must pass the central policy decision service (`backend/app/policies/*`) before reaching a target; all scanners and integrations emit a common normalized result format.
- **Output:** Implementation-ready architecture guidance consumed by backend/frontend module READMEs and CI security gates.
- **Validations / security rules:** Frontend never executes tools or contacts targets directly; no shell interpolation in adapters; secrets live in `vault/` or environment; audit every security-relevant action; fail closed on unknown or ambiguous scope.

## 4. HOW IT CONNECTS
- Upstream: `docs/PRODUCT_REQUIREMENTS.md`, `docs/SECURITY_MODEL.md`, `docs/SCOPE_VALIDATION.md`.
- Downstream: `docs/SYSTEM_ARCHITECTURE.md`, `docs/decisions/*`, `backend/app/*` and `frontend/src/*` folder READMEs, `docs/SAFE_EXECUTION_BUDGETS.md`.

## 5. EXAMPLE FLOW
A developer implementing a new check reads `overview.md` and `docs/decisions/ADR-001-central-policy-control-plane.md`, wires the check through `backend/app/policies/*` and `backend/app/scanners/common/base_scanner.py`, emits normalized observations, and verifies scope-bypass tests in `backend/tests/scope/` before enabling the module.
