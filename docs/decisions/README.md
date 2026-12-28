# Architecture Decision Records (`docs/decisions`)

## 1. PURPOSE
This folder records significant architectural decisions made for AutoVAPT Professional so future contributors understand the constraints and trade-offs behind the platform's safety and delivery model.

## 2. WHAT GOES HERE
- `README.md` — this index and ADR format.
- `ADR-001-central-policy-control-plane.md` — one fail-closed decision service gates every outbound interaction.
- `ADR-002-three-phase-sequential-delivery.md` — shared foundation, then Web VAPT, then API VAPT, then Network VAPT.
- `ADR-003-reportability-guardrail.md` — automated alerts are hypotheses; guidance labels, never bounty guarantees.

ADR format: **Status** (proposed/accepted/superseded), **Context**, **Decision**, **Consequences**, **Alternatives considered**, **Verification**.

## 3. CONCEPT/LOGIC
- **Input:** A recurring design question with security, privacy, or delivery impact.
- **Process:** Document context and constraints, choose the option that best enforces fail-closed safety and traceability, record negative consequences honestly.
- **Output:** An immutable decision record linked from the relevant module READMEs.
- **Validations / security rules:** No ADR may weaken scope enforcement, redaction, or audit requirements; superseding an ADR requires a new record, not silent edits.

## 4. HOW IT CONNECTS
Referenced by `docs/architecture/overview.md`, `docs/SYSTEM_ARCHITECTURE.md`, `docs/THREE_PHASE_ROADMAP.md`, `docs/SECURITY_MODEL.md`, and module READMEs in `backend/app/*`.

## 5. EXAMPLE FLOW
A contributor proposes a new browser automation feature → reads ADR-001 → wires Playwright navigation through `policies/*` and `safe_execution_budgets` → adds scope bypass tests → records any new decision as `ADR-004-*.md` in this folder.
