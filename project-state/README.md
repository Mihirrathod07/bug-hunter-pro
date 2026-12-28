# Project State

## PURPOSE
The `project-state/` folder holds phase/checkpoint metadata tracking what has been scaffolded, what is in progress, and what remains for each BugHunter Pro module. It supports deterministic multi-phase delivery without relying on chat history: an implementation phase can read the current state, complete its assigned slice, and update status.

## WHAT GOES HERE
- `README.md` — this document describing state conventions and safety rules.
- (Placeholder now; later-phase files may include `PHASE_STATUS.json`, `MODULE_CHECKLIST.md`, `DECISION_LOG.md`, and `NEXT_ACTIONS.md`.)

## CONCEPT/LOGIC
- **Input**: delivery milestones from `docs/DEVELOPMENT_ROADMAP.md`, the scaffold inventory in `STARTER_MANIFEST.json`, and completion evidence from tests/docs.
- **Process**: each phase records which folders are `SCAFFOLD`, `IN_PROGRESS`, or `IMPLEMENTED`, along with links to the responsible docs and test suites; decisions (e.g., scope precedence rules, payload schema) are logged with rationale so later phases stay consistent.
- **Output**: a clear checklist of remaining work and verified phase boundaries.
- **Validations / security rules**: state files must not contain secrets, real target data, or real findings; status should be corroborated by actual files/tests rather than claimed optimistically; changes to security-critical decisions require review against `docs/SECURITY_MODEL.md` and `docs/SCOPE_VALIDATION.md`.

## HOW IT CONNECTS
- Mirrors `docs/DEVELOPMENT_ROADMAP.md` and `STARTER_MANIFEST.json`.
- References `backend/tests/`, `tests/`, and `docs/TESTING_STRATEGY.md` as completion gates.
- Guides which READMEs/design docs in `docs/`, `database/`, and module folders are filled next.

## EXAMPLE FLOW
1. Phase 0 creates the scaffold and `STARTER_MANIFEST.json`; `project-state/` records all modules as `SCAFFOLD` with detailed READMEs written.
2. Phase 1 implements `backend/app/core/*` + `backend/app/auth/*`; state is updated to `IN_PROGRESS` → `IMPLEMENTED` once `backend/tests/unit/` passes.
3. `DECISION_LOG.md` records a choice (e.g., Argon2id for password hashing) so `auth/` and `docs/SECURITY_MODEL.md` stay aligned.
4. `NEXT_ACTIONS.md` lists the next phase's modules for the following implementation run.
