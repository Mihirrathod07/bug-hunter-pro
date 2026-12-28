# Projects Module

## 1. Purpose
The `backend/app/projects` module manages scan/testing projects within a workspace program. A project is the operational container for a specific assessment effort: selected targets/assets, enabled modules, scheduling configuration, lifecycle state, and links to jobs/findings/reports.

Projects translate program rules into executable work while preserving safety controls. A project may only target assets that pass scope and authorization checks.

## 2. What Goes Here
- `README.md` — This documentation.
- `lifecycle.py` — Project state machine and transition rules (draft/active/paused/completed/archived), including guards for allowed transitions.
- `models.py` — Project-domain model helpers/enums. Canonical ORM table may live in `app/models/project.py`.
- `service.py` — Business logic for project CRUD, configuration updates, lifecycle transitions, and orchestration entry points (e.g., "start scan" request validation before enqueueing jobs).

## 3. CONCEPT/LOGIC

### `lifecycle.py`
- **Input:** Current project state, requested transition/action, actor context.
- **Process:** Evaluate a state-transition table (e.g., `draft -> active`, `active -> paused`, `active -> completed`, `* -> archived` with rules); enforce guards (scope configured, authorization present).
- **Output:** New state or a validation error.
- **Validations / security rules:** Disallow activating a project with no in-scope targets; disallow resuming archived projects without explicit reopen flow; every transition is audited.

### `service.py`
- **Input:** Project create/update DTOs, target/module selections, actor/workspace context.
- **Process:** Validate permissions and program association; resolve targets via `app/assets`/`app/policies/target_resolver.py`; confirm scope/exclusions/authorization; persist project config; request job creation via `app/jobs`.
- **Output:** Project record/DTO, or enqueued job references.
- **Validations / security rules:** Workspace and program must match; all selected targets must pass `scope_validator` and `exclusion_checker`; require authorization proof per `policies/authorization.py` before active scanning; rate-limit profile must be attached; emit audit events for config changes and scan starts.

### `models.py`
- **Input:** Project attributes/config.
- **Process:** Define enums for status, scan profile, module selection defaults.
- **Output:** Consistent project domain structures.
- **Validations / security rules:** Defaults must be safe (non-destructive profile, conservative rate limits).

## 4. How It Connects
- **`app/models/project.py`:** Canonical ORM storage.
- **`app/programs/`:** Parent program provides scope/policy.
- **`app/assets/`:** Supplies target assets (domains/IPs/URLs) selected by projects.
- **`app/policies/`:** `target_resolver.py`, `scope_validator.py`, `exclusion_checker.py`, `authorization.py`, `rate_limits.py` are mandatory pre-scan gates.
- **`app/jobs/queue.py` / `scheduler.py`:** Project start/schedule requests become queued jobs.
- **`app/findings/` & `app/coverage/`:** Findings and coverage are tracked per project.
- **`app/reporting/`:** Reports are generated from project findings/evidence.
- **`app/audit/events.py`:** Project mutations and scan triggers emit audit events.

## 5. Example Flow
1. User creates a project under a program and selects targets plus scanner modules.
2. `service.create_project()` verifies workspace RBAC and program ownership.
3. `target_resolver.py` normalizes targets; `scope_validator.py` and `exclusion_checker.py` validate each target; `authorization.py` confirms proof exists.
4. Project is saved as `draft` (or `active` per request) through `lifecycle.py` rules.
5. When "Start Scan" is requested, `service` enqueues jobs via `jobs/queue.py` with rate-limit policy attached.
6. `service` emits audit events for creation/config/start; workers later update coverage/findings as jobs complete.
