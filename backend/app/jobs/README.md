# Jobs Module

## 1. Purpose
The `backend/app/jobs` module manages asynchronous execution for BugHunter Pro: scan jobs, scheduled tasks, and background processing. It decouples API requests from long-running scanner/integration work using a Redis-backed queue and Celery workers.

Jobs are the controlled execution path for active testing. Job creation and execution must enforce policy checks, record state transitions, and emit audit events.

## 2. What Goes Here
- `README.md` — This documentation.
- `job_status.py` — Job state machine, allowed transitions, and status update helpers (timestamps, error capture, retry metadata).
- `queue.py` — Enqueue/dequeue interfaces, job payload schemas, dedupe/idempotency keys, and Celery task dispatch.
- `scheduler.py` — Periodic/scheduled job registration (Celery Beat/cron-like schedules) and on-demand scheduling helpers.
- `worker.py` — Celery task handlers that execute scanner/integration work, apply policy gates, update status/coverage, and handle cancellation/timeouts.

## 3. CONCEPT/LOGIC

### `job_status.py`
- **Input:** Job ID, current status, requested transition, result/error metadata.
- **Process:** Enforce state machine: `PENDING -> QUEUED -> RUNNING -> COMPLETED|FAILED|CANCELLED` (and approved retry transitions). Stamp `queued_at/started_at/finished_at`.
- **Output:** Updated job record/status.
- **Validations / security rules:** Reject invalid transitions; only worker/system actors may set RUNNING/COMPLETED/FAILED; cancellation requires authorized actor; store sanitized error messages (no secrets).

### `queue.py`
- **Input:** Job type, project/workspace context, target descriptor, module config, actor.
- **Process:** Validate payload, confirm policy preconditions, persist `scan_job` model row, push Celery task with idempotency key, return job ID.
- **Output:** Job reference `{job_id, status, queue}`.
- **Validations / security rules:** Do not enqueue active-scan jobs without authorization/scope precheck; dedupe identical pending jobs when appropriate; include workspace/project IDs in payload for tenant isolation; never put secrets in queue payloads (use secret references).

### `worker.py`
- **Input:** Job payload from queue.
- **Process:** Load job; mark RUNNING; re-validate policy (defense-in-depth) before each outbound action; run scanner/integration adapter; stream progress/heartbeats; persist results; mark terminal status.
- **Output:** Job result summary (counts, finding IDs, artifact refs).
- **Validations / security rules:** Re-check scope/exclusion/rate limit at execution time (targets may have changed); honor cancellation/timeout; sandbox tool execution; redact sensitive logs; emit audit events for start/finish/failure.

### `scheduler.py`
- **Input:** Schedule definition (cron/interval), project/job template, enabled flag.
- **Process:** Register/dispatch periodic tasks; create jobs via `queue.py` when due.
- **Output:** Scheduled job IDs/triggers.
- **Validations / security rules:** Schedules are workspace-scoped and permission-gated; disabled projects/programs must not run; schedule changes audited.

## 4. How It Connects
- **`app/models/scan_job.py`:** Persistent job record.
- **`app/projects/service.py`:** Starts scans by calling `queue.py`.
- **`app/policies/`:** Mandatory pre-enqueue and pre-execution validation (scope, exclusion, authorization, rate limits).
- **`app/scanners/` and `app/integrations/`:** Worker invokes these to perform work and normalizes outputs.
- **`app/findings/` & `app/assets/` & `app/evidence/`:** Job results are persisted as findings/assets/evidence.
- **`app/coverage/tracker.py`:** Job status updates feed coverage matrix.
- **`app/audit/events.py`:** Enqueue/start/complete/fail/cancel events are audited.

## 5. Example Flow
1. User clicks "Run nuclei scan" on a project.
2. `projects/service.py` validates RBAC and policy preconditions, then calls `jobs/queue.py`.
3. `queue.py` creates a `scan_job` record (`PENDING/QUEUED`) and dispatches a Celery task.
4. `worker.py` picks up the task, marks it `RUNNING`, re-validates scope/rate limits, and runs the nuclei integration.
5. Results are normalized into assets/findings/evidence; `coverage.tracker` is updated.
6. `job_status.py` marks the job `COMPLETED` (or `FAILED/CANCELLED`), and `audit/events.py` records the outcome.
