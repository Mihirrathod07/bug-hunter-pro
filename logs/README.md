# Logs

## PURPOSE
The `logs/` folder holds runtime application, worker, access, and error logs for BugHunter Pro. Logs support troubleshooting, incident response, and forensic reconstruction of authorized testing activity, while separate structured audit records in `backend/app/audit/*` provide tamper-evident compliance history.

## WHAT GOES HERE
- `README.md` — this document.
- Runtime log files created in later phases, e.g., `api.log` (FastAPI/UVicorn requests and errors), `worker.log` (Celery task lifecycle), `scanner.log` (scanner progress and safety-check decisions), `scheduler.log`, and `frontend-build.log`.

## CONCEPT/LOGIC
- **Input**: log events emitted by `backend/app/core/logging.py`, FastAPI middleware (`backend/app/core/middleware.py`), Celery workers (`backend/app/jobs/worker.py`), scanners, and container stdout.
- **Process**: structured JSON or key-value logging with timestamp, level, service, `request_id`/`job_id`, `workspace_id`, and actor ID; log rotation by size/time with compression and retention caps; correlation IDs propagate from HTTP request → Celery task → scanner → response/WebSocket.
- **Output**: rotated local log files and stdout streams collected by the container runtime for operators; errors are surfaced as safe generic messages to clients via `backend/app/core/exceptions.py`.
- **Validations / security rules**: NEVER log passwords, JWTs, MFA codes, cookie values, vault keys, DB DSNs, or full target payload responses containing secrets; redact tokens/headers via `core/logging.py` filters; log directory excluded by `.gitignore`/`.dockerignore`; file permissions restricted; log integrity for security-relevant events is complemented by append-only audit rows in `backend/app/audit/*`.

## HOW IT CONNECTS
- `backend/app/core/logging.py` configures formatters/redaction used by all backend modules.
- `backend/app/core/middleware.py` attaches `request_id` and logs request outcomes.
- `backend/app/jobs/worker.py` and `backend/app/scanners/*` emit job progress/safety decisions.
- `infra/docker-compose*.yml` and `scripts/run_development.ps1` mount/tail `logs/`; `docs/RUN_GUIDE.md` explains log inspection.

## EXAMPLE FLOW
1. A POST to `/api/v1/web-vapt/xss` receives a `request_id` in `core/middleware.py`.
2. `api/routes/web_vapt.py` logs authorization/scope decision without echoing secrets.
3. `jobs/queue.py` passes the `request_id` into the Celery task; `worker.log` records `PENDING→RUNNING` and each safety-check outcome.
4. `scanner.log` records payload count and completion status; if an exception occurs, `core/exceptions.py` returns a sanitized error and the full traceback goes only to `api.log`.
5. Logs rotate automatically and are reviewed via `docs/RUN_GUIDE.md` procedures.
