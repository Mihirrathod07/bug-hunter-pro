# BugHunter Pro — Run Guide (Local Development)

This guide gives the exact commands and **required startup order** to run BugHunter Pro locally on Windows PowerShell. It covers Redis, PostgreSQL, database migrations, the FastAPI backend (Uvicorn), the Celery worker, and the Vite frontend dev server.

> The frontend never sends traffic to targets. All scan execution happens in the Celery worker behind `backend/app/policies/*`. If Redis or PostgreSQL is down, scans fail closed. See `docs/SYSTEM_ARCHITECTURE.md` and `docs/SECURITY_MODEL.md`.

---

## 1. Startup Order at a Glance

```text
1. PostgreSQL  (database service)
2. Redis       (Celery broker + rate-limit counters)
3. Alembic     (alembic upgrade head — once per schema change)
4. Backend     (uvicorn app.main:app --reload --port 8000)
5. Celery worker (celery -A app.jobs.worker:app worker ...)
6. Frontend    (npm run dev -- --port 5173)
```

Optional: run the scheduler (`celery -A app.jobs.scheduler:app beat`) and a second worker for report jobs.

---

## 2. One-Time Shell Preparation

```powershell
$PROJECT = "D:\VAPT PROJECT\BugHunter-Pro"
Set-Location $PROJECT

# Load .env values into the current PowerShell session (for local runs)
Get-Content .env | Where-Object { $_ -and -not $_.StartsWith("#") } | ForEach-Object {
    $k, $v = $_ -split "=", 2
    [Environment]::SetEnvironmentVariable($k, $v.Trim(), "Process")
}

# Activate backend virtualenv
Set-ExecutionPolicy -Scope Process -ExecutionPolicy RemoteSigned
Set-Location "$PROJECT\backend"
.\.venv\Scripts\Activate.ps1
Set-Location $PROJECT
```

If `docs/SETUP_GUIDE.md` has not been completed yet, do that first (Python venv, Node dependencies, PostgreSQL role/database, Redis, `.env`, Alembic).

---

## 3. Step 1 — Start PostgreSQL

### Windows service

```powershell
Start-Service postgresql-x64-16
```

Check:

```powershell
psql -U bughunter -h 127.0.0.1 -d bughunter_pro -c "SELECT current_database(), now();"
```

### Or with Docker Compose (infra)

```powershell
Set-Location "$PROJECT\infra"
docker compose up -d db
docker compose ps db
```

---

## 4. Step 2 — Start Redis

Pick the option you configured in `docs/SETUP_GUIDE.md`:

```powershell
# Option A: Docker
docker start bughunter-redis
docker exec bughunter-redis redis-cli ping

# Option B: WSL2 Ubuntu
wsl -d Ubuntu-24.04 -- sudo service redis-server start
wsl -d Ubuntu-24.04 -- redis-cli ping

# Option C: Memurai (native Windows service)
Start-Service Memurai
memurai-cli ping
```

Or with the repo compose file:

```powershell
Set-Location "$PROJECT\infra"
docker compose up -d redis
docker compose ps redis
```

Expected: `PONG`.

---

## 5. Step 3 — Apply Alembic Migrations

```powershell
Set-Location "$PROJECT\backend"
.\.venv\Scripts\Activate.ps1
alembic current
alembic upgrade head
```

Run this once initially and again whenever a new revision lands in `backend/migrations/`. Verify:

```powershell
psql -U bughunter -h 127.0.0.1 -d bughunter_pro -c "\dt"
```

---

## 6. Step 4 — Start the Backend (FastAPI / Uvicorn)

From `backend/` so `app.main` resolves:

```powershell
Set-Location "$PROJECT\backend"
.\.venv\Scripts\Activate.ps1
uvicorn app.main:app --host 127.0.0.1 --port 8000 --reload
```

**Useful variants:**

```powershell
# With explicit module path from project root
uvicorn backend.app.main:app --app-dir . --host 127.0.0.1 --port 8000 --reload

# Without auto-reload (stable for integration testing)
uvicorn app.main:app --host 127.0.0.1 --port 8000 --workers 2

# With custom log level
uvicorn app.main:app --host 127.0.0.1 --port 8000 --log-level debug
```

Verify in another PowerShell window:

```powershell
Invoke-RestMethod -Uri "http://127.0.0.1:8000/health" | ConvertTo-Json
Invoke-RestMethod -Uri "http://127.0.0.1:8000/api/v1/openapi.json" | Select-Object info
```

Interactive API docs (Swagger UI): `http://127.0.0.1:8000/docs` — see `docs/API_DOCUMENTATION.md` for the complete route list.

---

## 7. Step 5 — Start the Celery Worker

**Open a second PowerShell window.** The worker executes scan jobs from `backend/app/jobs/queue.py` and enforces the policy preflight on every outbound request.

```powershell
$PROJECT = "D:\VAPT PROJECT\BugHunter-Pro"
Set-Location "$PROJECT\backend"
.\.venv\Scripts\Activate.ps1

# Load .env (from project root) as in section 2, then:
celery -A app.jobs.worker:app worker --loglevel=info --concurrency=2 --queues=default,recon,web,api,network,reports
```

**If the worker module is defined in `backend/app/jobs/worker.py` as `celery_app` instead of `app`, use:**

```powershell
celery -A app.jobs.worker:celery_app worker --loglevel=info --concurrency=2
```

**Recommended Windows execution pool:** on Windows, Celery's default `prefork` pool can misbehave; use `--pool=solo` (single process) or `--pool=threads` for local dev:

```powershell
celery -A app.jobs.worker:app worker --pool=solo --loglevel=info --queues=default,recon,web,api,network,reports
```

**Optional scheduler** (third window) for recurring/expiry tasks from `backend/app/jobs/scheduler.py`:

```powershell
celery -A app.jobs.scheduler:app beat --loglevel=info
```

**Optional dedicated report worker** (third window):

```powershell
celery -A app.jobs.worker:app worker --pool=solo --loglevel=info --queues=reports --concurrency=1
```

Verify the worker registered its queues — you should see output like `[config] app.jobs.worker:app` and `ready.` plus the queue list.

> **Safety note:** never raise `--concurrency` above the `max_concurrent_jobs` ceiling in `config/scanner-config.json`; `backend/app/policies/rate_limits.py` will throttle or deny excess work.

---

## 8. Step 6 — Start the Frontend (Vite Dev Server)

**Open a third PowerShell window:**

```powershell
Set-Location "D:\VAPT PROJECT\BugHunter-Pro\frontend"
npm run dev
```

To force the documented port/host explicitly:

```powershell
npm run dev -- --host 127.0.0.1 --port 5173
```

Open `http://127.0.0.1:5173` in your browser. `frontend/src/services/api.ts` uses `VITE_API_BASE_URL` (`http://127.0.0.1:8000/api/v1`) and `websocket.service.ts` uses `VITE_WS_BASE_URL` (`ws://127.0.0.1:8000/ws`).

---

## 9. Quick-Start Commands (Copy-Paste Summary)

Three PowerShell windows:

```powershell
# Window 1 — Backend
$PROJECT = "D:\VAPT PROJECT\BugHunter-Pro"
Set-Location "$PROJECT\backend"
Set-ExecutionPolicy -Scope Process -ExecutionPolicy RemoteSigned
.\.venv\Scripts\Activate.ps1
alembic upgrade head
uvicorn app.main:app --host 127.0.0.1 --port 8000 --reload
```

```powershell
# Window 2 — Celery Worker
Set-Location "D:\VAPT PROJECT\BugHunter-Pro\backend"
.\.venv\Scripts\Activate.ps1
celery -A app.jobs.worker:app worker --pool=solo --loglevel=info --queues=default,recon,web,api,network,reports
```

```powershell
# Window 3 — Frontend
Set-Location "D:\VAPT PROJECT\BugHunter-Pro\frontend"
npm run dev -- --host 127.0.0.1 --port 5173
```

Ensure PostgreSQL and Redis are already running (Section 3/4 or `docker compose up -d db redis` in `infra/`).

---

## 10. Alternative: Run Everything with Docker Compose

```powershell
Set-Location "D:\VAPT PROJECT\BugHunter-Pro\infra"
docker compose up --build
```

In detached mode with logs:

```powershell
docker compose up --build -d
docker compose logs -f backend worker frontend
```

Stop all services:

```powershell
docker compose down
```

To scale workers per queue using the overlay file:

```powershell
docker compose -f docker-compose.yml -f docker-compose.worker-broker.yml up -d --build
```

---

## 11. Running Tests While the Stack Is Up

```powershell
Set-Location "D:\VAPT PROJECT\BugHunter-Pro\backend"
.\.venv\Scripts\Activate.ps1

pytest -q tests/unit
pytest -q tests/integration
pytest -q tests/scope
pytest -q tests/security
pytest -q ../tests/security

Set-Location "D:\VAPT PROJECT\BugHunter-Pro\frontend"
npm test
```

Scope and security suites must pass before any scanner module is enabled (`docs/TESTING_STRATEGY.md`, `docs/DEVELOPMENT_ROADMAP.md` Phase 4 gate).

---

## 12. Health Checks and Troubleshooting

| Check | Command | Expected |
|---|---|---|
| Backend health | `Invoke-RestMethod http://127.0.0.1:8000/health` | `{"status":"ok"}` |
| OpenAPI docs | Browser: `http://127.0.0.1:8000/docs` | Swagger UI listing `/api/v1/*` |
| Frontend | Browser: `http://127.0.0.1:5173` | Login screen |
| PostgreSQL | `psql -U bughunter -h 127.0.0.1 -d bughunter_pro -c "SELECT 1"` | `1` |
| Redis | `redis-cli ping` / `docker exec bughunter-redis redis-cli ping` | `PONG` |
| Worker heartbeat | Worker console | `ready.` with queue list |

| Problem | Likely cause / fix |
|---|---|
| `ModuleNotFoundError: No module named 'app'` | Run Uvicorn/Celery from `backend/` (not project root), or use `--app-dir backend`. |
| Job stays `QUEUED` forever | Celery worker not running, wrong `--queues`, or Redis broker mismatch (`CELERY_BROKER_URL`); check worker console and `redis-cli LLEN celery`. |
| Worker fails with permission/`vault` error | Check `VAULT_MASTER_KEY` and `VAULT_PATH` in `.env`, and that `vault/` exists. |
| Frontend `401` on every request | `JWT_SECRET_KEY` changed between token issuance and validation; log in again. |
| CORS error in browser | Add `http://127.0.0.1:5173` to `CORS_ORIGINS` and restart Uvicorn. |
| Scans immediately denied | Correct behavior when authorization proof is missing/expired, scope excludes target, or Redis is down; check `audit_logs` and `docs/SCOPE_VALIDATION.md` denial codes. |
| `Address already in use` on 8000/5173 | `netstat -ano \| findstr :8000`, stop the PID, or pick another port. |

---

## 13. Shutdown Order

Stop processes in reverse order to avoid in-flight job loss:

1. Frontend (`Ctrl+C` in Window 3).
2. Celery worker (`Ctrl+C` in Window 2) — let running tasks finish or cancel them via `jobs/queue.py` before stopping.
3. Backend (`Ctrl+C` in Window 1).
4. Redis and PostgreSQL (`docker compose down` or `Stop-Service`).

For authorized-use rules and operational security, revisit `docs/SECURITY_MODEL.md`.
