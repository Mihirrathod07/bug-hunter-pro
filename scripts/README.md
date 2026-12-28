# Scripts

## PURPOSE
The `scripts/` folder holds developer-facing automation for setting up BugHunter Pro on Windows and bootstrapping the database and local development runtime. These scripts reduce setup errors by checking prerequisites, creating environments, applying migrations, and starting services in the correct order.

## WHAT GOES HERE
- `setup_windows.ps1` — PowerShell bootstrap: verifies Python/Node/Docker availability, creates Python virtualenv, installs `backend/requirements.txt` and `frontend` npm packages, copies `.env.example` templates to local `.env` files, creates `vault/`, `storage/`, `reports/`, `logs/` folders, and prints next steps. Never prints or writes real secrets.
- `setup_database.py` — Python utility: checks PostgreSQL connectivity from `backend/app/config.py`/`.env`, creates the database if permitted, runs Alembic migrations from `backend/migrations/` to head, optionally seeds non-sensitive reference data (severity/CWE catalogs, learning-lab metadata), and verifies schema integrity.
- `run_development.ps1` — starts local dev services in separate terminals or via `infra/docker-compose.yml`: frontend Vite dev server, FastAPI/Uvicorn, Celery worker, and Celery beat scheduler; supports clean shutdown and optional log tailing into `logs/`.
- `README.md` — this document.

## CONCEPT/LOGIC
- **Input**: local `.env` configuration, `backend/requirements.txt`, `frontend/package.json`, `backend/migrations/`, and CLI flags (e.g., `-SkipDocker`, `ResetDatabase`).
- **Process**: prerequisite checks → environment creation → dependency installation → env template copy → DB creation/migration → service launch. Each step is idempotent and exits with a clear error if a required tool is missing or a port is occupied.
- **Output**: ready-to-use local environment with running frontend/backend/workers and a migrated database; status messages and optional setup logs.
- **Validations / security rules**: refuse to run destructive DB resets without explicit confirmation flag; never hardcode passwords or commit generated `.env` files (covered by `.gitignore`); validate `.env` values against `backend/app/config.py` bounds; avoid `Invoke-Expression` on untrusted input; scripts originate only from the repository and are reviewed before execution.

## HOW IT CONNECTS
- Installs dependencies from `backend/requirements.txt` and `frontend/package.json`.
- Applies `backend/migrations/` against the database defined by `database/DATABASE_DESIGN.md` and `backend/app/core/database.py`.
- Starts services described in `infra/docker-compose.yml` / `infra/docker-compose.worker-broker.yml` or directly invokes `backend/app/main.py`, `backend/app/jobs/worker.py`, and `backend/app/jobs/scheduler.py`.
- Mirrors instructions in `docs/SETUP_GUIDE.md` and `docs/RUN_GUIDE.md`.

## EXAMPLE FLOW
1. Developer clones the repo and runs `powershell -ExecutionPolicy Bypass -File scripts/setup_windows.ps1`.
2. Script creates `.venv`, installs backend/frontend packages, copies `.env.example` files, and creates `vault/`, `storage/`, `reports/`, `logs/`.
3. Developer enters local DB credentials into `.env` / `vault/`, then runs `python scripts/setup_database.py` to create and migrate the DB.
4. Developer runs `powershell -File scripts/run_development.ps1` to start Vite, FastAPI, Redis/Celery worker, and scheduler.
5. Frontend at `http://localhost:5173` calls backend at `http://localhost:8000/api/v1`; logs go to `logs/`.
