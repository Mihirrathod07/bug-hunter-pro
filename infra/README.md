# Infrastructure

## PURPOSE
The `infra/` folder contains container build definitions and Docker Compose topologies that package and run BugHunter Pro consistently on developer machines and deployment hosts. It defines separate images for the frontend and backend plus compose files for core services and the Redis/Celery worker-broker tier.

## WHAT GOES HERE
- `Dockerfile.frontend` — multi-stage build: Node base installs dependencies from `frontend/package.json`, builds the Vite production bundle (`frontend/dist`), and serves static assets via a lightweight web server with SPA fallback and security headers (CSP, X-Content-Type-Options, Referrer-Policy). No secrets baked into the image.
- `Dockerfile.backend` — Python base installs `backend/requirements.txt`, copies `backend/app/`, exposes the FastAPI port via ASGI server (Uvicorn/Gunicorn), and supports running Celery worker entrypoint (`backend/app/jobs/worker.py`) via override command. Runs as a non-root user.
- `docker-compose.yml` — core stack: PostgreSQL (persistent volume), Redis, backend API, frontend, and Celery worker; defines healthchecks, dependency ordering, environment variables referencing `.env` / `vault/`, and named volumes for DB, `storage/`, `logs/`, and `reports/`.
- `docker-compose.worker-broker.yml` — optional/overlay compose file scaling dedicated Celery workers, broker tuning, and scheduler (`backend/app/jobs/scheduler.py`) with separate resource limits and queue routing (e.g., recon, web, api, network, reports).
- `README.md` — this document.

## CONCEPT/LOGIC
- **Input**: source trees from `frontend/` and `backend/`, root `.env.example`-derived `.env`, `config/` files, and volumes for `storage/`, `reports/`, `logs/`.
- **Process**: Docker builds immutable images; compose starts PostgreSQL with migrations applied by Alembic (`backend/migrations/`) before backend healthcheck passes; Redis brokers Celery tasks; workers consume scanner jobs and write results back to PostgreSQL and `storage/`.
- **Output**: running web UI, `/api/v1` service, background workers, persisted database, generated reports, and container logs.
- **Validations / security rules**: containers run non-root; no `.env` or `vault/` secrets copied into image layers; internal services (Postgres, Redis) are not published to host interfaces by default; healthchecks gate startup; resource limits (CPU/memory/pids) prevent runaway scans; outbound network from worker containers is constrained by deployment firewall plus `backend/app/policies/*`; TLS termination and secure cookie flags configured for non-local environments; image dependencies pinned.

## HOW IT CONNECTS
- Builds `frontend/` and `backend/`; mounts or references `config/`, `storage/`, `reports/`, `logs/`, and `vault/`.
- `scripts/run_development.ps1` and `docs/RUN_GUIDE.md` invoke these compose files.
- `backend/app/core/database.py` connects to the compose PostgreSQL service; `backend/app/jobs/queue.py` connects to Redis.
- `backend/app/jobs/worker.py` and `scheduler.py` run in containers started by `docker-compose.worker-broker.yml`.

## EXAMPLE FLOW
1. Operator copies `.env.example` → `.env`, populates secrets in `vault/`, and runs `docker compose -f infra/docker-compose.yml up --build`.
2. PostgreSQL and Redis become healthy; backend container applies `backend/migrations/` via Alembic and starts Uvicorn.
3. Frontend container serves the Vite bundle and proxies `/api/v1` to the backend service over the internal Docker network.
4. A user triggers a scan; backend enqueues a Celery task to Redis; worker container (`docker-compose.worker-broker.yml`) executes `backend/app/scanners/*` with policy checks.
5. Findings persist in PostgreSQL, evidence in `storage/`, reports in `reports/`, and logs stream to `logs/` and container stdout.
