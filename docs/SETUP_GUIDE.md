# BugHunter Pro — Windows Setup Guide

This guide gives copy-pasteable, step-by-step instructions to set up a local development environment for BugHunter Pro on **Windows 10/11** using PowerShell.

> **Authorized use only:** BugHunter Pro is for assessing assets you own or are explicitly authorized to test. Local setup does not grant permission to scan external systems. See `docs/SECURITY_MODEL.md`.

---

## 0. Prerequisites and Folder Layout

From the project root `D:\VAPT PROJECT\BugHunter-Pro`, the relevant folders are:

```text
BugHunter-Pro/
├── backend/          # FastAPI app, requirements.txt, migrations/, app/
├── frontend/         # React + Vite app, package.json, src/
├── config/           # JSON config (app.json, scanner-config.json, ...)
├── database/         # DATABASE_DESIGN.md
├── infra/            # Dockerfiles and docker-compose files
├── payloads/         # Payload catalogs
├── storage/          # Encrypted evidence (git-ignored)
├── reports/          # Generated reports (git-ignored)
├── logs/             # Redacted logs (git-ignored)
├── vault/            # Secrets and authorization documents (git-ignored)
└── .env.example      # Environment variable template
```

You will need:
- **Python 3.11 or 3.12** (64-bit)
- **Node.js 20 LTS or 22 LTS** with npm
- **PostgreSQL 16**
- **Redis** (via WSL2, Memurai, or Docker)
- **Git** (optional but recommended)

All commands below are run in **PowerShell** unless stated otherwise. Set your project path once per shell session:

```powershell
$PROJECT = "D:\VAPT PROJECT\BugHunter-Pro"
Set-Location $PROJECT
```

---

## 1. Install Python

### Option A — winget (recommended)

```powershell
winget install --id Python.Python.3.12 -e --scope user
```

During installation (or via the installer), ensure **Add Python to PATH** is enabled. Verify:

```powershell
py --version
python --version
pip --version
```

Expected: `Python 3.12.x` and `pip 24.x` or newer.

### Option B — python.org installer

1. Download the 64-bit Windows installer from `https://www.python.org/downloads/windows/`.
2. Run it and check **Add python.exe to PATH**, then click **Install Now**.
3. Reopen PowerShell and verify with `py --version`.

---

## 2. Install Node.js and npm

```powershell
winget install --id OpenJS.NodeJS.LTS -e
```

Verify in a new PowerShell window:

```powershell
node --version
npm --version
```

Expected: Node `v20.x`/`v22.x` and npm `10.x`+.

Optional: use `nvm-windows` if you need multiple Node versions:

```powershell
winget install --id CoreyButler.NVMforWindows -e
nvm install 22.0.0
nvm use 22.0.0
```

---

## 3. Install PostgreSQL 16

### Option A — winget / EDB installer

```powershell
winget install --id PostgreSQL.PostgreSQL.16 -e
```

The official installer prompts for:
- **Installation directory:** accept default (`C:\Program Files\PostgreSQL\16`)
- **Port:** `5432`
- **Superuser (postgres) password:** choose a strong local dev password (remember it)
- **Locale:** default

Alternatively download from `https://www.enterprisedb.com/downloads/postgres-postgresql-downloads`.

### Add PostgreSQL binaries to PATH (current session)

```powershell
$env:PATH += ";C:\Program Files\PostgreSQL\16\bin"
```

To persist for your user account:

```powershell
[Environment]::SetEnvironmentVariable("PATH", $env:PATH + ";C:\Program Files\PostgreSQL\16\bin", "User")
```

### Create the development role and database

```powershell
psql -U postgres -h 127.0.0.1 -p 5432
```

At the `postgres=#` prompt (replace `bughunter_dev_pw` with your own local password):

```sql
CREATE ROLE bughunter WITH LOGIN PASSWORD 'bughunter_dev_pw' CREATEDB;
CREATE DATABASE bughunter_pro OWNER bughunter;
CREATE DATABASE bughunter_pro_test OWNER bughunter;
GRANT ALL PRIVILEGES ON DATABASE bughunter_pro TO bughunter;
GRANT ALL PRIVILEGES ON DATABASE bughunter_pro_test TO bughunter;
\q
```

If `psql` asks for a password, enter the `postgres` password you set during installation. Verify connectivity:

```powershell
psql -U bughunter -h 127.0.0.1 -d bughunter_pro -c "SELECT current_database(), current_user, version();"
```

> Production deployments should use a managed PostgreSQL instance, TLS connections, least-privilege roles, and secrets from `vault/` — never the local dev password.

---

## 4. Create the Backend Virtual Environment and Install Dependencies

```powershell
Set-Location "$PROJECT\backend"

# Allow PowerShell to run the venv activation script in this shell only
Set-ExecutionPolicy -Scope Process -ExecutionPolicy RemoteSigned

# Create and activate virtualenv
py -3.12 -m venv .venv
.\.venv\Scripts\Activate.ps1

# Upgrade packaging tools
python -m pip install --upgrade pip setuptools wheel

# Install backend dependencies
pip install -r requirements.txt
```

Your prompt should now show `(.venv)`. To deactivate later: `deactivate`.

### Expected `backend/requirements.txt` contents (Phase 1 scaffold placeholder)

The scaffold ships `backend/requirements.txt` as an empty placeholder. Populate it with this compatible dependency set before running `pip install -r requirements.txt`:

```text
fastapi==0.115.*
uvicorn[standard]==0.32.*
pydantic==2.9.*
pydantic-settings==2.6.*
SQLAlchemy==2.0.*
alembic==1.14.*
psycopg[binary]==3.2.*
celery==5.4.*
redis==5.2.*
python-jose[cryptography]==3.3.*
passlib[argon2]==1.7.*
argon2-cffi==23.1.*
pyotp==2.9.*
python-multipart==0.0.19
Jinja2==3.1.*
weasyprint==62.*        # or reportlab==4.2.* for PDF export
httpx==0.27.*
dnspython==2.7.*
PyYAML==6.0.*
pytest==8.3.*
pytest-asyncio==0.24.*
httpx==0.27.*
bandit==1.8.*
```

If `weasyprint` fails to install on Windows due to native libraries, use `reportlab` for PDF export and update `backend/app/reporting/pdf_export.py` accordingly. `httpx` is listed once in the real file.

---

## 5. Install Frontend Dependencies

```powershell
Set-Location "$PROJECT\frontend"
npm install
```

The scaffold ships `frontend/package.json` with empty dependency maps. Populate it for Phase 1 before running `npm install`:

```json
{
  "name": "bughunter-pro-frontend",
  "private": true,
  "version": "0.1.0",
  "type": "module",
  "scripts": {
    "dev": "vite",
    "build": "tsc -b && vite build",
    "preview": "vite preview",
    "lint": "eslint .",
    "test": "vitest"
  },
  "dependencies": {
    "react": "^18.3.1",
    "react-dom": "^18.3.1",
    "react-router-dom": "^6.28.0",
    "axios": "^1.7.9",
    "recharts": "^2.15.0",
    "lucide-react": "^0.468.0",
    "zustand": "^5.0.2"
  },
  "devDependencies": {
    "@types/react": "^18.3.18",
    "@types/react-dom": "^18.3.5",
    "@vitejs/plugin-react": "^4.3.4",
    "autoprefixer": "^10.4.20",
    "postcss": "^8.4.49",
    "tailwindcss": "^3.4.17",
    "typescript": "^5.7.2",
    "vite": "^6.0.5",
    "vitest": "^2.1.8"
  }
}
```

Verify:

```powershell
npm run build
```

---

## 6. Set Up `.env` from `.env.example`

The scaffold ships `.env.example` as an empty placeholder. Populate it with the keys below, then copy it to `.env`:

```powershell
Set-Location $PROJECT
Copy-Item .env.example .env
```

Recommended `.env` content for local Windows development (all secrets below are local dev examples — **generate fresh random values** for `JWT_SECRET_KEY` and `VAULT_MASTER_KEY`, and never commit `.env`):

```dotenv
# Application
APP_ENV=development
APP_NAME=BugHunter Pro
DEBUG=false
API_HOST=127.0.0.1
API_PORT=8000
CORS_ORIGINS=http://127.0.0.1:5173,http://localhost:5173

# PostgreSQL
DATABASE_URL=postgresql+psycopg://bughunter:bughunter_dev_pw@127.0.0.1:5432/bughunter_pro
TEST_DATABASE_URL=postgresql+psycopg://bughunter:bughunter_dev_pw@127.0.0.1:5432/bughunter_pro_test

# Redis
REDIS_URL=redis://127.0.0.1:6379/0
CELERY_BROKER_URL=redis://127.0.0.1:6379/1
CELERY_RESULT_BACKEND=redis://127.0.0.1:6379/2

# Security / vault (generate with: python -c "import secrets; print(secrets.token_urlsafe(48))")
JWT_SECRET_KEY=replace-with-48-byte-random-secret
JWT_ACCESS_TOKEN_EXPIRE_MINUTES=15
JWT_REFRESH_TOKEN_EXPIRE_DAYS=7
VAULT_MASTER_KEY=replace-with-48-byte-random-secret
VAULT_PATH=./vault

# Storage paths
EVIDENCE_STORAGE_PATH=./storage/evidence
ARTIFACTS_PATH=./artifacts
REPORTS_PATH=./reports
LOGS_PATH=./logs

# Frontend (Vite; must be prefixed with VITE_)
VITE_API_BASE_URL=http://127.0.0.1:8000/api/v1
VITE_WS_BASE_URL=ws://127.0.0.1:8000/ws
```

Generate the two random secrets in PowerShell:

```powershell
python -c "import secrets; print('JWT_SECRET_KEY=' + secrets.token_urlsafe(48))"
python -c "import secrets; print('VAULT_MASTER_KEY=' + secrets.token_urlsafe(48))"
```

Create local runtime directories (git-ignored) and initialize `vault/`:

```powershell
Set-Location $PROJECT
New-Item -ItemType Directory -Force -Path storage\evidence, artifacts, reports, logs, vault\authorizations | Out-Null
```

**Security rules:**
- `.env`, `vault/`, `storage/`, `artifacts/`, `reports/`, `logs/` must stay git-ignored.
- Never use `VITE_` variables for secrets — everything under `VITE_` is bundled into browser JavaScript.
- Signing/encryption keys belong in `vault/` or environment injection, never in `config/*.json` (see `config/README.md`).

---

## 7. Set Up Redis

Choose **one** of the following Windows options.

### Option A — Docker (recommended if Docker Desktop is installed)

```powershell
docker run -d --name bughunter-redis -p 6379:6379 redis:7-alpine
docker ps --filter name=bughunter-redis
```

### Option B — WSL2 Ubuntu + native Redis

```powershell
wsl --install -d Ubuntu-24.04
# After Ubuntu restarts and you set a Linux username/password:
wsl -d Ubuntu-24.04 -- sudo apt update
wsl -d Ubuntu-24.04 -- sudo apt install -y redis-server
wsl -d Ubuntu-24.04 -- sudo service redis-server start
wsl -d Ubuntu-24.04 -- redis-cli ping
```

If Redis binds only to `127.0.0.1` inside WSL and Windows cannot reach it, configure `/etc/redis/redis.conf` with `bind 0.0.0.0` (WSL2 firewall isolates it from external networks) and restart the service. Then verify from PowerShell that port 6379 is reachable.

### Option C — Memurai (native Windows Redis-compatible service)

```powershell
winget install --id Memurai.Memurai -e
memurai-cli ping
```

### Verify from Python

```powershell
Set-Location "$PROJECT\backend"
.\.venv\Scripts\Activate.ps1
python -c "import redis; r = redis.from_url('redis://127.0.0.1:6379/0'); print(r.ping())"
```

Expected: `True`.

Redis is used for the Celery broker/result backend and for `backend/app/policies/rate_limits.py` token buckets. **If Redis is unavailable, scans must fail closed** — no outbound traffic is started (see `docs/SYSTEM_ARCHITECTURE.md` §8).

---

## 8. Run Alembic Migrations

The scaffold ships `backend/migrations/` for Alembic revisions. Once Phase 1/3 models and the initial revision exist:

```powershell
Set-Location "$PROJECT\backend"
.\.venv\Scripts\Activate.ps1

# Verify DB connection and current revision
alembic current

# Apply all migrations
alembic upgrade head

# (Optional) seed local development reference data — never real targets
# python scripts/setup_database.py --seed-dev
```

To create a new migration after editing `backend/app/models/*`:

```powershell
alembic revision --autogenerate -m "add users and workspaces"
alembic upgrade head
```

To roll back one revision:

```powershell
alembic downgrade -1
```

Verify tables exist:

```powershell
psql -U bughunter -h 127.0.0.1 -d bughunter_pro -c "\dt"
```

Expected tables include `users`, `workspaces`, `programs`, `projects`, `authorizations`, `scope_targets`, `excluded_targets`, `assets`, `scan_jobs`, `scan_results`, `findings`, `finding_evidence`, `evidence_files`, `coverage_records`, `reports`, `audit_logs` (full schema in `database/DATABASE_DESIGN.md`).

---

## 9. Optional: Run the Full Stack with Docker Compose

If you prefer containers over local Python/Node/PostgreSQL/Redis installs:

```powershell
Set-Location "$PROJECT\infra"
docker compose up --build -d
docker compose ps
```

See `docs/RUN_GUIDE.md` for service startup order and `infra/README.md` for compose overrides.

---

## 10. Verification Checklist

Run from `$PROJECT` with the backend venv activated:

```powershell
# 1. Python syntax check on scaffold
python -m compileall -q backend/app

# 2. PostgreSQL connectivity
psql -U bughunter -h 127.0.0.1 -d bughunter_pro -c "SELECT 1;"

# 3. Redis connectivity
python -c "import redis; print(redis.from_url('redis://127.0.0.1:6379/0').ping())"

# 4. Frontend build
Set-Location "$PROJECT\frontend"; npm run build

# 5. Backend import check (once main.py is implemented)
Set-Location "$PROJECT\backend"
python -c "from app.main import app; print(app.title)"
```

Then follow `docs/RUN_GUIDE.md` to start the services in order.

---

## 11. Windows Troubleshooting

| Problem | Fix |
|---|---|
| `Activate.ps1 cannot be loaded because running scripts is disabled` | Run `Set-ExecutionPolicy -Scope Process -ExecutionPolicy RemoteSigned` in the same PowerShell window, then activate `.venv`. |
| `'py' is not recognized` | Reinstall Python with **Add Python to PATH**, or use the full path `C:\Users\<you>\AppData\Local\Programs\Python\Python312\python.exe`. |
| `psql` is not recognized | Add `C:\Program Files\PostgreSQL\16\bin` to `PATH` and open a new terminal. |
| `psql: password authentication failed for user "bughunter"` | Re-run the `CREATE ROLE`/`ALTER ROLE` SQL with the exact password used in `DATABASE_URL`. |
| `connection to server at "127.0.0.1", port 5432 failed` | Start the PostgreSQL Windows service: `Start-Service postgresql-x64-16` (run PowerShell as Administrator). |
| `redis.exceptions.ConnectionError` | Start your chosen Redis service (Docker container / WSL `redis-server` / Memurai) and verify `redis-cli ping`. |
| `npm` SSL/`EAI_AGAIN` errors behind a proxy | Configure `npm config set proxy` / `https-proxy` or use a trusted registry mirror. |
| `weasyprint` install fails on Windows | Use `reportlab` for PDF rendering, or run PDF export inside the Linux Docker image (`infra/Dockerfile.backend`). |
| Port `8000` or `5173` already in use | Check `netstat -ano \| findstr :8000`, stop the process, or change `API_PORT` / `Vite --port`. |
| `.env` not picked up | Ensure you launch Uvicorn/Vite from the project root or pass explicit env vars; Vite only exposes `VITE_*` keys. |

---

## 12. Next Steps

1. Read `docs/SYSTEM_ARCHITECTURE.md` for component interaction.
2. Read `database/DATABASE_DESIGN.md` for the full schema.
3. Read `docs/SECURITY_MODEL.md` and `docs/SCOPE_VALIDATION.md` before enabling any scanner.
4. Start the services using `docs/RUN_GUIDE.md`.
