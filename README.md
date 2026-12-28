# BugHunter Pro

BugHunter Pro is an early-stage VAPT project. The current runnable console is served by the FastAPI backend on port `8000`; the React frontend modules are still a scaffold.

## Run locally

From the project root, start the API in PowerShell:

```powershell
$env:PYTHONPATH = "backend"
python -m uvicorn app.main:app --reload --host 127.0.0.1 --port 8000
```

Open `http://127.0.0.1:8000`. If you want to run the local Juice Shop lab, keep it bound to loopback:

```powershell
docker run --rm --name juice-shop -p 127.0.0.1:3000:3000 bkimminich/juice-shop:latest
```

Only test systems you own or have explicit permission to assess. Scanner results are candidates and require manual validation.

The backend rejects scan requests unless they explicitly confirm authorization, validate the target URL before queueing work, and apply configured path scope to web/API requests. Web/API scans pin a validated target IP before queueing, revalidate it before execution, and connect to that IP while retaining the hostname for HTTP and TLS checks. Web W4 upload and CSRF form checks are passive and do not submit their own POST probes. Network scans require an explicit list of up to 10 TCP ports; they pin one validated IPv4 address and stop if DNS resolves differently before execution. This confirmation is an acknowledgement only; the MVP has no authenticated users or persisted authorization evidence, so keep the API bound to localhost and do not treat it as a production authorization system.

## Recon runner (separate recon pipeline)

Run from the repository root:

```bash
python scripts/recon/recon_runner.py --help
python scripts/recon/recon_runner.py                         # demo
python scripts/recon/recon_runner.py --target example.com   # real target (authorized only)
```
