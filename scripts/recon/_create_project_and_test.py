#!/usr/bin/env python3
"""Create test project + run real orchestrator on example.com."""
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "backend"))

from app.core.database import engine, SessionLocal
from sqlalchemy import text

print("=" * 70)
print("  CREATE TEST PROJECT + RUN REAL RECON")
print("=" * 70)
print()

# ── check FK pragma ──
with engine.connect() as conn:
    fk = conn.execute(text("PRAGMA foreign_keys")).scalar()
    print(f"[i] SQLite foreign_keys pragma: {fk}  ({'ON' if fk else 'OFF'})")
    print()

# ── create project ──
PROJECT_NAME = "recon-test-example-com"

with engine.connect() as conn:
    existing = conn.execute(
        text("SELECT id FROM projects WHERE name = :name"),
        {"name": PROJECT_NAME},
    ).fetchone()

if existing:
    pid = existing[0]
    print(f"[+] using existing project: id={pid} name={PROJECT_NAME!r}")
else:
    with engine.begin() as conn:
        conn.execute(text("""
            INSERT INTO projects
                (name, client_name, description,
                 authorization_proof_ref, authorization_proof_note,
                 created_at)
            VALUES
                (:name, :client, :desc, :proof_ref, :proof_note,
                 CURRENT_TIMESTAMP)
        """), {
            "name": PROJECT_NAME,
            "client": "test-client",
            "desc": "Real recon test on example.com (IANA reserved)",
            "proof_ref": "test://example.com",
            "proof_note": "example.com is IANA-reserved, safe for testing",
        })
        pid = conn.execute(text("SELECT last_insert_rowid()")).scalar()
    print(f"[+] created new project: id={pid} name={PROJECT_NAME!r}")

project_id_str = str(pid)
print(f"[i] project_id (as string): {project_id_str!r}")
print()

# ── adapter status ──
print("[*] adapter status:")
from app.integrations.subfinder.adapter import SubfinderAdapter
from app.integrations.amass.adapter import AmassAdapter
from app.integrations.crtsh.adapter import CrtshAdapter
from app.integrations.dnspython.adapter import DNSPythonAdapter
from app.integrations.httpx.adapter import HttpxAdapter
from app.integrations.gau.adapter import GauAdapter
from app.integrations.katana.adapter import KatanaAdapter

for name, cls in [
    ("subfinder", SubfinderAdapter),
    ("amass", AmassAdapter),
    ("crtsh", CrtshAdapter),
    ("dnspython", DNSPythonAdapter),
    ("httpx", HttpxAdapter),
    ("gau", GauAdapter),
    ("katana", KatanaAdapter),
]:
    a = cls()
    avail = a.is_available()
    ver = a.version() if avail else "not available"
    print(f"    {name:12s}  {'[OK]' if avail else '[--]':4s}  {ver}")

# ── run orchestrator ──
print()
print("[*] running orchestrator on example.com...")
print("    stages: subdomain, certificate, dns, http, url")
print("    timeout per stage: 180s")
print("    crtsh + DNS will run; binary tools only if installed")
print()

from app.services.scanner_recon import run_full_recon

db = SessionLocal()
try:
    result = run_full_recon(
        project_id=project_id_str,
        domain="example.com",
        db=db,
        config={
            "timeout_sec": 180,
            "subdomain": {
                "subfinder": {"enabled": False},  # example.com polluted
            },
            "url": {
                "timeout_sec": 180,
                "gau": {
                    "timeout_sec": 120,        # gau stage timeout
                    "provider_timeout": 10,    # per-provider
                    "threads": 2,
                    "retries": 1,
                },
                "katana": {
                    "timeout_sec": 120,
                    "depth": 2,
                    "known_files": False,     # avoid -kf
                    "js_crawl": True,
                    "rate_limit": 50,
                    "concurrency": 10,
                },
            },
        },
    )
except Exception as e:
    print(f"[!] orchestrator crashed: {type(e).__name__}: {e}")
    import traceback
    traceback.print_exc()
    sys.exit(1)

# ── results ──
print()
print("=" * 70)
print("  STAGE RESULTS")
print("=" * 70)

for stage in ["subdomain", "certificate", "dns", "http", "url"]:
    info = result["stages"].get(stage)
    if not info:
        continue
    print()
    print(f"── {stage.upper()} ──")
    if isinstance(info, dict):
        for k, v in info.items():
            if isinstance(v, list) and len(v) > 5:
                print(f"    {k}: {v[:3]} (+{len(v)-3} more)")
            else:
                print(f"    {k}: {v}")

print()
print("── TOTALS ──")
for k, v in result["totals"].items():
    print(f"    {k}: {v}")

if result["errors"]:
    print()
    print("── ERRORS ──")
    for e in result["errors"]:
        print(f"    [!] {e}")

print()
print(f"duration: {result['duration_ms']}ms")

# ── DB verification ──
print()
print("=" * 70)
print("  DB VERIFICATION")
print("=" * 70)

with engine.connect() as conn:
    for table in ["recon_subdomains", "recon_certificates", "recon_dns_records",
                  "recon_http_services", "recon_endpoints", "recon_tool_executions"]:
        try:
            count = conn.execute(text(f"SELECT COUNT(*) FROM {table}")).scalar()
            print(f"    {table:30s}: {count} rows")
        except Exception as e:
            print(f"    {table:30s}: [error: {type(e).__name__}]")

# ── sample subdomains ──
print()
print("[*] sample rows from recon_subdomains:")
with engine.connect() as conn:
    rows = conn.execute(text(
        "SELECT subdomain, confidence, resolved, sources "
        "FROM recon_subdomains WHERE project_id = :pid "
        "ORDER BY confidence DESC LIMIT 10"
    ), {"pid": project_id_str}).fetchall()
    if not rows:
        print("    (no rows)")
    for row in rows:
        print(f"    {row[0]:40s} conf={row[1]} resolved={row[2]} sources={row[3]}")

# ── sample dns records ──
print()
print("[*] sample rows from recon_dns_records:")
with engine.connect() as conn:
    rows = conn.execute(text(
        "SELECT hostname, record_type, value "
        "FROM recon_dns_records WHERE project_id = :pid "
        "ORDER BY hostname, record_type LIMIT 10"
    ), {"pid": project_id_str}).fetchall()
    if not rows:
        print("    (no rows)")
    for row in rows:
        val = str(row[2])[:60]
        print(f"    {row[0]:30s} {row[1]:8s} {val}")

print()
print("=" * 70)
print("  REAL TEST COMPLETE")
print("=" * 70)
print()
print("  Re-run: python _create_project_and_test.py")