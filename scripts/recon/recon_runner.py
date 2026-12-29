#!/usr/bin/env python3
"""Bug Hunter Pro — Recon Runner.

Two modes:
  DEMO — example.com, subfinder disabled, fast (~2 min)
  REAL — any real target, all adapters enabled, longer timeouts

Usage:
    # Demo mode (example.com, IANA test domain)
    python scripts/recon/recon_runner.py

    # Real target mode
    python scripts/recon/recon_runner.py --target hackerone.com

    # Real target with project name
    python scripts/recon/recon_runner.py --target hackerone.com --project hackerone-recon

    # Custom stages
    python scripts/recon/recon_runner.py --target example.com --stages dns,http

    # Custom timeout (default 180s per stage)
    python scripts/recon/recon_runner.py --target hackerone.com --timeout 600
"""
import argparse
import sys
from pathlib import Path

# ────────────────────────────────────────────────────────────────
# CONFIG — adjust if needed
# ────────────────────────────────────────────────────────────────
DEMO_DOMAIN = "example.com"
DEMO_PROJECT_NAME = "recon-demo-example-com"

DEFAULT_STAGES = ["subdomain", "certificate", "dns", "http", "url"]
DEMO_TIMEOUT = 180       # per stage — example.com is fast
REAL_TIMEOUT = 600       # per stage — real targets need more
DEMO_AMASS_MINUTES = 2
REAL_AMASS_MINUTES = 8


def build_config(is_demo: bool, timeout_sec: int) -> dict:
    """Build orchestrator config based on mode."""

    if is_demo:
        # example.com — IANA test domain, heavily polluted
        # subfinder returns 25k+ fake permutations → disable it
        return {
            "timeout_sec": timeout_sec,
            "subdomain": {
                "subfinder": {"enabled": False},
                "amass": {"enabled": True, "timeout_min": DEMO_AMASS_MINUTES},
                "crtsh": {"enabled": True},
            },
            "certificate": {
                "sources": ["crtsh"],
                "timeout_sec": 60,
            },
            "dns": {
                "workers": 50,
                "query_timeout": 3,
                "fast_mode": True,
            },
            "http": {
                "threads": 50,
                "timeout_sec": 10,
                "tech_detect": True,
                "title": True,
                "status_codes": True,
                "follow_redirects": True,
            },
            "url": {
                "timeout_sec": 120,
                "gau": {
                    "threads": 2,
                    "provider_timeout": 10,
                    "retries": 1,
                },
                "katana": {
                    "depth": 2,
                    "js_crawl": True,
                    "known_files": False,
                    "rate_limit": 50,
                    "concurrency": 10,
                },
            },
        }

    # REAL target — full pipeline, all adapters enabled
    return {
        "timeout_sec": timeout_sec,
        "subdomain": {
            "subfinder": {"enabled": True, "recursive": False},
            "amass": {"enabled": True, "timeout_min": REAL_AMASS_MINUTES},
            "crtsh": {"enabled": True},
        },
        "certificate": {
            "sources": ["crtsh"],
            "timeout_sec": 90,
        },
        "dns": {
            "workers": 100,          # more workers for real target scale
            "query_timeout": 3,
            "fast_mode": True,
        },
        "http": {
            "threads": 100,
            "timeout_sec": 15,
            "tech_detect": True,
            "title": True,
            "status_codes": True,
            "follow_redirects": True,
            "tls_grab": True,
        },
        "url": {
            "timeout_sec": 300,
            "gau": {
                "threads": 5,
                "provider_timeout": 20,
                "retries": 1,
            },
            "katana": {
                "depth": 3,
                "js_crawl": True,
                "known_files": False,
                "rate_limit": 100,
                "concurrency": 20,
            },
        },
    }


def ensure_project(project_name: str) -> str:
    """Create or get project. Returns project_id (as string)."""
    from app.core.database import engine
    from sqlalchemy import text

    with engine.connect() as conn:
        row = conn.execute(
            text("SELECT id FROM projects WHERE name = :name"),
            {"name": project_name},
        ).fetchone()

    if row:
        pid = row[0]
        print(f"[+] using existing project: id={pid} name={project_name!r}")
        return str(pid)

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
            "name": project_name,
            "client": "recon-runner",
            "desc": f"Recon project for {project_name}",
            "proof_ref": "internal://recon-runner",
            "proof_note": "Created by recon_runner.py",
        })
        pid = conn.execute(text("SELECT last_insert_rowid()")).scalar()

    print(f"[+] created new project: id={pid} name={project_name!r}")
    return str(pid)


def check_adapters():
    """Print adapter availability."""
    from app.integrations.subfinder.adapter import SubfinderAdapter
    from app.integrations.amass.adapter import AmassAdapter
    from app.integrations.crtsh.adapter import CrtshAdapter
    from app.integrations.dnspython.adapter import DNSPythonAdapter
    from app.integrations.httpx.adapter import HttpxAdapter
    from app.integrations.gau.adapter import GauAdapter
    from app.integrations.katana.adapter import KatanaAdapter

    status = {}
    print("[*] adapter status:")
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
        status[name] = avail
        print(f"    {name:12s}  {'[OK]' if avail else '[--]':4s}  {ver}")
    return status


def print_results(result: dict, is_demo: bool):
    """Print stage results."""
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


def print_db_summary(project_id: str, is_demo: bool):
    """Print DB row counts."""
    from app.core.database import engine
    from sqlalchemy import text

    print()
    print("=" * 70)
    print("  DB VERIFICATION")
    print("=" * 70)

    tables = [
        "recon_subdomains", "recon_certificates", "recon_dns_records",
        "recon_http_services", "recon_endpoints", "recon_tool_executions",
    ]

    with engine.connect() as conn:
        for table in tables:
            try:
                count = conn.execute(text(f"SELECT COUNT(*) FROM {table}")).scalar()
                print(f"    {table:30s}: {count} rows")
            except Exception as e:
                print(f"    {table:30s}: [error: {type(e).__name__}]")

    # sample subdomains
    print()
    print("[*] sample subdomains (top 10 by confidence):")
    with engine.connect() as conn:
        rows = conn.execute(text(
            "SELECT subdomain, confidence, resolved, sources "
            "FROM recon_subdomains WHERE project_id = :pid "
            "ORDER BY confidence DESC, subdomain ASC LIMIT 10"
        ), {"pid": project_id}).fetchall()
        if not rows:
            print("    (no rows)")
        for row in rows:
            print(f"    {row[0]:45s} conf={row[1]} resolved={row[2]} sources={row[3]}")

    # sample endpoints
    print()
    print("[*] sample endpoints (top 10):")
    with engine.connect() as conn:
        rows = conn.execute(text(
            "SELECT url, method, hostname "
            "FROM recon_endpoints WHERE project_id = :pid "
            "ORDER BY last_seen DESC LIMIT 10"
        ), {"pid": project_id}).fetchall()
        if not rows:
            print("    (no rows)")
        for row in rows:
            url = str(row[0])[:70]
            print(f"    {url:75s} {row[1]:6s} {row[2]}")


def main():
    parser = argparse.ArgumentParser(
        description="Bug Hunter Pro recon runner — demo or real target",
    )
    parser.add_argument(
        "--target", "-t", default=None,
        help="Real target domain (e.g. hackerone.com). Omit for demo (example.com).",
    )
    parser.add_argument(
        "--project", "-p", default=None,
        help="Project name in DB. Default: recon-demo-example-com or recon-<target>.",
    )
    parser.add_argument(
        "--stages", "-s",
        default=",".join(DEFAULT_STAGES),
        help=f"Comma-separated stages. Default: {','.join(DEFAULT_STAGES)}",
    )
    parser.add_argument(
        "--timeout", default=None, type=int,
        help=f"Per-stage timeout in seconds. Default: demo={DEMO_TIMEOUT}s, real={REAL_TIMEOUT}s.",
    )

    args = parser.parse_args()

    # ── mode detection ──
    is_demo = not args.target
    if is_demo:
        domain = DEMO_DOMAIN
    else:
        raw_target = args.target
        # extract domain from URL if needed
        if "://" in raw_target:
            from urllib.parse import urlparse
            _parsed = urlparse(raw_target)
            _host = (_parsed.hostname or "").strip().lower()
            if _host.startswith("www."):
                _host = _host[4:]
            domain = _host
            print(f"    [i] extracted domain from URL: {domain}")
        else:
            domain = raw_target.strip().lower().rstrip(".")
    project_name = args.project or (
        DEMO_PROJECT_NAME if is_demo else f"recon-{domain}"
    )
    timeout_sec = args.timeout or (DEMO_TIMEOUT if is_demo else REAL_TIMEOUT)
    stages = [s.strip() for s in args.stages.split(",") if s.strip()]

    # ── header ──
    print("=" * 70)
    print(f"  RECON RUNNER — {'DEMO' if is_demo else 'REAL TARGET'}")
    print("=" * 70)
    print(f"  domain:  {domain}")
    print(f"  project: {project_name}")
    print(f"  stages:  {','.join(stages)}")
    print(f"  timeout: {timeout_sec}s per stage")
    print()

    if is_demo:
        print("[i] DEMO mode: example.com (IANA test domain)")
        print("    - subfinder DISABLED (example.com polluted in passive sources)")
        print("    - fast timeouts (180s per stage)")
        print()
    else:
        print("[i] REAL mode: full pipeline, all adapters enabled")
        print(f"    - subfinder ENABLED — expect hundreds to thousands of subdomains")
        print(f"    - longer timeouts ({timeout_sec}s per stage) — amass + katana slow")
        print()
        # safety warning
        print("[!] AUTHORIZATION CHECK:")
        print(f"    confirm {domain} is in an authorized bug bounty scope")
        print("    (HackerOne / Bugcrowd / Intigriti / direct engagement)")
        print()

    # ── imports (after header so errors show clearly) ──
    ROOT = Path(__file__).resolve().parents[2]
    sys.path.insert(0, str(ROOT / "backend"))

    # ── DB check ──
    from app.core.database import engine, SessionLocal
    from sqlalchemy import text

    with engine.connect() as conn:
        fk = conn.execute(text("PRAGMA foreign_keys")).scalar()
        print(f"[i] SQLite foreign_keys: {'ON' if fk else 'OFF'}")

    # ── adapter status ──
    adapter_status = check_adapters()

    if not adapter_status.get("crtsh") and not adapter_status.get("dnspython"):
        print()
        print("[!] critical adapters missing: crtsh AND dnspython both unavailable")
        print("    install: pip install dnspython requests")
        sys.exit(1)

    # ── ensure project ──
    print()
    project_id = ensure_project(project_name)

    # ── build config ──
    config = build_config(is_demo, timeout_sec)
    config["stages"] = stages

    # ── run orchestrator ──
    print()
    print(f"[*] running orchestrator on {domain}...")
    print()

    from app.services.scanner_recon import run_full_recon

    db = SessionLocal()
    try:
        result = run_full_recon(
            project_id=project_id,
            domain=domain,
            db=db,
            config=config,
        )
    except KeyboardInterrupt:
        print()
        print("[!] interrupted by user (Ctrl+C)")
        sys.exit(130)
    except Exception as e:
        print(f"[!] orchestrator crashed: {type(e).__name__}: {e}")
        import traceback
        traceback.print_exc()
        sys.exit(1)

    # ── results ──
    print_results(result, is_demo)
    print_db_summary(project_id, is_demo)

    print()
    print("=" * 70)
    print("  RECON COMPLETE")
    print("=" * 70)
    print()
    print(f"  Re-run demo:  python scripts/recon/recon_runner.py")
    print(f"  Re-run real:  python scripts/recon/recon_runner.py --target {domain}")
    print(f"  Cleanup:      remove-Item recon_runner.py (optional)")
    print()


if __name__ == "__main__":
    main()