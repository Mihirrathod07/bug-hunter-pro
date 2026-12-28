from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session
from typing import List
import json
import threading
from app.core.database import get_db, SessionLocal
from app.models.all_models import Project, Target, Scan, ScanLog, DiscoveredEndpoint
from app.models.schemas import ProjectCreate, ProjectOut, TargetCreate, TargetOut, TargetUpdate, ScanCreate, ScanOut, ScanLogOut, EndpointOut
from app.services.scan_runner import execute_scan
from app.services.scan_policy import validate_scan_request
from app.services.scope import ScopeError, normalize_url
from app.services.bounty_ops import enforce_scan_policy

router = APIRouter()


def scan_to_out(scan: Scan) -> ScanOut:
    return ScanOut(
        id=scan.id, project_id=scan.project_id, target_id=scan.target_id, scan_type=scan.scan_type,
        status=scan.status, profile=scan.profile, started_at=scan.started_at, finished_at=scan.finished_at,
        summary=scan.summary or "", error=scan.error or "", progress=scan.progress or 0,
        pages_scanned=scan.pages_scanned or 0, endpoints_found=scan.endpoints_found or 0,
        created_at=scan.created_at,
        findings_count=len(scan.findings) if scan.findings is not None else 0
    )


def _run_scan_bg(scan_id: int):
    # Run in a dedicated worker thread so the ASGI event loop stays responsive
    # and the UI can poll live progress/logs while the scan is in progress.
    db = SessionLocal()
    try:
        execute_scan(db, scan_id)
    except Exception as e:
        try:
            from datetime import datetime
            from app.models.all_models import Scan
            from app.services.scan_runner import log_event
            scan = db.get(Scan, scan_id)
            if scan:
                scan.status = "failed"
                scan.error = str(e)[:2000]
                scan.progress = 100
                scan.finished_at = datetime.utcnow()
                db.commit()
                log_event(db, scan_id, f"Scan failed: {scan.error}", level="error")
        except Exception:
            pass
    finally:
        db.close()


@router.get("/", response_model=List[ProjectOut])
def list_projects(db: Session = Depends(get_db)):
    return db.query(Project).order_by(Project.id.desc()).all()


@router.post("/", response_model=ProjectOut)
def create_project(payload: ProjectCreate, db: Session = Depends(get_db)):
    p = Project(name=payload.name.strip(), client_name=payload.client_name, description=payload.description)
    db.add(p); db.commit(); db.refresh(p)
    return p


@router.get("/{project_id}", response_model=ProjectOut)
def get_project(project_id: int, db: Session = Depends(get_db)):
    p = db.get(Project, project_id)
    if not p: raise HTTPException(404, "Project not found")
    return p


@router.post("/{project_id}/targets", response_model=TargetOut)
def add_target(project_id: int, payload: TargetCreate, db: Session = Depends(get_db)):
    p = db.get(Project, project_id)
    if not p: raise HTTPException(404, "Project not found")
    try:
        base_url = normalize_url(payload.base_url)
    except ScopeError as e:
        raise HTTPException(400, f"Invalid target URL: {e}") from e
    t = Target(project_id=project_id, name=payload.name, base_url=base_url, scope_notes=payload.scope_notes,
               allow_out_of_scope=payload.allow_out_of_scope)
    db.add(t); db.commit(); db.refresh(t)
    return t


@router.get("/{project_id}/targets", response_model=List[TargetOut])
def list_targets(project_id: int, db: Session = Depends(get_db)):
    p = db.get(Project, project_id)
    if not p: raise HTTPException(404, "Project not found")
    return db.query(Target).filter(Target.project_id == project_id).order_by(Target.id.desc()).all()


@router.patch("/{project_id}/targets/{target_id}", response_model=TargetOut)
def update_target(project_id: int, target_id: int, payload: TargetUpdate, db: Session = Depends(get_db)):
    """Update safe target metadata, including the explicit private/lab permission flag."""
    if not db.get(Project, project_id):
        raise HTTPException(404, "Project not found")
    t = db.get(Target, target_id)
    if not t or t.project_id != project_id:
        raise HTTPException(404, "Target not found")
    if payload.name is not None:
        t.name = payload.name.strip()[:200]
    if payload.scope_notes is not None:
        t.scope_notes = payload.scope_notes[:2000]
    if payload.allow_out_of_scope is not None:
        t.allow_out_of_scope = bool(payload.allow_out_of_scope)
    db.commit()
    db.refresh(t)
    return t


@router.post("/{project_id}/scans", response_model=ScanOut)
def create_scan(project_id: int, payload: ScanCreate, db: Session = Depends(get_db)):
    p = db.get(Project, project_id)
    if not p: raise HTTPException(404, "Project not found")
    t = db.get(Target, payload.target_id)
    if not t or t.project_id != project_id: raise HTTPException(400, "Invalid target for project")
    config = dict(payload.config)
    try:
        enforce_scan_policy(db, t.base_url, config, project_id=project_id)
        validate_scan_request(t, payload.scan_type, config, payload.authorization_confirmed)
    except ScopeError as e:
        raise HTTPException(400, str(e)) from e
    config["authorization_confirmed"] = True
    scan = Scan(project_id=project_id, target_id=t.id, scan_type=payload.scan_type, profile=payload.profile, status="queued",
                config_json=json.dumps(config))
    db.add(scan); db.commit(); db.refresh(scan)
    out = scan_to_out(scan)
    threading.Thread(target=_run_scan_bg, args=(scan.id,), daemon=True, name=f"scan-{scan.id}").start()
    return out


@router.get("/{project_id}/scans", response_model=List[ScanOut])
def list_scans(project_id: int, db: Session = Depends(get_db)):
    p = db.get(Project, project_id)
    if not p: raise HTTPException(404, "Project not found")
    scans = db.query(Scan).filter(Scan.project_id == project_id).order_by(Scan.id.desc()).all()
    return [scan_to_out(s) for s in scans]


@router.get("/{project_id}/scans/{scan_id}", response_model=ScanOut)
def get_scan(project_id: int, scan_id: int, db: Session = Depends(get_db)):
    scan = db.get(Scan, scan_id)
    if not scan or scan.project_id != project_id: raise HTTPException(404, "Scan not found")
    return scan_to_out(scan)


@router.get("/{project_id}/scans/{scan_id}/logs", response_model=List[ScanLogOut])
def get_scan_logs(project_id: int, scan_id: int, db: Session = Depends(get_db)):
    scan = db.get(Scan, scan_id)
    if not scan or scan.project_id != project_id: raise HTTPException(404, "Scan not found")
    return db.query(ScanLog).filter(ScanLog.scan_id == scan_id).order_by(ScanLog.id.asc()).limit(1000).all()


@router.get("/{project_id}/scans/{scan_id}/endpoints", response_model=List[EndpointOut])
def get_scan_endpoints(project_id: int, scan_id: int, db: Session = Depends(get_db)):
    scan = db.get(Scan, scan_id)
    if not scan or scan.project_id != project_id: raise HTTPException(404, "Scan not found")
    return db.query(DiscoveredEndpoint).filter(DiscoveredEndpoint.scan_id == scan_id).order_by(DiscoveredEndpoint.id.asc()).limit(1000).all()
