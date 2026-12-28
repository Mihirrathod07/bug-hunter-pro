from fastapi import APIRouter, Depends, HTTPException, BackgroundTasks
from sqlalchemy.orm import Session
from app.core.database import get_db, SessionLocal
from app.models.all_models import Target, Scan
from app.models.schemas import ScanCreate, ScanOut
from app.services.scan_runner import execute_scan
from app.services.scan_policy import validate_scan_request
from app.services.scope import ScopeError
import json

router = APIRouter()

def _run_scan_bg(scan_id: int):
    db = SessionLocal()
    try:
        execute_scan(db, scan_id)
    finally:
        db.close()

def scan_to_out(scan: Scan) -> ScanOut:
    return ScanOut(
        id=scan.id, project_id=scan.project_id, target_id=scan.target_id, scan_type=scan.scan_type,
        status=scan.status, profile=scan.profile, started_at=scan.started_at, finished_at=scan.finished_at,
        summary=scan.summary or "", error=scan.error or "", created_at=scan.created_at,
        findings_count=len(scan.findings) if scan.findings is not None else 0
    )

@router.post("/scan", response_model=ScanOut)
def start_network_scan(payload: ScanCreate, background: BackgroundTasks, db: Session = Depends(get_db)):
    target = db.get(Target, payload.target_id)
    if not target: raise HTTPException(404, "Target not found")
    config = dict(payload.config)
    try:
        validate_scan_request(target, "network", config, payload.authorization_confirmed)
    except ScopeError as e:
        raise HTTPException(400, str(e)) from e
    config["authorization_confirmed"] = True
    scan = Scan(project_id=target.project_id, target_id=target.id, scan_type="network", profile=payload.profile, status="queued",
                config_json=json.dumps(config))
    db.add(scan); db.commit(); db.refresh(scan)
    background.add_task(_run_scan_bg, scan.id)
    return scan_to_out(scan)
