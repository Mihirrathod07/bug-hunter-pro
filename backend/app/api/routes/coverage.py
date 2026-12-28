from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session
from app.core.database import get_db
from app.models.all_models import Scan, Finding, ScanLog
from app.services.coverage_matrix import CAPABILITY_MATRIX, build_scan_coverage

router = APIRouter()


@router.get("/matrix")
def capability_matrix():
    return {"capability_matrix": CAPABILITY_MATRIX}


@router.get("/scan/{scan_id}")
def scan_coverage(scan_id: int, db: Session = Depends(get_db)):
    scan = db.get(Scan, scan_id)
    if not scan:
        raise HTTPException(404, "Scan not found")
    logs = db.query(ScanLog).filter(ScanLog.scan_id == scan_id).order_by(ScanLog.id.asc()).all()
    findings = db.query(Finding).filter(Finding.scan_id == scan_id).all()
    return build_scan_coverage(
        {"id": scan.id, "scan_type": scan.scan_type, "status": scan.status, "progress": scan.progress},
        [{"message": l.message} for l in logs],
        [{"id": f.id, "title": f.title, "severity": f.severity, "status": f.status, "category": f.category} for f in findings],
    )
