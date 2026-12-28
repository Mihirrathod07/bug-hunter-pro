from fastapi import APIRouter, Depends, HTTPException
from fastapi.responses import FileResponse
from sqlalchemy.orm import Session
from app.core.database import get_db
from app.models.all_models import Scan, Project, Target, Finding
from app.reporting.pdf_export import generate_scan_report_pdf
from pathlib import Path

router = APIRouter()

@router.get("/scan/{scan_id}/pdf")
def download_scan_pdf(scan_id: int, db: Session = Depends(get_db)):
    scan = db.get(Scan, scan_id)
    if not scan:
        raise HTTPException(404, "Scan not found")
    project = db.get(Project, scan.project_id)
    target = db.get(Target, scan.target_id)
    findings = db.query(Finding).filter(Finding.scan_id == scan_id).order_by(Finding.cvss.desc(), Finding.id.asc()).all()
    path = generate_scan_report_pdf(scan, project, target, findings)
    return FileResponse(path, media_type="application/pdf", filename=Path(path).name)
