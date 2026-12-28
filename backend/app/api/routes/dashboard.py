from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session
from sqlalchemy import func
from app.core.database import get_db
from app.models.all_models import Project, Scan, Finding, Target

router = APIRouter()

@router.get("/stats")
def stats(db: Session = Depends(get_db)):
    total_projects = db.query(func.count(Project.id)).scalar() or 0
    total_targets = db.query(func.count(Target.id)).scalar() or 0
    total_scans = db.query(func.count(Scan.id)).scalar() or 0
    total_findings = db.query(func.count(Finding.id)).scalar() or 0
    by_severity = {}
    rows = db.query(Finding.severity, func.count(Finding.id)).group_by(Finding.severity).all()
    for sev, cnt in rows:
        by_severity[sev] = cnt
    by_status = {}
    rows = db.query(Scan.status, func.count(Scan.id)).group_by(Scan.status).all()
    for st, cnt in rows:
        by_status[st] = cnt
    recent_scans = db.query(Scan).order_by(Scan.id.desc()).limit(8).all()
    recent_findings = db.query(Finding).order_by(Finding.id.desc()).limit(10).all()
    return {
        "total_projects": total_projects,
        "total_targets": total_targets,
        "total_scans": total_scans,
        "total_findings": total_findings,
        "by_severity": by_severity,
        "by_status": by_status,
        "recent_scans": [
            {"id": s.id, "project_id": s.project_id, "target_id": s.target_id, "scan_type": s.scan_type, "status": s.status, "progress": s.progress or 0, "created_at": s.created_at.isoformat(), "summary": s.summary}
            for s in recent_scans
        ],
        "recent_findings": [
            {"id": f.id, "scan_id": f.scan_id, "title": f.title, "severity": f.severity, "category": f.category, "affected_url": f.affected_url, "created_at": f.created_at.isoformat()}
            for f in recent_findings
        ],
    }
