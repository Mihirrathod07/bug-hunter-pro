import json
import re
from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy.orm import Session
from typing import List, Optional
from app.core.database import get_db
from app.models.all_models import Finding, PolicySnapshot, ReportItem, ScanLog
from app.models.schemas import FindingOut, FindingUpdate
from app.services.bounty_ops import REPORTABLE_CLASSIFICATIONS, evaluate_quality_gate

router = APIRouter()

ALLOWED_STATUSES = {"open", "confirmed", "false_positive", "fixed"}
_REDACT_PATTERN = re.compile(
    r"(?i)(authorization|bearer|token|secret|password|cookie)\s*[:=]\s*[^\s;,]+"
)


@router.get("/", response_model=List[FindingOut])
def list_findings(scan_id: Optional[int] = Query(default=None), severity: Optional[str] = None, status: Optional[str] = None, db: Session = Depends(get_db)):
    q = db.query(Finding)
    if scan_id is not None:
        q = q.filter(Finding.scan_id == scan_id)
    if severity:
        q = q.filter(Finding.severity == severity.lower())
    if status:
        q = q.filter(Finding.status == status.lower())
    return q.order_by(Finding.cvss.desc(), Finding.id.desc()).limit(1000).all()


@router.get("/{finding_id}", response_model=FindingOut)
def get_finding(finding_id: int, db: Session = Depends(get_db)):
    f = db.get(Finding, finding_id)
    if not f:
        raise HTTPException(404, "Finding not found")
    return f


@router.patch("/{finding_id}", response_model=FindingOut)
def update_finding_validation(finding_id: int, payload: FindingUpdate, db: Session = Depends(get_db)):
    """Record manual validation outcome for an automated candidate finding."""
    f = db.get(Finding, finding_id)
    if not f:
        raise HTTPException(404, "Finding not found")
    if payload.status is not None:
        status = payload.status.strip().lower()
        if status not in ALLOWED_STATUSES:
            raise HTTPException(400, "Status must be one of: open, confirmed, false_positive, fixed")
        f.status = status
    if payload.validation_note is not None:
        note = _REDACT_PATTERN.sub(r"\1=[REDACTED]", payload.validation_note.strip())[:2000]
        f.validation_note = note
    item = db.query(ReportItem).filter(ReportItem.finding_id == f.id).first()
    if item:
        policy = db.get(PolicySnapshot, item.policy_snapshot_id) if item.policy_snapshot_id else None
        if f.status != "confirmed" and item.classification in REPORTABLE_CLASSIFICATIONS:
            item.classification = "candidate"
        gate = evaluate_quality_gate(f, item, policy)
        item.quality_gate_pass = gate["pass"]
        item.quality_gate_issues_json = json.dumps({"blocking": gate["blocking"], "warnings": gate["warnings"]})
    db.add(ScanLog(
        scan_id=f.scan_id,
        level="info",
        message=f"Manual validation: finding #{f.id} status={f.status}",
    ))
    db.commit()
    db.refresh(f)
    return f
