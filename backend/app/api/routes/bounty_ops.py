"""Phase 6: Bounty-ops policy snapshots, classification pipeline, quality gate,
bounded retests, and redacted report packs."""
import json
from typing import List, Optional
from fastapi import APIRouter, Depends, HTTPException, Query
from fastapi.responses import FileResponse
from pathlib import Path
from sqlalchemy.orm import Session

from app.core.database import get_db
from app.models.all_models import Finding, PolicySnapshot, Project, ReportItem, RetestRun, Scan, ScanLog, Target
from app.models.schemas import (
    FindingOut,
    PolicyCheckRequest,
    PolicySnapshotCreate,
    PolicySnapshotOut,
    ReportItemOut,
    ReportItemUpdate,
    RetestRequest,
    RetestRunOut,
)
from app.reporting.pdf_export import generate_report_pack_pdf
from app.services.bounty_ops import (
    CLASSIFICATIONS,
    REPORTABLE_CLASSIFICATIONS,
    check_policy_for_url,
    enforce_scan_policy,
    evaluate_quality_gate,
    policy_to_out,
    redact_secrets,
    report_item_to_out,
    validate_policy_payload,
)
from app.services.retest import run_safe_retest
from app.services.scope import ScopeError

router = APIRouter()


def _project(db: Session, project_id: int) -> Project:
    project = db.get(Project, project_id)
    if not project:
        raise HTTPException(404, "Project not found")
    return project


def _finding(db: Session, finding_id: int) -> Finding:
    finding = db.get(Finding, finding_id)
    if not finding:
        raise HTTPException(404, "Finding not found")
    return finding


def _policy(db: Session, policy_id: int) -> PolicySnapshot:
    policy = db.get(PolicySnapshot, policy_id)
    if not policy:
        raise HTTPException(404, "Policy snapshot not found")
    return policy


def _item_policy(db: Session, item: Optional[ReportItem], project_id: int) -> Optional[PolicySnapshot]:
    if item and item.policy_snapshot_id:
        p = db.get(PolicySnapshot, item.policy_snapshot_id)
        if p and p.project_id == project_id:
            return p
    return None


def _log(db: Session, scan_id: int, message: str):
    db.add(ScanLog(scan_id=scan_id, level="info", message=message[:1000]))


@router.get("/policies", response_model=List[PolicySnapshotOut])
def list_policies(project_id: Optional[int] = Query(default=None), db: Session = Depends(get_db)):
    q = db.query(PolicySnapshot)
    if project_id is not None:
        _project(db, project_id)
        q = q.filter(PolicySnapshot.project_id == project_id)
    return q.order_by(PolicySnapshot.name.asc(), PolicySnapshot.version.desc()).all()


@router.post("/policies", response_model=PolicySnapshotOut)
def create_policy(payload: PolicySnapshotCreate, db: Session = Depends(get_db)):
    _project(db, payload.project_id)
    try:
        fields = validate_policy_payload(payload.model_dump())
    except ScopeError as exc:
        raise HTTPException(400, str(exc)) from exc
    version = fields.get("version")
    if version is None:
        existing_versions = [
            p.version for p in db.query(PolicySnapshot).filter(
                PolicySnapshot.project_id == payload.project_id,
                PolicySnapshot.name == fields["name"],
            ).all()
        ]
        version = max(existing_versions, default=0) + 1
    else:
        duplicate = db.query(PolicySnapshot).filter(
            PolicySnapshot.project_id == payload.project_id,
            PolicySnapshot.name == fields["name"],
            PolicySnapshot.version == version,
        ).first()
        if duplicate:
            raise HTTPException(400, f"Policy '{fields['name']}' v{version} already exists; snapshots are immutable")
    fields["version"] = version
    snapshot = PolicySnapshot(project_id=payload.project_id, **fields)
    db.add(snapshot)
    db.commit()
    db.refresh(snapshot)
    return policy_to_out(snapshot)


@router.get("/policies/{policy_id}", response_model=PolicySnapshotOut)
def get_policy(policy_id: int, db: Session = Depends(get_db)):
    return policy_to_out(_policy(db, policy_id))


@router.post("/policies/{policy_id}/check")
def check_policy_url(policy_id: int, payload: PolicyCheckRequest, db: Session = Depends(get_db)):
    policy = _policy(db, policy_id)
    return {"policy": f"{policy.name} v{policy.version}", **check_policy_for_url(policy, payload.url)}


@router.get("/projects/{project_id}/pipeline")
def project_pipeline(project_id: int, db: Session = Depends(get_db)):
    _project(db, project_id)
    items = db.query(ReportItem).filter(ReportItem.project_id == project_id).all()
    findings = {
        f.id: f for f in db.query(Finding).join(Scan, Finding.scan_id == Scan.id)
        .filter(Scan.project_id == project_id).all()
    }
    items = [i for i in items if i.finding_id in findings]
    classifications = {name: 0 for name in sorted(CLASSIFICATIONS)}
    for item in items:
        classifications[item.classification] = classifications.get(item.classification, 0) + 1
    policies = db.query(PolicySnapshot).filter(PolicySnapshot.project_id == project_id).all()
    rows = []
    for item in sorted(items, key=lambda x: x.updated_at or x.created_at, reverse=True)[:100]:
        f = findings[item.finding_id]
        rows.append({
            "item": report_item_to_out(item, f),
            "finding": {
                "id": f.id, "scan_id": f.scan_id, "title": f.title, "severity": f.severity,
                "status": f.status, "affected_url": f.affected_url, "confidence": f.confidence,
            },
        })
    return {
        "project_id": project_id,
        "classifications": classifications,
        "total_report_items": len(items),
        "quality_gate_passed": sum(1 for i in items if i.quality_gate_pass),
        "reportable_items": sum(1 for i in items if i.classification in REPORTABLE_CLASSIFICATIONS),
        "retests": {
            "still_present": sum(1 for i in items if i.retest_status == "still_present"),
            "mitigated": sum(1 for i in items if i.retest_status == "mitigated"),
            "inconclusive": sum(1 for i in items if i.retest_status == "inconclusive"),
        },
        "policies": [policy_to_out(p) for p in policies],
        "items": rows,
    }


@router.get("/findings/{finding_id}/report")
def get_finding_report_state(finding_id: int, db: Session = Depends(get_db)):
    finding = _finding(db, finding_id)
    scan = db.get(Scan, finding.scan_id)
    item = db.query(ReportItem).filter(ReportItem.finding_id == finding_id).first()
    policy = _item_policy(db, item, scan.project_id) if scan else None
    gate = evaluate_quality_gate(finding, item, policy)
    policies = db.query(PolicySnapshot).filter(PolicySnapshot.project_id == scan.project_id).all() if scan else []
    return {
        "finding": FindingOut.model_validate(finding),
        "item": report_item_to_out(item, finding),
        "quality_gate": gate,
        "policy_options": [policy_to_out(p) for p in policies],
        "retests": [RetestRunOut.model_validate(r) for r in db.query(RetestRun)
                    .filter(RetestRun.finding_id == finding_id).order_by(RetestRun.id.desc()).limit(10).all()],
    }


@router.put("/findings/{finding_id}/report")
def save_finding_report_state(finding_id: int, payload: ReportItemUpdate, db: Session = Depends(get_db)):
    finding = _finding(db, finding_id)
    scan = db.get(Scan, finding.scan_id)
    if not scan:
        raise HTTPException(404, "Scan not found for finding")

    item = db.query(ReportItem).filter(ReportItem.finding_id == finding_id).first()
    if not item:
        item = ReportItem(finding_id=finding_id, project_id=scan.project_id)
        db.add(item)
    classification = payload.classification if payload.classification is not None else item.classification
    if classification not in CLASSIFICATIONS:
        raise HTTPException(400, "Classification must be one of: " + ", ".join(sorted(CLASSIFICATIONS)))
    item.classification = classification

    redactions_applied = []
    for field in ("report_title", "report_summary", "bounty_reference", "submission_notes"):
        value = getattr(payload, field)
        if value is None:
            continue
        clean, types = redact_secrets(value)
        if types:
            redactions_applied.extend(types)
        setattr(item, field, clean[:300] if field in ("report_title", "bounty_reference") else clean[:4000])

    if payload.policy_snapshot_id is not None:
        policy = db.get(PolicySnapshot, payload.policy_snapshot_id) if payload.policy_snapshot_id > 0 else None
        if policy and policy.project_id != scan.project_id:
            raise HTTPException(400, "Policy snapshot must belong to the same project as the finding")
        item.policy_snapshot_id = policy.id if policy else None

    if not item.report_title:
        item.report_title = finding.title[:300]
    policy = _item_policy(db, item, scan.project_id)
    gate = evaluate_quality_gate(finding, item, policy)
    item.quality_gate_pass = gate["pass"]
    item.quality_gate_issues_json = json.dumps({"blocking": gate["blocking"], "warnings": gate["warnings"]})
    if classification in REPORTABLE_CLASSIFICATIONS and not gate["pass"]:
        raise HTTPException(
            400,
            "Report quality gate not satisfied: " + "; ".join(gate["blocking"]),
        )
    db.commit()
    db.refresh(item)
    _log(db, scan.id, f"Bounty-ops: finding #{finding.id} classification={item.classification} gate={'PASS' if gate['pass'] else 'BLOCKED'}")
    db.commit()
    return {"item": report_item_to_out(item, finding), "quality_gate": gate,
            "redactions_applied": sorted(set(redactions_applied))}


@router.post("/findings/{finding_id}/redact-evidence")
def redact_finding_evidence(finding_id: int, db: Session = Depends(get_db)):
    """Explicitly redact raw secrets from stored finding evidence fields."""
    finding = _finding(db, finding_id)
    found = []
    for field in ("evidence", "request_evidence", "response_evidence", "reproduction", "validation_note"):
        clean, types = redact_secrets(getattr(finding, field, "") or "")
        if types:
            found.extend(types)
            setattr(finding, field, clean)
    item = db.query(ReportItem).filter(ReportItem.finding_id == finding_id).first()
    if item:
        scan = db.get(Scan, finding.scan_id)
        policy = _item_policy(db, item, scan.project_id) if scan else None
        gate = evaluate_quality_gate(finding, item, policy)
        item.quality_gate_pass = gate["pass"]
        item.quality_gate_issues_json = json.dumps({"blocking": gate["blocking"], "warnings": gate["warnings"]})
    db.commit()
    _log(db, finding.scan_id, f"Bounty-ops: redacted evidence for finding #{finding.id} ({', '.join(sorted(set(found))) or 'none'})")
    db.commit()
    return {"finding_id": finding_id, "redactions_applied": sorted(set(found))}


@router.post("/findings/{finding_id}/retest", response_model=RetestRunOut)
def retest_finding(finding_id: int, payload: RetestRequest, db: Session = Depends(get_db)):
    finding = _finding(db, finding_id)
    scan = db.get(Scan, finding.scan_id)
    if not scan:
        raise HTTPException(404, "Scan not found")
    target = db.get(Target, scan.target_id)
    if not target:
        raise HTTPException(404, "Target not found")
    item = db.query(ReportItem).filter(ReportItem.finding_id == finding_id).first()
    policy_id = payload.policy_snapshot_id if payload.policy_snapshot_id is not None else (item.policy_snapshot_id if item else None)
    policy = None
    if policy_id:
        policy = db.get(PolicySnapshot, policy_id)
        if not policy or policy.project_id != scan.project_id:
            raise HTTPException(400, "Policy snapshot must belong to the same project as the finding")
    try:
        outcome = run_safe_retest(db, finding, target, policy=policy, note=payload.note)
    except ScopeError as exc:
        raise HTTPException(400, str(exc)) from exc

    run = RetestRun(finding_id=finding_id, policy_snapshot_id=policy.id if policy else None, **outcome)
    db.add(run)
    if not item:
        item = ReportItem(finding_id=finding_id, project_id=scan.project_id)
        db.add(item)
    item.retest_status = outcome["status"]
    item.retest_note = outcome["note"][:2000]
    gate = evaluate_quality_gate(finding, item, policy)
    item.quality_gate_pass = gate["pass"]
    item.quality_gate_issues_json = json.dumps({"blocking": gate["blocking"], "warnings": gate["warnings"]})
    db.flush()
    _log(db, scan.id, f"Bounty-ops: bounded GET retest for finding #{finding.id} -> {outcome['status']}")
    db.commit()
    db.refresh(run)
    return run


@router.get("/findings/{finding_id}/retests", response_model=List[RetestRunOut])
def list_retests(finding_id: int, db: Session = Depends(get_db)):
    _finding(db, finding_id)
    return db.query(RetestRun).filter(RetestRun.finding_id == finding_id).order_by(RetestRun.id.desc()).all()


def _report_pack_data(db: Session, project_id: int):
    project = _project(db, project_id)
    items = db.query(ReportItem).filter(ReportItem.project_id == project_id).all()
    ready = []
    for item in items:
        finding = db.get(Finding, item.finding_id)
        if not finding:
            continue
        if item.classification in REPORTABLE_CLASSIFICATIONS or (item.classification == "validated" and item.quality_gate_pass):
            ready.append((finding, item))
    ready.sort(key=lambda pair: pair[0].cvss, reverse=True)
    policy = None
    if ready and ready[0][1].policy_snapshot_id:
        policy = db.get(PolicySnapshot, ready[0][1].policy_snapshot_id)
    if policy is None:
        policy = db.query(PolicySnapshot).filter(PolicySnapshot.project_id == project_id).order_by(
            PolicySnapshot.created_at.desc()
        ).first()
    retests = {
        f.id: db.query(RetestRun).filter(RetestRun.finding_id == f.id).order_by(RetestRun.id.asc()).all()
        for f, _ in ready
    }
    return project, policy, ready, retests


@router.get("/projects/{project_id}/report-pack")
def preview_report_pack(project_id: int, db: Session = Depends(get_db)):
    project, policy, ready, retests = _report_pack_data(db, project_id)
    return {
        "project_id": project_id,
        "policy": policy_to_out(policy) if policy else None,
        "item_count": len(ready),
        "items": [
            {"finding": FindingOut.model_validate(f), "item": report_item_to_out(i, f),
             "retests": [RetestRunOut.model_validate(r) for r in retests.get(f.id, [])]}
            for f, i in ready
        ],
    }


@router.get("/projects/{project_id}/report-pack/pdf")
def download_report_pack_pdf(project_id: int, db: Session = Depends(get_db)):
    project, policy, ready, retests = _report_pack_data(db, project_id)
    path = generate_report_pack_pdf(project, policy, ready,
                                    {f.id: f for f, _ in ready}, retests)
    return FileResponse(path, media_type="application/pdf", filename=Path(path).name)


# Re-exported for scan launch enforcement (projects.py, scan_runner.py)
__all__ = ["router", "enforce_scan_policy"]
