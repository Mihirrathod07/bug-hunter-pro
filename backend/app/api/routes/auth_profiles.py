from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session
from typing import List
from datetime import datetime

from app.core.database import get_db
from app.models.all_models import AuthProfile, Project, Target
from app.models.schemas import AuthProfileCreate, AuthProfileOut, AuthProfileUpdate, AuthVerifyRequest
from app.services.auth_profiles import profile_to_out, validate_auth_profile_payload, verify_auth_profile
from app.services.scope import ScopeError, resolve_target_address, validate_target_url

router = APIRouter()


def _get_profile(db: Session, project_id: int, profile_id: int) -> AuthProfile:
    profile = db.get(AuthProfile, profile_id)
    if not profile or profile.project_id != project_id:
        raise HTTPException(404, "Auth profile not found")
    return profile


@router.get("/{project_id}/auth-profiles", response_model=List[AuthProfileOut])
def list_auth_profiles(project_id: int, db: Session = Depends(get_db)):
    if not db.get(Project, project_id):
        raise HTTPException(404, "Project not found")
    rows = db.query(AuthProfile).filter(AuthProfile.project_id == project_id).order_by(AuthProfile.id.desc()).all()
    return [profile_to_out(p) for p in rows]


@router.post("/{project_id}/auth-profiles", response_model=AuthProfileOut)
def create_auth_profile(project_id: int, payload: AuthProfileCreate, db: Session = Depends(get_db)):
    if not db.get(Project, project_id):
        raise HTTPException(404, "Project not found")
    try:
        values = validate_auth_profile_payload(payload.model_dump())
    except ScopeError as e:
        raise HTTPException(400, str(e)) from e
    profile = AuthProfile(project_id=project_id, **values)
    db.add(profile)
    db.commit()
    db.refresh(profile)
    return profile_to_out(profile)


@router.get("/{project_id}/auth-profiles/{profile_id}", response_model=AuthProfileOut)
def get_auth_profile(project_id: int, profile_id: int, db: Session = Depends(get_db)):
    return profile_to_out(_get_profile(db, project_id, profile_id))


@router.patch("/{project_id}/auth-profiles/{profile_id}", response_model=AuthProfileOut)
def update_auth_profile(project_id: int, profile_id: int, payload: AuthProfileUpdate, db: Session = Depends(get_db)):
    profile = _get_profile(db, project_id, profile_id)
    try:
        values = validate_auth_profile_payload(payload.model_dump(exclude_unset=True), partial=True)
    except ScopeError as e:
        raise HTTPException(400, str(e)) from e
    for key, value in values.items():
        setattr(profile, key, value)
    profile.updated_at = datetime.utcnow()
    db.commit()
    db.refresh(profile)
    return profile_to_out(profile)


@router.delete("/{project_id}/auth-profiles/{profile_id}")
def delete_auth_profile(project_id: int, profile_id: int, db: Session = Depends(get_db)):
    profile = _get_profile(db, project_id, profile_id)
    db.delete(profile)
    db.commit()
    return {"deleted": True, "id": profile_id}


@router.post("/{project_id}/auth-profiles/{profile_id}/verify")
def verify_profile(project_id: int, profile_id: int, payload: AuthVerifyRequest, db: Session = Depends(get_db)):
    profile = _get_profile(db, project_id, profile_id)
    target = db.get(Target, payload.target_id)
    if not target or target.project_id != project_id:
        raise HTTPException(400, "Invalid target for project")
    try:
        base_url = validate_target_url(target.base_url, allow_private=target.allow_out_of_scope)
        _, pinned_ip = resolve_target_address(base_url, allow_private=target.allow_out_of_scope)
        return verify_auth_profile(profile, base_url, pinned_ip)
    except ScopeError as e:
        raise HTTPException(400, str(e)) from e
