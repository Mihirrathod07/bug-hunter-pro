import re
from datetime import datetime

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy import func, or_
from sqlalchemy.orm import Session

from app.core.database import get_db
from app.core.security import create_access_token, hash_password, verify_password
from app.models.all_models import User
from app.models.schemas import UserLogin, UserPublic, UserRegister, TokenOut

router = APIRouter()
_EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")


@router.post("/register", response_model=UserPublic, status_code=status.HTTP_201_CREATED)
def register(payload: UserRegister, db: Session = Depends(get_db)):
    email = payload.email.strip().lower()
    username = payload.username.strip()
    full_name = payload.full_name.strip() or username

    if not _EMAIL_RE.fullmatch(email):
        raise HTTPException(status_code=422, detail="A valid email address is required")

    existing = db.query(User).filter(
        or_(
            func.lower(User.email) == email,
            func.lower(User.username) == username.lower(),
        )
    ).first()
    if existing:
        raise HTTPException(status_code=409, detail="Email or username is already registered")

    user = User(
        email=email,
        username=username,
        full_name=full_name,
        global_role="user",
        status="active",
        password_hash=hash_password(payload.password),
        mfa_enabled=False,
        email_verified=False,
        failed_login_attempts=0,
    )
    db.add(user)
    try:
        db.commit()
    except Exception:
        db.rollback()
        raise HTTPException(status_code=409, detail="Email or username is already registered")
    db.refresh(user)
    return user


@router.post("/login", response_model=TokenOut)
def login(payload: UserLogin, db: Session = Depends(get_db)):
    email = payload.email.strip().lower()
    user = db.query(User).filter(func.lower(User.email) == email).first()

    if (
        user is None
        or user.status != "active"
        or (user.locked_until is not None and user.locked_until > datetime.utcnow())
        or not verify_password(payload.password, user.password_hash)
    ):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Incorrect email or password",
            headers={"WWW-Authenticate": "Bearer"},
        )

    user.failed_login_attempts = 0
    user.last_login_at = datetime.utcnow()
    try:
        db.commit()
        db.refresh(user)
        token, expires_in = create_access_token(user)
    except RuntimeError as exc:
        db.rollback()
        raise HTTPException(status_code=503, detail=str(exc)) from exc

    return TokenOut(access_token=token, expires_in=expires_in, user=user)
