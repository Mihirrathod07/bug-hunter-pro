import re
import math
import threading
import time
from collections import deque
from datetime import datetime, timedelta

from fastapi import APIRouter, Depends, HTTPException, Request, status
from sqlalchemy import func, or_
from sqlalchemy.orm import Session

from app.config import settings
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


def _login_failure():
    return HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Incorrect email or password",
        headers={"WWW-Authenticate": "Bearer"},
    )


_LOGIN_ATTEMPTS: dict[str, deque[float]] = {}
_LOGIN_ATTEMPTS_LOCK = threading.Lock()
_DUMMY_PASSWORD_HASH = hash_password("BugHunter-Pro-dummy-password-not-a-real-account")


def _enforce_login_rate_limit(client_ip: str) -> None:
    """Process-local per-IP login throttle; use shared storage for multi-worker deployments."""
    now = time.monotonic()
    window = max(1, int(settings.login_ip_window_seconds))
    limit = max(1, int(settings.login_ip_max_attempts))

    with _LOGIN_ATTEMPTS_LOCK:
        # Opportunistically remove expired buckets to keep memory bounded.
        expired_keys = [
            key for key, values in _LOGIN_ATTEMPTS.items()
            if not values or now - values[-1] >= window
        ]
        for key in expired_keys:
            _LOGIN_ATTEMPTS.pop(key, None)

        bucket = _LOGIN_ATTEMPTS.setdefault(client_ip, deque())
        while bucket and now - bucket[0] >= window:
            bucket.popleft()

        if len(bucket) >= limit:
            retry_after = max(1, math.ceil(window - (now - bucket[0])))
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail="Too many login attempts. Please try again later.",
                headers={"Retry-After": str(retry_after)},
            )

        bucket.append(now)

@router.post("/login", response_model=TokenOut)
def login(
    payload: UserLogin,
    request: Request,
    db: Session = Depends(get_db),
):
    client_ip = request.client.host if request.client else "unknown"
    _enforce_login_rate_limit(client_ip)

    email = payload.email.strip().lower()
    user = db.query(User).filter(func.lower(User.email) == email).first()
    now = datetime.utcnow()

    # Perform equivalent password-hash work for unknown, inactive and locked accounts.
    if user is None:
        verify_password(payload.password, _DUMMY_PASSWORD_HASH)
        raise _login_failure()

    password_valid = verify_password(payload.password, user.password_hash)
    account_locked = user.locked_until is not None and user.locked_until > now
    if user.status != "active" or account_locked or not password_valid:
        if user.status == "active" and not account_locked and not password_valid:
            user.failed_login_attempts = int(user.failed_login_attempts or 0) + 1
            max_attempts = max(1, int(settings.login_max_failed_attempts))
            if user.failed_login_attempts >= max_attempts:
                lockout_minutes = max(1, min(1440, int(settings.login_lockout_minutes)))
                user.locked_until = now + timedelta(minutes=lockout_minutes)
            try:
                db.commit()
            except Exception:
                db.rollback()
        raise _login_failure()

    # Successful authentication clears any expired lockout and failed attempts.
    user.failed_login_attempts = 0
    user.locked_until = None
    user.last_login_at = now
    try:
        db.commit()
        db.refresh(user)
        token, expires_in = create_access_token(user)
    except RuntimeError as exc:
        db.rollback()
        raise HTTPException(status_code=503, detail=str(exc)) from exc

    return TokenOut(access_token=token, expires_in=expires_in, user=user)