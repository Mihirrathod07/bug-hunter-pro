import re
import math
import threading
import time
import secrets
import hashlib
import uuid
from collections import deque
from datetime import datetime, timedelta

import jwt
from fastapi import APIRouter, Depends, HTTPException, Request, status
from sqlalchemy import func, or_
from sqlalchemy.orm import Session

from app.config import settings
from app.core.database import get_db
from app.core.security import (
    create_access_token,
    decode_access_token,
    hash_password,
    verify_password,
    get_current_user,
    oauth2_scheme,
)
from app.models.all_models import AuthSession, RefreshToken, User
from app.models.schemas import (
    UserLogin,
    UserPublic,
    UserRegister,
    TokenOut,
    RefreshTokenIn,
)
from app.core.time import utcnow_naive

router = APIRouter()
_EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")


def _refresh_lifetime() -> int:
    days = int(settings.jwt_refresh_token_days)
    if days < 1 or days > 365:
        raise RuntimeError("JWT_REFRESH_TOKEN_DAYS must be between 1 and 365.")
    return days * 86400


def _refresh_hash(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def _new_refresh_token() -> str:
    return secrets.token_urlsafe(48)


def _login_failure():
    return HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Incorrect email or password",
        headers={"WWW-Authenticate": "Bearer"},
    )


def _invalid_refresh():
    return HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Invalid or expired refresh token",
    )


def _token_response(user, access, refresh, access_expiry, refresh_expiry):
    return TokenOut(
        access_token=access,
        refresh_token=refresh,
        expires_in=access_expiry,
        refresh_expires_in=refresh_expiry,
        user=user,
    )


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


_LOGIN_ATTEMPTS: dict[str, deque[float]] = {}
_LOGIN_ATTEMPTS_LOCK = threading.Lock()
_DUMMY_PASSWORD_HASH = hash_password("BugHunter-Pro-dummy-password-not-a-real-account")


def _enforce_login_rate_limit(client_ip: str) -> None:
    now = time.monotonic()
    window = max(1, int(settings.login_ip_window_seconds))
    limit = max(1, int(settings.login_ip_max_attempts))

    with _LOGIN_ATTEMPTS_LOCK:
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
def login(payload: UserLogin, request: Request, db: Session = Depends(get_db)):
    client_ip = request.client.host if request.client else "unknown"
    _enforce_login_rate_limit(client_ip)

    user = db.query(User).filter(
        func.lower(User.email) == payload.email.strip().lower()
    ).first()
    now = utcnow_naive()

    if user is None:
        verify_password(payload.password, _DUMMY_PASSWORD_HASH)
        raise _login_failure()

    password_valid = verify_password(payload.password, user.password_hash)
    locked = user.locked_until is not None and user.locked_until > now

    if user.status != "active" or locked or not password_valid:
        if user.status == "active" and not locked and not password_valid:
            user.failed_login_attempts = int(user.failed_login_attempts or 0) + 1
            maximum = max(1, int(settings.login_max_failed_attempts))
            if user.failed_login_attempts >= maximum:
                minutes = max(1, min(1440, int(settings.login_lockout_minutes)))
                user.locked_until = now + timedelta(minutes=minutes)
            try:
                db.commit()
            except Exception:
                db.rollback()
        raise _login_failure()

    try:
        refresh_lifetime = _refresh_lifetime()
        refresh_token = _new_refresh_token()
        refresh_hash = _refresh_hash(refresh_token)
        family_id = secrets.token_urlsafe(32)
        jti = secrets.token_urlsafe(24)

        access_token, access_expiry = create_access_token(user, jti=jti)

        user.failed_login_attempts = 0
        user.locked_until = None
        user.last_login_at = now

        session = AuthSession(
            id=str(uuid.uuid4()),
            user_id=user.id,
            jti=jti,
            refresh_token_hash=refresh_hash,
            ip=(client_ip or "unknown")[:64],
            user_agent=(request.headers.get("user-agent") or "unknown")[:512],
            expires_at=now + timedelta(seconds=refresh_lifetime),
            revoked=False,
            created_at=now,
        )
        refresh_row = RefreshToken(
            user_id=user.id,
            token_hash=refresh_hash,
            family_id=family_id,
            expires_at=now + timedelta(seconds=refresh_lifetime),
            revoked=False,
            created_at=now,
        )

        db.add(session)
        db.add(refresh_row)
        db.commit()
        db.refresh(user)

        return _token_response(
            user, access_token, refresh_token, access_expiry, refresh_lifetime
        )
    except RuntimeError as exc:
        db.rollback()
        raise HTTPException(status_code=503, detail=str(exc)) from exc
    except Exception:
        db.rollback()
        raise


@router.post("/refresh", response_model=TokenOut)
def refresh_access_token(
    payload: RefreshTokenIn,
    db: Session = Depends(get_db),
):
    now = utcnow_naive()
    supplied_hash = _refresh_hash(payload.refresh_token)

    row = db.query(RefreshToken).filter(
        RefreshToken.token_hash == supplied_hash
    ).first()

    if row is None:
        raise _invalid_refresh()

    if row.revoked:
        # A revoked token presented again indicates possible token theft.
        family_hashes = [
            item[0] for item in db.query(RefreshToken.token_hash).filter(
                RefreshToken.family_id == row.family_id
            ).all()
        ]

        if family_hashes:
            db.query(AuthSession).filter(
                AuthSession.user_id == row.user_id,
                AuthSession.refresh_token_hash.in_(family_hashes),
                AuthSession.revoked.is_(False),
            ).update(
                {AuthSession.revoked: True},
                synchronize_session=False,
            )

        db.query(RefreshToken).filter(
            RefreshToken.family_id == row.family_id,
            RefreshToken.revoked.is_(False),
        ).update(
            {RefreshToken.revoked: True},
            synchronize_session=False,
        )
        db.commit()
        raise _invalid_refresh()

    if row.expires_at <= now:
        row.revoked = True

        # Expired refresh credentials must not leave an active session behind.
        db.query(AuthSession).filter(
            AuthSession.user_id == row.user_id,
            AuthSession.refresh_token_hash == supplied_hash,
            AuthSession.revoked.is_(False),
        ).update(
            {AuthSession.revoked: True},
            synchronize_session=False,
        )

        db.commit()
        raise _invalid_refresh()

    user = db.get(User, row.user_id)
    if user is None or user.status != "active":
        row.revoked = True

        # Inactive or deleted users must not retain an active session.
        db.query(AuthSession).filter(
            AuthSession.user_id == row.user_id,
            AuthSession.refresh_token_hash == supplied_hash,
            AuthSession.revoked.is_(False),
        ).update(
            {AuthSession.revoked: True},
            synchronize_session=False,
        )

        db.commit()
        raise _invalid_refresh()

    session = db.query(AuthSession).filter(
        AuthSession.user_id == row.user_id,
        AuthSession.refresh_token_hash == supplied_hash,
        AuthSession.revoked.is_(False),
        AuthSession.expires_at > now,
    ).first()

    if session is None:
        # Revoke both sides of an orphaned refresh credential.
        row.revoked = True
        db.query(AuthSession).filter(
            AuthSession.user_id == row.user_id,
            AuthSession.refresh_token_hash == supplied_hash,
            AuthSession.revoked.is_(False),
        ).update(
            {AuthSession.revoked: True},
            synchronize_session=False,
        )
        db.commit()
        raise _invalid_refresh()

    try:
        refresh_lifetime = _refresh_lifetime()
        new_refresh = _new_refresh_token()
        new_hash = _refresh_hash(new_refresh)
        new_jti = secrets.token_urlsafe(24)
        access_token, access_expiry = create_access_token(user, jti=new_jti)
        new_expiry = now + timedelta(seconds=refresh_lifetime)

        # Only one concurrent request can rotate the same token.
        changed = db.query(RefreshToken).filter(
            RefreshToken.id == row.id,
            RefreshToken.revoked.is_(False),
            RefreshToken.expires_at > now,
        ).update(
            {RefreshToken.revoked: True},
            synchronize_session=False,
        )

        if changed != 1:
            db.rollback()
            raise _invalid_refresh()

        db.add(RefreshToken(
            user_id=user.id,
            token_hash=new_hash,
            family_id=row.family_id,
            expires_at=new_expiry,
            revoked=False,
            created_at=now,
        ))

        session.jti = new_jti
        session.refresh_token_hash = new_hash
        session.expires_at = new_expiry

        db.commit()
        db.refresh(user)

        return _token_response(
            user, access_token, new_refresh, access_expiry, refresh_lifetime
        )
    except RuntimeError as exc:
        db.rollback()
        raise HTTPException(status_code=503, detail=str(exc)) from exc


@router.post("/logout")
def logout(
    token: str = Depends(oauth2_scheme),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    try:
        claims = decode_access_token(token)
    except (jwt.PyJWTError, RuntimeError, TypeError, ValueError):
        raise HTTPException(status_code=401, detail="Invalid access token")

    session = db.query(AuthSession).filter(
        AuthSession.user_id == current_user.id,
        AuthSession.jti == claims.get("jti"),
        AuthSession.revoked.is_(False),
    ).first()

    if session is None:
        raise HTTPException(status_code=401, detail="Session is no longer active")

    session.revoked = True
    db.query(RefreshToken).filter(
        RefreshToken.user_id == current_user.id,
        RefreshToken.token_hash == session.refresh_token_hash,
        RefreshToken.revoked.is_(False),
    ).update(
        {RefreshToken.revoked: True},
        synchronize_session=False,
    )

    db.commit()
    return {"detail": "Logged out successfully"}
