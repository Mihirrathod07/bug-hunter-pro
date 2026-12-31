from datetime import datetime, timedelta, timezone
from app.core.time import utcnow_naive
import secrets

import jwt
from pwdlib import PasswordHash
from fastapi import Depends, HTTPException, status
from fastapi.security import OAuth2PasswordBearer
from sqlalchemy.orm import Session

from app.config import settings
from app.core.database import get_db
from app.models.all_models import AuthSession, User

_password_hash = PasswordHash.recommended()
oauth2_scheme = OAuth2PasswordBearer(tokenUrl=f"{settings.api_prefix}/auth/login")
JWT_ALGORITHM = "HS256"
JWT_REQUIRED_CLAIMS = ["sub", "iat", "exp", "jti", "type", "role"]


def hash_password(password: str) -> str:
    return _password_hash.hash(password)


def verify_password(password: str, password_hash: str) -> bool:
    try:
        return _password_hash.verify(password, password_hash)
    except Exception:
        return False


def _validated_jwt_secret() -> str:
    secret = str(settings.jwt_secret_key or "")
    if len(secret.encode("utf-8")) < 32:
        raise RuntimeError(
            "JWT_SECRET_KEY must contain at least 32 UTF-8 bytes. "
            "Set a randomly generated secret in backend/.env."
        )
    return secret


def create_access_token(user: User, jti: str | None = None) -> tuple[str, int]:
    secret = _validated_jwt_secret()
    expires = int(settings.jwt_access_token_minutes) * 60
    if expires < 60 or expires > 86400:
        raise RuntimeError("JWT_ACCESS_TOKEN_MINUTES must be between 1 and 1440.")

    token_jti = jti or secrets.token_urlsafe(24)
    if not isinstance(token_jti, str) or not token_jti or len(token_jti) > 64:
        raise RuntimeError("Invalid JWT session identifier.")

    now = datetime.now(timezone.utc)
    payload = {
        "sub": str(user.id),
        "role": str(user.global_role),
        "iat": now,
        "exp": now + timedelta(seconds=expires),
        "jti": token_jti,
        "type": "access",
    }
    return jwt.encode(payload, secret, algorithm=JWT_ALGORITHM), expires


def decode_access_token(token: str) -> dict:
    return jwt.decode(
        token,
        _validated_jwt_secret(),
        algorithms=[JWT_ALGORITHM],
        options={"require": JWT_REQUIRED_CLAIMS},
    )


def get_current_user(
    token: str = Depends(oauth2_scheme),
    db: Session = Depends(get_db),
) -> User:
    unauthorized = HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Invalid or expired access token",
        headers={"WWW-Authenticate": "Bearer"},
    )

    try:
        payload = decode_access_token(token)
        if payload.get("type") != "access":
            raise unauthorized

        raw_user_id = payload.get("sub")
        if not isinstance(raw_user_id, str) or not raw_user_id.isdigit():
            raise unauthorized

        user_id = int(raw_user_id)
        if user_id <= 0:
            raise unauthorized

        if not isinstance(payload.get("role"), str) or not payload["role"]:
            raise unauthorized

        jti = payload.get("jti")
        if not isinstance(jti, str) or not jti:
            raise unauthorized

    except RuntimeError:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Authentication service is not configured",
        )
    except (jwt.PyJWTError, TypeError, ValueError):
        raise unauthorized

    user = db.get(User, user_id)
    if user is None or user.status != "active":
        raise unauthorized

    session = (
        db.query(AuthSession)
        .filter(
            AuthSession.user_id == user_id,
            AuthSession.jti == jti,
            AuthSession.revoked.is_(False),
            AuthSession.expires_at > utcnow_naive(),
        )
        .first()
    )
    if session is None:
        raise unauthorized

    # Always use the current DB role for authorization.
    return user
