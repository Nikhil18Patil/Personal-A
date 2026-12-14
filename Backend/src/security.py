from datetime import timedelta

import jwt
from cryptography.fernet import Fernet
from fastapi import Depends, HTTPException, Request, status
from sqlalchemy.orm import Session

from .config import get_settings
from .db import User, get_db, utcnow

settings = get_settings()
_fernet = Fernet(settings.token_encryption_key.encode())

COOKIE_NAME = "access_token"


# ---------- Google token encryption (at rest) ----------
def encrypt(value: str | None) -> str | None:
    return _fernet.encrypt(value.encode()).decode() if value else None


def decrypt(value: str | None) -> str | None:
    return _fernet.decrypt(value.encode()).decode() if value else None


# ---------- Our own JWT ----------
def create_jwt(payload: dict, expires_minutes: int | None = None) -> str:
    exp = utcnow() + timedelta(minutes=expires_minutes or settings.jwt_expire_minutes)
    return jwt.encode({**payload, "exp": exp}, settings.jwt_secret, algorithm=settings.jwt_algorithm)


def decode_jwt(token: str) -> dict:
    return jwt.decode(token, settings.jwt_secret, algorithms=[settings.jwt_algorithm])


def create_access_token(user: User) -> str:
    return create_jwt({"sub": str(user.id), "type": "access"})


# ---------- Auth dependency ----------
def get_current_user(request: Request, db: Session = Depends(get_db)) -> User:
    """Accepts our JWT from the HttpOnly cookie or an `Authorization: Bearer` header."""
    token = request.cookies.get(COOKIE_NAME)
    auth = request.headers.get("Authorization", "")
    if not token and auth.lower().startswith("bearer "):
        token = auth[7:]
    if not token:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Not authenticated")

    try:
        data = decode_jwt(token)
        if data.get("type") != "access":
            raise jwt.InvalidTokenError("wrong token type")
        user = db.get(User, int(data["sub"]))
    except (jwt.PyJWTError, KeyError, ValueError):
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Invalid or expired token")

    if not user:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "User not found")
    return user