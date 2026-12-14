from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from urllib.parse import urlencode

import httpx
from sqlalchemy import select
from sqlalchemy.orm import Session

from . import plugins
from .config import get_settings
from .db import GoogleToken, User, utcnow
from .security import decrypt, encrypt

settings = get_settings()

AUTH_URL = "https://accounts.google.com/o/oauth2/v2/auth"
TOKEN_URL = "https://oauth2.googleapis.com/token"
USERINFO_URL = "https://openidconnect.googleapis.com/v1/userinfo"


def _aware(dt: datetime | None) -> datetime | None:
    """SQLite hands back naive datetimes even for timezone-aware columns. Everything here is UTC."""
    if dt is not None and dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt


class ReauthRequired(Exception):
    """The user must go through Connect again (Google no longer honours our refresh token)."""


@dataclass
class GoogleAccess:
    token: str
    expires_at: datetime | None
    scopes: str


def build_auth_url(state: str, scopes: str | None = None, login_hint: str | None = None) -> str:
    params = {
        "client_id": settings.google_client_id,
        "redirect_uri": settings.google_redirect_uri,
        "response_type": "code",
        "scope": scopes or settings.google_scopes,
        "state": state,
        "access_type": "offline",          # refresh token, needed for MCP later
        "prompt": "consent",               # always show consent, so new scopes and a refresh token come back
        "include_granted_scopes": "true",  # incremental auth: the new token also carries earlier grants
    }
    if login_hint:
        params["login_hint"] = login_hint  # pre-selects the account the user signed in with
    return f"{AUTH_URL}?{urlencode(params)}"


async def exchange_code(code: str) -> dict:
    async with httpx.AsyncClient(timeout=15) as client:
        r = await client.post(
            TOKEN_URL,
            data={
                "code": code,
                "client_id": settings.google_client_id,
                "client_secret": settings.google_client_secret,
                "redirect_uri": settings.google_redirect_uri,
                "grant_type": "authorization_code",
            },
        )
    r.raise_for_status()
    return r.json()  # access_token, refresh_token?, expires_in, scope (everything granted), id_token


async def fetch_userinfo(access_token: str) -> dict:
    async with httpx.AsyncClient(timeout=15) as client:
        r = await client.get(USERINFO_URL, headers={"Authorization": f"Bearer {access_token}"})
    r.raise_for_status()
    return r.json()  # sub, email, email_verified, name, picture


def upsert_user(db: Session, info: dict) -> User:
    """Login if the user exists, otherwise sign them up."""
    user = db.scalar(select(User).where(User.google_sub == info["sub"]))
    if not user:
        user = db.scalar(select(User).where(User.email == info["email"]))

    if user:
        user.google_sub = info["sub"]
        user.name = info.get("name") or user.name
        user.picture = info.get("picture") or user.picture
        user.last_login_at = utcnow()
    else:
        user = User(google_sub=info["sub"], email=info["email"], name=info.get("name"), picture=info.get("picture"))
        db.add(user)
    db.commit()
    return user


def save_google_tokens(db: Session, user: User, tokens: dict) -> None:
    row = db.scalar(select(GoogleToken).where(GoogleToken.user_id == user.id))
    if not row:
        row = GoogleToken(user_id=user.id, access_token_enc="")
        db.add(row)

    row.access_token_enc = encrypt(tokens["access_token"])
    if tokens.get("refresh_token"):  # never overwrite a good refresh token with nothing
        row.refresh_token_enc = encrypt(tokens["refresh_token"])
    row.expires_at = utcnow() + timedelta(seconds=int(tokens.get("expires_in", 3600)))
    if tokens.get("scope"):  # Google returns the full set of granted scopes
        row.scopes = tokens["scope"]
    db.commit()
    plugins.heal(db, user)


async def get_google_access(db: Session, user: User) -> GoogleAccess:
    """A valid Google access token for this user (refreshed if needed). Used by MCP / Drive / Gmail."""
    row = db.scalar(select(GoogleToken).where(GoogleToken.user_id == user.id))
    if not row:
        raise ReauthRequired("No Google token stored for this user")

    if row.expires_at and _aware(row.expires_at) > utcnow() + timedelta(seconds=60):
        return GoogleAccess(decrypt(row.access_token_enc), _aware(row.expires_at), row.scopes or "")

    refresh = decrypt(row.refresh_token_enc)
    if not refresh:
        plugins.mark_needs_reauth(db, user)
        raise ReauthRequired("Token expired and no refresh token stored")

    async with httpx.AsyncClient(timeout=15) as client:
        r = await client.post(
            TOKEN_URL,
            data={
                "client_id": settings.google_client_id,
                "client_secret": settings.google_client_secret,
                "refresh_token": refresh,
                "grant_type": "refresh_token",
            },
        )
    if r.status_code == 400 and r.json().get("error") == "invalid_grant":
        plugins.mark_needs_reauth(db, user)  # revoked or expired for good: user must reconnect
        raise ReauthRequired("Google revoked or expired this grant")
    r.raise_for_status()

    save_google_tokens(db, user, r.json())
    db.refresh(row)
    return GoogleAccess(decrypt(row.access_token_enc), _aware(row.expires_at), row.scopes or "")