import hashlib
import logging
import os
import secrets
from contextlib import asynccontextmanager
from pathlib import Path
from urllib.parse import urlencode, urlparse

import jwt
from dotenv import load_dotenv
from fastapi import Depends, FastAPI, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from src import google, plugins
from src.config import get_settings
from src.db import User, get_db, init_db
from src.security import COOKIE_NAME, create_access_token, create_jwt, decode_jwt, get_current_user

load_dotenv()
settings = get_settings()
log = logging.getLogger("app")
STATE_COOKIE = "oauth_state"


@asynccontextmanager
async def lifespan(app: FastAPI):
    init_db()  # creates new tables (e.g. user_plugins); existing tables are left as they are
    yield


app = FastAPI(title="Chat App", lifespan=lifespan)

app.add_middleware(
    CORSMiddleware,
    allow_origins=[o.strip() for o in settings.cors_origins.split(",") if o.strip()],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


# ------------------------------------------------------------ oauth helpers
def _bind(binder: str) -> str:
    return hashlib.sha256(binder.encode()).hexdigest()


def _front(**params) -> str:
    return f"{settings.frontend_url}?{urlencode(params)}"


def _begin_google_flow(request: Request, *, scopes: str | None = None, login_hint: str | None = None, claims: dict | None = None):
    """Shared by login and plugin connect. Sends the browser to Google's consent screen."""
    # One random value per browser, reused across clicks and tabs
    binder = request.cookies.get(STATE_COOKIE) or secrets.token_urlsafe(32)
    # `state` is a signed, short-lived token tied to this browser (CSRF protection)
    state = create_jwt({"type": "state", "bind": _bind(binder), **(claims or {})}, expires_minutes=10)

    resp = RedirectResponse(google.build_auth_url(state, scopes, login_hint))
    resp.set_cookie(STATE_COOKIE, binder, max_age=600, httponly=True, secure=settings.cookie_secure, samesite="lax")
    return resp


def _canonical_host_redirect(request: Request, r: int):
    """The state cookie is per host: start on the same host Google will return to."""
    expected = urlparse(settings.google_redirect_uri)
    if not r and request.headers.get("host", "") != expected.netloc:
        return RedirectResponse(f"{expected.scheme}://{expected.netloc}{request.url.path}?r=1")
    return None


# ------------------------------------------------------------------ auth
@app.get("/auth/google/login")
def google_login(request: Request, r: int = 0):
    """Login and signup are the same button: the callback creates the user if needed."""
    return _canonical_host_redirect(request, r) or _begin_google_flow(request)


@app.get("/auth/google/callback")
async def google_callback(
    request: Request,
    code: str | None = None,
    state: str | None = None,
    error: str | None = None,
    db: Session = Depends(get_db),
):
    if error:  # user clicked "Cancel" on Google's screen
        purpose = "login"
        try:
            purpose = decode_jwt(state or "").get("purpose", "login")
        except jwt.PyJWTError:
            pass
        if purpose == "plugin":
            return RedirectResponse(_front(plugin_error="cancelled" if error == "access_denied" else error))
        return RedirectResponse(_front(auth_error=error))
    if not code or not state:
        raise HTTPException(400, "Missing code or state")

    # 1. verify state: our own signed token, issued to this same browser
    binder = request.cookies.get(STATE_COOKIE)
    if not binder:
        raise HTTPException(
            400,
            f"Sign-in cookie missing. The callback arrived at '{request.headers.get('host')}' but the "
            "cookie was set for a different host, or was blocked. Open the app at the same host as "
            f"GOOGLE_REDIRECT_URI ('{urlparse(settings.google_redirect_uri).netloc}'), and don't reuse an old callback link.",
        )
    try:
        data = decode_jwt(state)
    except jwt.ExpiredSignatureError:
        raise HTTPException(400, "Sign-in took too long (over 10 minutes). Please try again.")
    except jwt.PyJWTError:
        raise HTTPException(400, "Invalid sign-in state. Please start again.")
    if data.get("type") != "state" or not secrets.compare_digest(str(data.get("bind")), _bind(binder)):
        raise HTTPException(400, "Sign-in was started in a different browser or host. Please try again.")

    # 2. code -> Google tokens (`scope` in the response lists everything granted so far)
    try:
        tokens = await google.exchange_code(code)
        info = await google.fetch_userinfo(tokens["access_token"])
    except Exception:
        log.exception("Google token exchange failed")
        raise HTTPException(502, "Could not complete Google sign-in")

    if not info.get("email") or not info.get("email_verified", False):
        raise HTTPException(400, "Your Google email is not verified")

    # ---- plugin connect / reconnect: adds permissions, does NOT change who is logged in
    if data.get("purpose") == "plugin":
        user = db.get(User, int(data.get("uid", 0)))
        plugin = plugins.PLUGINS.get(data.get("plugin", ""))
        if not user or not plugin:
            raise HTTPException(400, "Unknown user or plugin")
        if user.google_sub != info["sub"]:
            return RedirectResponse(_front(plugin_error="wrong_account", plugin=plugin.id))

        google.save_google_tokens(db, user, tokens)  # replaces tokens with the merged-scope ones
        if not plugins.scopes_satisfied(tokens.get("scope"), plugin.scopes):
            # Google lets users untick individual permissions on the consent screen
            return RedirectResponse(_front(plugin_error="missing_scopes", plugin=plugin.id))
        plugins.mark_connected(db, user, plugin.id)
        return RedirectResponse(_front(plugin_connected=plugin.id))

    # ---- normal login / signup
    user = google.upsert_user(db, info)
    google.save_google_tokens(db, user, tokens)

    resp = RedirectResponse(settings.frontend_url)
    resp.set_cookie(
        COOKIE_NAME, create_access_token(user),
        max_age=settings.jwt_expire_minutes * 60, httponly=True,
        secure=settings.cookie_secure, samesite="lax",
    )
    resp.delete_cookie(STATE_COOKIE)
    return resp


@app.get("/auth/me")
def me(user: User = Depends(get_current_user)):
    return {"id": user.id, "email": user.email, "name": user.name, "picture": user.picture}


@app.post("/auth/logout")
def logout():
    resp = JSONResponse({"ok": True})
    resp.delete_cookie(COOKIE_NAME)
    return resp


# --------------------------------------------------------------- plugins
@app.get("/plugins")
def list_plugins(user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    return plugins.status_for_user(db, user)


@app.get("/plugins/{plugin_id}/connect")
def connect_plugin(plugin_id: str, request: Request, user: User = Depends(get_current_user)):
    """Incremental consent: ask Google for only this plugin's scopes. Also used to reconnect."""
    plugin = plugins.PLUGINS.get(plugin_id)
    if not plugin:
        raise HTTPException(404, "Unknown plugin")
    scopes = "openid email profile " + " ".join(plugin.scopes)
    return _begin_google_flow(
        request,
        scopes=scopes,
        login_hint=user.email,  # pre-select the account the user signed in with
        claims={"purpose": "plugin", "plugin": plugin.id, "uid": user.id},
    )


@app.post("/plugins/{plugin_id}/disconnect")
def disconnect_plugin(plugin_id: str, user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    """Switches the plugin off for this app. Google keeps the grant until the user removes it at
    https://myaccount.google.com/permissions"""
    if plugin_id not in plugins.PLUGINS:
        raise HTTPException(404, "Unknown plugin")
    plugins.disconnect(db, user, plugin_id)
    return {"ok": True}


# ------------------------------------------------------------------ chat
class ChatIn(BaseModel):
    message: str = Field(min_length=1, max_length=8000)
    thread_id: str = Field(default="default", max_length=64)


@app.post("/chat")
async def chat(body: ChatIn, user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    from src.agent import run_chat  # imported here so login works even before agent deps are installed

    try:
        reply = await run_chat(db, user, body.thread_id, body.message)
    except google.ReauthRequired:
        raise HTTPException(409, "Google access expired. Reconnect your Google plugins in the sidebar.")
    except Exception:
        log.exception("chat failed")
        raise HTTPException(500, "The assistant hit an error. Start a new chat and try again.")
    return {"reply": reply}


# -------------------------------------------------------------- frontend
_here = Path(__file__).resolve().parent
FRONTEND_DIR = next((p for p in (_here / "frontend", _here.parent / "frontend") if p.is_dir()), None)
if FRONTEND_DIR is None:
    raise RuntimeError("frontend/ folder not found next to main.py")
app.mount("/", StaticFiles(directory=FRONTEND_DIR, html=True), name="frontend")