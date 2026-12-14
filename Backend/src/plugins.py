"""Plugin registry. Adding a plugin = add one entry to PLUGINS (scopes + MCP URL)."""
from dataclasses import dataclass

from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from .db import GoogleToken, User, UserPlugin, utcnow


@dataclass(frozen=True)
class Plugin:
    id: str
    name: str
    description: str
    scopes: tuple[str, ...]  # asked only when the user clicks Connect (incremental consent)
    mcp_url: str | None = None


# Verify scopes and MCP URLs against Google's current Drive / Gmail MCP docs.
PLUGINS: dict[str, Plugin] = {
    p.id: p
    for p in (
        Plugin(
            id="google_drive",
            name="Google Drive",
            description="Search and read your files",
            scopes=("https://www.googleapis.com/auth/drive",),
            mcp_url="https://drivemcp.googleapis.com/mcp/v1",
        ),
        Plugin(
            id="gmail",
            name="Gmail",
            description="Read, draft and send email",
            scopes=(
                "https://www.googleapis.com/auth/gmail.readonly",
                "https://www.googleapis.com/auth/gmail.compose",
                "https://www.googleapis.com/auth/gmail.send",
            ),
            mcp_url="https://gmailmcp.googleapis.com/mcp/v1",
        ),
    )
}


# ------------------------------------------------------------------ scopes
def scopes_satisfied(granted: str | None, required: tuple[str, ...]) -> bool:
    """Exact match. (A prefix match would wrongly accept drive.readonly as `drive`.)"""
    have = set((granted or "").split())
    return all(s in have for s in required)


def _granted_scopes(db: Session, user: User) -> str | None:
    return db.scalar(select(GoogleToken.scopes).where(GoogleToken.user_id == user.id))


# ------------------------------------------------------------------ status
def _rows(db: Session, user: User) -> dict[str, UserPlugin]:
    return {r.plugin_id: r for r in db.scalars(select(UserPlugin).where(UserPlugin.user_id == user.id))}


def _status(row: UserPlugin | None, granted: str | None, plugin: Plugin) -> str:
    if row is None:
        return "not_connected"
    if row.status != "connected" or not scopes_satisfied(granted, plugin.scopes):
        return "needs_reauth"  # token revoked, expired for good, or scopes were removed in Google
    return "connected"


def status_for_user(db: Session, user: User) -> list[dict]:
    rows, granted = _rows(db, user), _granted_scopes(db, user)
    out = []
    for p in PLUGINS.values():
        status = _status(rows.get(p.id), granted, p)
        out.append({
            "id": p.id, "name": p.name, "description": p.description,
            "status": status, "connected": status == "connected", "available": True,
        })
    return out


def connected_plugins(db: Session, user: User) -> list[Plugin]:
    rows, granted = _rows(db, user), _granted_scopes(db, user)
    return [p for p in PLUGINS.values() if _status(rows.get(p.id), granted, p) == "connected"]


# ------------------------------------------------------------------ changes
def mark_connected(db: Session, user: User, plugin_id: str) -> None:
    row = _rows(db, user).get(plugin_id)
    if row:
        row.status, row.connected_at = "connected", utcnow()
    else:
        db.add(UserPlugin(user_id=user.id, plugin_id=plugin_id))
    db.commit()


def disconnect(db: Session, user: User, plugin_id: str) -> None:
    db.execute(delete(UserPlugin).where(UserPlugin.user_id == user.id, UserPlugin.plugin_id == plugin_id))
    db.commit()


def mark_needs_reauth(db: Session, user: User) -> None:
    """Google refused our refresh token (user revoked access, password change, etc.)."""
    for row in _rows(db, user).values():
        row.status = "needs_reauth"
    db.commit()


def heal(db: Session, user: User) -> None:
    """After fresh tokens are saved: plugins whose scopes are back go to 'connected' again."""
    granted = _granted_scopes(db, user)
    for pid, row in _rows(db, user).items():
        plugin = PLUGINS.get(pid)
        if plugin and row.status == "needs_reauth" and scopes_satisfied(granted, plugin.scopes):
            row.status = "connected"
    db.commit()