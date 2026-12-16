"""
Server-side sessions. The browser holds only a random token in an HttpOnly
cookie; the database stores its SHA-256 hash, so a leaked database cannot be
used to hijack sessions.
"""

import os
from datetime import timedelta

from flask import g, request
from sqlalchemy import select, update

from db.database import utcnow
from db.models import User, UserSession

from .security import hash_token, new_token, packed_ip

COOKIE_NAME = "pg_session"
IDLE_TIMEOUT = timedelta(minutes=30)
ABSOLUTE_TIMEOUT = timedelta(hours=12)
ADMIN_ABSOLUTE_TIMEOUT = timedelta(hours=8)
TOUCH_INTERVAL = timedelta(minutes=1)   # limit DB writes for activity tracking


def cookie_secure() -> bool:
    return os.getenv("COOKIE_SECURE", "1") == "1"


def create_session(db, user: User) -> str:
    """Create a session row and return the raw token for the cookie."""
    raw, digest = new_token()
    now = utcnow()
    absolute = ADMIN_ABSOLUTE_TIMEOUT if user.is_admin else ABSOLUTE_TIMEOUT
    db.add(UserSession(
        token_hash=digest,
        user_id=user.id,
        ip_address=packed_ip(request.remote_addr),
        user_agent=(request.user_agent.string or "")[:255],
        created_at=now,
        last_seen_at=now,
        idle_expires_at=now + IDLE_TIMEOUT,
        abs_expires_at=now + absolute,
    ))
    return raw


def load_session(db) -> None:
    """Populate g.user / g.auth_session from the request cookie, if valid."""
    g.user = None
    g.auth_session = None
    raw = request.cookies.get(COOKIE_NAME)
    if not raw or len(raw) > 128:
        return

    now = utcnow()
    row = db.execute(
        select(UserSession, User)
        .join(User, User.id == UserSession.user_id)
        .where(
            UserSession.token_hash == hash_token(raw),
            UserSession.revoked_at.is_(None),
            UserSession.idle_expires_at > now,
            UserSession.abs_expires_at > now,
            User.status == "active",
        )
    ).first()
    if row is None:
        return

    auth_session, user = row
    # Sessions created before the last password change are invalid.
    # A change timestamp in the future can only come from a clock that was
    # later corrected; ignore it rather than lock the account out.
    if now >= user.password_changed_at > auth_session.created_at:
        return

    if now - auth_session.last_seen_at >= TOUCH_INTERVAL:
        auth_session.last_seen_at = now
        auth_session.idle_expires_at = min(now + IDLE_TIMEOUT, auth_session.abs_expires_at)
        db.commit()

    g.user = user
    g.auth_session = auth_session


def revoke_current(db) -> None:
    if getattr(g, "auth_session", None) is not None:
        g.auth_session.revoked_at = utcnow()


def revoke_all_for_user(db, user_id: int) -> None:
    db.execute(
        update(UserSession)
        .where(UserSession.user_id == user_id, UserSession.revoked_at.is_(None))
        .values(revoked_at=utcnow())
    )


def set_cookie(response, raw_token: str) -> None:
    response.set_cookie(
        COOKIE_NAME, raw_token,
        max_age=int(ABSOLUTE_TIMEOUT.total_seconds()),
        httponly=True, secure=cookie_secure(), samesite="Lax", path="/",
    )


def clear_cookie(response) -> None:
    response.delete_cookie(COOKIE_NAME, path="/", secure=cookie_secure(), samesite="Lax")
