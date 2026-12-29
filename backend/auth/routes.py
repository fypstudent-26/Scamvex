"""
Auth blueprint: HTML pages (/login, /register) and JSON endpoints under /api/auth.
All POST endpoints are CSRF-protected.
"""

from urllib.parse import urlparse

from flask import Blueprint, g, jsonify, redirect, render_template, request

from db.database import get_session_factory
from db.models import User
from extensions import limiter
from sqlalchemy import select

from . import entitlements, service, sessions

bp = Blueprint("auth", __name__)


def _db():
    return get_session_factory()()


def _json_body() -> dict:
    data = request.get_json(silent=True)
    return data if isinstance(data, dict) else {}


def _safe_next(target: str | None) -> str:
    """Only allow same-site relative redirects (prevents open redirects)."""
    if not target:
        return "/"
    parsed = urlparse(target)
    if parsed.scheme or parsed.netloc or not target.startswith("/") or target.startswith("//"):
        return "/"
    return target


def user_payload(db) -> dict:
    user = g.user
    ent = entitlements.current(db)
    return {
        "email": user.email,
        "public_id": user.public_id,
        "role": user.role,
        "is_admin": user.is_admin,
        "plan": {"code": ent.plan_code, "name": ent.plan_name},
        "quota": entitlements.quota_summary(db, ent),
    }


@bp.errorhandler(service.AuthError)
def _auth_error(err: service.AuthError):
    return jsonify({"error": err.message, "code": err.code}), err.status


# ── Pages ────────────────────────────────────────────────────────────
@bp.get("/login")
def login_page():
    if g.get("user"):
        return redirect("/")
    from .google import ERROR_MESSAGES
    error = ERROR_MESSAGES.get(request.args.get("error", ""))
    return render_template("login.html", next=_safe_next(request.args.get("next")), error=error)


@bp.get("/register")
def register_page():
    if g.get("user"):
        return redirect("/")
    return render_template("register.html")


# ── JSON API ─────────────────────────────────────────────────────────
@bp.post("/api/auth/register")
@limiter.limit("5 per hour")
def api_register():
    db = _db()
    data = _json_body()
    user = service.register(db, data.get("email"), data.get("password"))

    sessions.revoke_current(db)
    raw = sessions.create_session(db, user)
    db.commit()
    return _signed_in_response(db, user, raw, data.get("next")), 201


@bp.post("/api/auth/login")
@limiter.limit("10 per minute;50 per hour")
def api_login():
    db = _db()
    data = _json_body()
    context = "org" if data.get("context") == "org" else "individual"
    result = service.authenticate(db, data.get("email"), data.get("password"), context)

    # Session rotation: drop any existing session before issuing a new one.
    sessions.revoke_current(db)
    raw = sessions.create_session(db, result.user)
    db.commit()
    return _signed_in_response(db, result.user, raw, data.get("next"))


def _signed_in_response(db, user, raw_token, next_url):
    g.user, g.entitlements = user, None
    response = jsonify({"user": user_payload(db), "next": _safe_next(next_url)})
    sessions.set_cookie(response, raw_token)
    return response


@bp.post("/api/auth/logout")
def api_logout():
    db = _db()
    if g.get("user"):
        service.audit(db, "logout", g.user.id, "user", g.user.id)
    sessions.revoke_current(db)
    db.commit()
    response = jsonify({"message": "Signed out."})
    sessions.clear_cookie(response)
    return response


@bp.post("/api/auth/password-reset-request")
@limiter.limit("5 per hour")
def api_password_reset_request():
    db = _db()
    data = _json_body()
    email = service.normalize_email(data.get("email")) if hasattr(service, "normalize_email") else None
    if email is None:
        email = data.get("email")
    if isinstance(email, str):
        email = email.strip().lower()
    user = db.scalar(select(User).where(User.email == email)) if isinstance(email, str) else None
    if user is not None:
        service.audit(db, "password_reset_request", actor_id=user.id, target_type="user",
                      target_id=user.public_id, email=user.email)
        db.commit()
    # Deliberately return the same response for known and unknown addresses.
    return jsonify({"message": "If an account matches that email, your request was sent to the administrator."})


@bp.get("/api/auth/me")
def api_me():
    db = _db()
    if g.get("user") is None:
        return jsonify({"user": None})
    return jsonify({"user": user_payload(db)})
