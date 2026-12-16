"""
Route guards. API routes (/api/...) get JSON errors; pages get redirects.
"""

from functools import wraps

from flask import g, jsonify, redirect, request, url_for

from db.database import get_session_factory

from . import entitlements


def _wants_json() -> bool:
    return request.path.startswith("/api/")


def _deny(status: int, message: str, code: str):
    if _wants_json():
        return jsonify({"error": message, "code": code}), status
    if status == 401:
        return redirect(url_for("auth.login_page", next=request.path))
    return message, status


def login_required(view):
    @wraps(view)
    def wrapper(*args, **kwargs):
        if g.get("user") is None:
            return _deny(401, "Sign in to continue.", "auth_required")
        return view(*args, **kwargs)
    return wrapper


def admin_required(view):
    @wraps(view)
    def wrapper(*args, **kwargs):
        user = g.get("user")
        if user is None:
            return _deny(401, "Sign in to continue.", "auth_required")
        if not user.is_admin:
            return _deny(403, "Administrator access required.", "forbidden")
        return view(*args, **kwargs)
    return wrapper


def require_feature(feature_key: str):
    """Allow the route only when the user's plan enables feature_key."""
    def decorator(view):
        @wraps(view)
        def wrapper(*args, **kwargs):
            if g.get("user") is None:
                return _deny(401, "Sign in to continue.", "auth_required")
            ent = entitlements.current(get_session_factory()())
            if not ent.allows(feature_key):
                return _deny(403, "Your plan does not include this feature.", "upgrade_required")
            return view(*args, **kwargs)
        return wrapper
    return decorator
