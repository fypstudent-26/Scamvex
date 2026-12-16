"""
Authentication & authorization for ScamVex AI.

    from auth import init_auth
    init_auth(app)
"""

import os

from flask import g, jsonify, request
from flask_wtf.csrf import CSRFError

from db.database import get_session_factory

from . import entitlements, sessions
from .google import init_google
from .routes import bp


def init_auth(app) -> None:
    secure = sessions.cookie_secure()
    app.config.update(
        # Flask's own cookie only carries the CSRF token.
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Lax",
        SESSION_COOKIE_SECURE=secure,
        WTF_CSRF_TIME_LIMIT=None,        # token lives as long as the browser session
        WTF_CSRF_HEADERS=["X-CSRFToken"],
    )
    if not os.getenv("FLASK_SECRET_KEY"):
        raise RuntimeError("FLASK_SECRET_KEY must be set in .env (required for CSRF protection).")

    app.register_blueprint(bp)
    init_google(app)

    @app.before_request
    def _load_user():
        g.entitlements = None
        if request.endpoint == "static":
            g.user = g.auth_session = None
            return
        sessions.load_session(get_session_factory()())

    @app.context_processor
    def _template_context():
        return {"current_user": g.get("user")}

    @app.errorhandler(CSRFError)
    def _csrf_failed(err):
        message = "Security token expired. Refresh the page and try again."
        if request.path.startswith("/api/"):
            return jsonify({"error": message, "code": "csrf_failed"}), 400
        return message, 400

    @app.after_request
    def _security_headers(response):
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Referrer-Policy", "same-origin")
        if request.path.startswith("/api/auth") or request.endpoint in (
                "auth.login_page", "auth.register_page", "auth.verify_email_page"):
            response.headers["Cache-Control"] = "no-store"
        return response


__all__ = ["init_auth", "entitlements"]
