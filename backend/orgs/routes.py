"""
Organization pages and API.

Public:   /org/register (register an organization), /org/login (members sign in),
          /org/activate (members activate the account their organization created)
Members:  /org (dashboard) and /api/org/*
"""

from flask import Blueprint, g, jsonify, redirect, render_template, request

from auth import sessions
from auth.decorators import login_required
from auth.google import ERROR_MESSAGES
from auth.routes import _safe_next
from db.database import get_session_factory
from extensions import limiter

from . import service

bp = Blueprint("orgs", __name__)


def _db():
    return get_session_factory()()


def _body() -> dict:
    data = request.get_json(silent=True)
    return data if isinstance(data, dict) else {}


@bp.errorhandler(service.OrgError)
def _org_error(err: service.OrgError):
    return jsonify({"error": err.message}), err.status


@bp.after_request
def _no_store(response):
    response.headers["Cache-Control"] = "no-store"
    return response


# ── Public pages ─────────────────────────────────────────────────────
@bp.get("/org/login")
def login_page():
    if g.get("user"):
        return redirect("/org")
    error = ERROR_MESSAGES.get(request.args.get("error", ""))
    return render_template("org_login.html", next=_safe_next(request.args.get("next")), error=error)


@bp.get("/org/register")
def register_page():
    return render_template("org_register.html")


@bp.get("/org/activate")
@limiter.limit("30 per hour")
def activate_page():
    token = request.args.get("token", "")
    info = service.activation_info(_db(), token) if token else None
    return render_template("org_activate.html", token=token if info else "", info=info,
                           invalid=bool(token) and info is None)


# ── Public API ───────────────────────────────────────────────────────
@bp.post("/api/org/register")
@limiter.limit("5 per hour")
def api_register():
    db = _db()
    data = _body()
    result = service.register(db, name=data.get("name"), email=data.get("email"),
                              password=data.get("password"), current_user=g.get("user"))
    new_user = result["user"]
    raw = None
    if new_user is not None:
        sessions.revoke_current(db)
        raw = sessions.create_session(db, new_user)
    db.commit()
    response = jsonify({"email": result["email"]})
    if raw is not None:
        sessions.set_cookie(response, raw)
    return response, 201


@bp.post("/api/org/activate")
@limiter.limit("10 per hour")
def api_activate():
    db = _db()
    data = _body()
    user = service.activate(db, data.get("token"), data.get("password"))
    sessions.revoke_current(db)
    raw = sessions.create_session(db, user)
    db.commit()
    response = jsonify({"next": "/"})
    sessions.set_cookie(response, raw)
    return response


@bp.post("/api/org/activation-request")
@limiter.limit("5 per hour")
def api_activation_request():
    service.request_activation(_db(), _body().get("email"))
    return jsonify({"message": "If that email was added by an organization and isn't activated yet, "
                               "a new activation link is on its way."}), 202


# ── Dashboard ────────────────────────────────────────────────────────
@bp.get("/org")
def dashboard_page():
    if g.get("user") is None:
        return redirect("/org/login?next=/org")
    return render_template("org.html")


@bp.get("/api/org")
@login_required
def api_dashboard():
    return jsonify(service.dashboard(_db(), g.user))


@bp.post("/api/org/domain/check")
@login_required
@limiter.limit("10 per minute")
def api_check_domain():
    return jsonify(service.check_domain(_db(), g.user))


@bp.post("/api/org/cancel")
@login_required
def api_cancel():
    service.cancel_registration(_db(), g.user)
    return jsonify({"ok": True})


@bp.post("/api/org/members")
@login_required
@limiter.limit("30 per hour")
def api_add_members():
    return jsonify(service.add_members(_db(), g.user, _body().get("emails")))


@bp.post("/api/org/members/<public_id>/resend")
@login_required
@limiter.limit("30 per hour")
def api_resend(public_id):
    service.resend_invite(_db(), g.user, public_id)
    return jsonify({"ok": True})


@bp.post("/api/org/members/<public_id>/remove")
@login_required
def api_remove(public_id):
    service.remove_member(_db(), g.user, public_id)
    return jsonify({"ok": True})


@bp.post("/api/org/members/<public_id>/role")
@login_required
def api_role(public_id):
    service.set_role(_db(), g.user, public_id, _body().get("role"))
    return jsonify({"ok": True})
