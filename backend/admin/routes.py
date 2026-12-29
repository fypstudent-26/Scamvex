"""
Admin panel: /admin (page) and /api/admin/* (JSON).
Every route requires a signed-in admin.
"""

from flask import Blueprint, g, jsonify, render_template, request

from auth.decorators import admin_required
from db.database import get_session_factory
from extensions import limiter

from . import service

bp = Blueprint("admin", __name__)
limiter.limit("1000 per hour")(bp)


def _db():
    return get_session_factory()()


def _body() -> dict:
    data = request.get_json(silent=True)
    return data if isinstance(data, dict) else {}


@bp.errorhandler(service.AdminError)
def _admin_error(err: service.AdminError):
    return jsonify({"error": err.message}), err.status


@bp.after_request
def _no_store(response):
    response.headers["Cache-Control"] = "no-store"
    return response


# ── Page ─────────────────────────────────────────────────────────────
@bp.get("/admin")
@admin_required
def panel():
    return render_template("admin.html")


# ── Read ─────────────────────────────────────────────────────────────
@bp.get("/api/admin/stats")
@admin_required
def api_stats():
    return jsonify(service.stats(_db()))


@bp.get("/api/admin/users")
@admin_required
def api_users():
    try:
        page = int(request.args.get("page", 1))
    except ValueError:
        page = 1
    return jsonify(service.list_users(
        _db(),
        q=request.args.get("q", "")[:254],
        plan=request.args.get("plan", ""),
        status=request.args.get("status", ""),
        page=page,
    ))


@bp.get("/api/admin/users/<public_id>")
@admin_required
def api_user(public_id):
    return jsonify(service.user_detail(_db(), public_id))


@bp.get("/api/admin/orgs")
@admin_required
def api_orgs():
    return jsonify({"orgs": service.list_orgs(_db())})


@bp.get("/api/admin/plans")
@admin_required
def api_plans():
    return jsonify({"plans": service.list_plans(_db())})


@bp.get("/api/admin/activity")
@admin_required
def api_activity():
    return jsonify({"events": service.recent_activity(_db())})


@bp.get("/api/admin/password-reset-requests")
@admin_required
def api_password_reset_requests():
    return jsonify({"requests": service.password_reset_requests(_db())})


@bp.post("/api/admin/password-reset-requests/<public_id>/resolve")
@admin_required
def api_resolve_password_reset(public_id):
    data = _body()
    service.resolve_password_reset(_db(), g.user, public_id, data.get("password"))
    return jsonify({"ok": True})


# ── Write ────────────────────────────────────────────────────────────
@bp.post("/api/admin/users")
@admin_required
def api_create_user():
    return jsonify(service.create_user(_db(), g.user, _body().get("email"))), 201


@bp.post("/api/admin/users/<public_id>/status")
@admin_required
def api_set_status(public_id):
    data = _body()
    service.set_status(_db(), g.user, public_id, data.get("status"), data.get("reason"))
    return jsonify({"ok": True})


@bp.delete("/api/admin/users/<public_id>")
@admin_required
def api_delete_user(public_id):
    service.delete_user(_db(), g.user, public_id, _body().get("confirm_email"))
    return jsonify({"ok": True})


@bp.post("/api/admin/users/<public_id>/subscription")
@admin_required
def api_grant(public_id):
    data = _body()
    service.grant_subscription(_db(), g.user, public_id, data.get("plan"),
                               days=data.get("days"), seats=data.get("seats"),
                               org_name=data.get("org_name"))
    return jsonify({"ok": True})


@bp.post("/api/admin/subscriptions/<int:subscription_id>/revoke")
@admin_required
def api_revoke(subscription_id):
    service.revoke_subscription(_db(), g.user, subscription_id)
    return jsonify({"ok": True})


@bp.patch("/api/admin/plans/<code>")
@admin_required
def api_update_plan(code):
    service.update_plan(_db(), g.user, code, _body().get("features"))
    return jsonify({"ok": True})


@bp.post("/api/admin/orgs/<public_id>/approve")
@admin_required
def api_approve_org(public_id):
    data = _body()
    return jsonify(service.approve_org(_db(), g.user, public_id, data.get("seats"), data.get("days")))


@bp.post("/api/admin/orgs/<public_id>/<action>")
@admin_required
def api_org_status(public_id, action):
    if action == "verify-domain":
        service.verify_org_domain(_db(), g.user, public_id)
        return jsonify({"ok": True})
    return jsonify(service.set_org_status(_db(), g.user, public_id, action))
