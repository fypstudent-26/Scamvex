"""
Admin operations. Every mutation is validated here, audited, and refuses
actions that would lock out the platform (e.g. deleting yourself) or
desynchronise billing (touching provider-managed subscriptions).
"""

import re
import secrets
from datetime import timedelta

from sqlalchemy import case, delete, func, or_, select, text
from sqlalchemy.orm import aliased

from auth.entitlements import GRANTING_STATUSES, live_clause, resolve, quota_summary
from auth.security import hash_password, normalize_email, password_problem
from auth.service import audit
from auth.sessions import revoke_all_for_user
from db.database import utcnow
from db.models import (
    AuditLog, Organization, OrgDomain, OrgMembership, Plan, Subscription, UserIdentity,
    User, UserSession,
)

PAGE_SIZE = 25
FLAG_FEATURES = {"api_access", "shared_history", "audit_log_access"}
MAX_LIMIT_VALUE = 10_000_000
MAX_GRANT_DAYS = 3650
MAX_SEATS = 10_000


class AdminError(Exception):
    def __init__(self, message: str, status: int = 400):
        super().__init__(message)
        self.message, self.status = message, status


# ── Queries ──────────────────────────────────────────────────────────
def _org_live_exists(now):
    return (
        select(Subscription.id)
        .join(OrgMembership, OrgMembership.org_id == Subscription.org_id)
        .join(Organization, Organization.id == Subscription.org_id)
        .where(OrgMembership.user_id == User.id, OrgMembership.status == "active",
               Organization.status == "active", live_clause(now))
        .correlate(User)
        .exists()
    )


def plan_expr(now):
    personal_code = (
        select(Plan.code)
        .join(Subscription, Subscription.plan_id == Plan.id)
        .where(Subscription.user_id == User.id, live_clause(now))
        .correlate(User)
        .limit(1)
        .scalar_subquery()
    )
    return case(
        (User.role == "admin", "admin"),
        (_org_live_exists(now), "org"),
        else_=func.coalesce(personal_code, "free"),
    )


def list_users(db, q: str = "", plan: str = "", status: str = "", page: int = 1) -> dict:
    now = utcnow()
    plan_col = plan_expr(now).label("plan")
    stmt = (
        select(User, plan_col, Organization.name.label("org_name"))
        .outerjoin(OrgMembership, OrgMembership.user_id == User.id)
        .outerjoin(Organization, Organization.id == OrgMembership.org_id)
    )
    if q:
        stmt = stmt.where(User.email.contains(q.strip().lower(), autoescape=True))
    if plan == "admin":
        stmt = stmt.where(User.role == "admin")
    elif plan in ("free", "paid", "org"):
        stmt = stmt.where(plan_expr(now) == plan)
    if status in ("pending", "active", "disabled"):
        stmt = stmt.where(User.status == status)

    total = db.scalar(select(func.count()).select_from(stmt.subquery()))
    page = max(1, page)
    rows = db.execute(
        stmt.order_by(User.created_at.desc(), User.id.desc())
        .limit(PAGE_SIZE).offset((page - 1) * PAGE_SIZE)
    ).all()
    return {
        "users": [{
            "id": u.public_id, "email": u.email, "role": u.role, "status": u.status,
            "plan": plan_code, "org": org_name,
            "created_at": _iso(u.created_at), "last_login_at": _iso(u.last_login_at),
        } for u, plan_code, org_name in rows],
        "page": page, "page_size": PAGE_SIZE, "total": total,
    }


def get_user(db, public_id: str) -> User:
    user = db.scalar(select(User).where(User.public_id == public_id))
    if user is None:
        raise AdminError("User not found.", 404)
    return user


def user_detail(db, public_id: str) -> dict:
    user = get_user(db, public_id)
    ent = resolve(db, user)
    membership = db.scalar(select(OrgMembership).where(OrgMembership.user_id == user.id))
    org = db.get(Organization, membership.org_id) if membership else None
    subs = db.scalars(
        select(Subscription)
        .where(or_(Subscription.user_id == user.id,
                   Subscription.org_id == (org.id if org else -1)))
        .order_by(Subscription.created_at.desc()).limit(20)
    ).all()
    live_ids = set(db.scalars(
        select(Subscription.id).where(Subscription.id.in_([s.id for s in subs] or [-1]),
                                      live_clause())))
    active_sessions = db.scalar(
        select(func.count()).select_from(UserSession).where(
            UserSession.user_id == user.id, UserSession.revoked_at.is_(None),
            UserSession.abs_expires_at > utcnow()))
    return {
        "id": user.public_id, "email": user.email, "role": user.role, "status": user.status,
        "email_verified": user.email_verified_at is not None,
        "created_at": _iso(user.created_at), "last_login_at": _iso(user.last_login_at),
        "locked_until": _iso(user.locked_until), "active_sessions": active_sessions,
        "blocked": _block_info(db, user),
        "sign_in_methods": (["password"] if user.password_hash else []) + sorted(
            db.scalars(select(UserIdentity.provider).where(UserIdentity.user_id == user.id)).all()),
        "plan": {"code": ent.plan_code, "name": ent.plan_name},
        "quota": quota_summary(db, ent),
        "org": ({"name": org.name, "role": membership.org_role, "status": membership.status}
                if org else None),
        "subscriptions": [{
            "id": s.id, "plan": s.plan.code, "plan_name": s.plan.name,
            "owner": "organization" if s.org_id else "personal",
            "status": s.status, "live": s.id in live_ids, "seats": s.seats,
            "starts": _iso(s.current_period_start), "ends": _iso(s.current_period_end),
            "managed_by": s.provider or "admin",
        } for s in subs],
    }


def stats(db) -> dict:
    now = utcnow()
    by_plan = dict(db.execute(
        select(plan_expr(now), func.count()).select_from(User)
        .where(User.status != "disabled").group_by(plan_expr(now))
    ).all())
    by_status = dict(db.execute(select(User.status, func.count()).group_by(User.status)).all())
    scans_today = _scans_today(db)
    return {
        "users_total": sum(by_status.values()),
        "by_status": by_status,
        "by_plan": {k: by_plan.get(k, 0) for k in ("free", "paid", "org")},
        "blocked": by_status.get("disabled", 0),
        "admins": db.scalar(select(func.count()).select_from(User).where(User.role == "admin")),
        "orgs": db.scalar(select(func.count()).select_from(Organization)),
        "scans_today": scans_today,
    }


def _scans_today(db) -> int:
    return int(db.scalar(text(
        "SELECT COALESCE(SUM(count), 0) FROM usage_counters "
        "WHERE metric = 'scans' AND period_date = :d"), {"d": utcnow().date()}) or 0)


def list_orgs(db) -> list[dict]:
    orgs = db.scalars(select(Organization).order_by(
        case((Organization.status == "pending", 0), else_=1), Organization.created_at.desc())).all()
    result = []
    for org in orgs:
        members = db.scalar(select(func.count()).select_from(OrgMembership)
                            .where(OrgMembership.org_id == org.id))
        owner = db.scalar(select(User.email).join(OrgMembership, OrgMembership.user_id == User.id)
                          .where(OrgMembership.org_id == org.id, OrgMembership.org_role == "owner")
                          .limit(1))
        sub = db.scalar(select(Subscription).where(Subscription.org_id == org.id, live_clause()))
        domain = db.scalar(select(OrgDomain).where(OrgDomain.org_id == org.id))
        result.append({
            "id": org.public_id, "name": org.name, "status": org.status,
            "owner": owner, "members": members,
            "domain": ({"domain": domain.domain, "verified": domain.verified_at is not None,
                        "verified_by": domain.verified_by} if domain else None),
            "subscription": ({"status": sub.status, "seats": sub.seats,
                              "ends": _iso(sub.current_period_end)} if sub else None),
            "created_at": _iso(org.created_at),
        })
    return result


def _get_org(db, public_id: str) -> Organization:
    org = db.scalar(select(Organization).where(Organization.public_id == public_id))
    if org is None:
        raise AdminError("Organization not found.", 404)
    return org


def approve_org(db, admin: User, public_id: str, seats, days=None) -> dict:
    org = _get_org(db, public_id)
    if org.status not in ("pending", "rejected"):
        raise AdminError(f"This organization is already {org.status}.", 409)
    domain = db.scalar(select(OrgDomain).where(OrgDomain.org_id == org.id))
    if domain is not None and domain.verified_at is None:
        raise AdminError("Its domain is not verified yet. Wait for the DNS check, "
                         "or use 'Mark domain verified' if you have confirmed ownership.", 409)
    seats = _parse_seats(seats)
    days, end = _parse_end(days)
    sub = _grant_org_plan(db, admin, org, seats, end)
    org.status = "active"
    org.reviewed_at = utcnow()
    audit(db, "admin.org_approved", admin.id, "organization", org.id, org=org.name,
          seats=seats, days=days, subscription_id=sub.id)
    db.commit()
    return {"ok": True}


def set_org_status(db, admin: User, public_id: str, action: str) -> dict:
    org = _get_org(db, public_id)
    transitions = {"reject": ("pending", "rejected"), "suspend": ("active", "suspended"),
                   "reactivate": ("suspended", "active")}
    if action not in transitions:
        raise AdminError("Unknown action.")
    required, new = transitions[action]
    if org.status != required:
        raise AdminError(f"Only a {required} organization can be {new}.", 409)
    org.status = new
    org.reviewed_at = utcnow()
    audit(db, f"admin.org_{new}", admin.id, "organization", org.id, org=org.name)
    db.commit()
    return {"ok": True}


def verify_org_domain(db, admin: User, public_id: str) -> None:
    """Manual override for testing/support, after confirming ownership out of band."""
    from orgs.service import OrgError, _mark_verified
    org = _get_org(db, public_id)
    domain = db.scalar(select(OrgDomain).where(OrgDomain.org_id == org.id))
    if domain is None:
        raise AdminError("This organization has no domain.", 404)
    if domain.verified_at is not None:
        raise AdminError("The domain is already verified.", 409)
    try:
        _mark_verified(db, org, domain, "admin", admin.id)
    except OrgError as err:
        raise AdminError(err.message, err.status)
    db.commit()


def list_plans(db) -> list[dict]:
    plans = db.scalars(select(Plan).order_by(Plan.id)).all()
    return [{
        "code": p.code, "name": p.name, "scope": p.scope,
        "features": [{"key": f.feature_key, "value": f.value_int,
                      "kind": "flag" if f.feature_key in FLAG_FEATURES else "limit"}
                     for f in sorted(p.features, key=lambda f: f.feature_key)],
    } for p in plans]


def recent_activity(db, limit: int = 100) -> list[dict]:
    actor = aliased(User)
    rows = db.execute(
        select(AuditLog, actor.email)
        .outerjoin(actor, actor.id == AuditLog.actor_user_id)
        .order_by(AuditLog.id.desc()).limit(min(limit, 500))
    ).all()
    target_ids = {int(a.target_id) for a, _ in rows
                  if a.target_type == "user" and a.target_id and a.target_id.isdigit()}
    emails = dict(db.execute(select(User.id, User.email).where(User.id.in_(target_ids or {-1}))).all())
    return [{
        "at": _iso(a.created_at), "action": a.action, "actor": email,
        "target": (emails.get(int(a.target_id)) if a.target_type == "user"
                   and a.target_id and a.target_id.isdigit() else a.target_id)
                  or (a.metadata_ or {}).get("email"),
        "details": {k: v for k, v in (a.metadata_ or {}).items() if k != "email"} or None,
    } for a, email in rows]


def password_reset_requests(db) -> list[dict]:
    rows = db.execute(
        select(AuditLog)
        .where(AuditLog.action == "password_reset_request")
        .order_by(AuditLog.id.desc())
        .limit(500)
    ).scalars().all()
    resolved_ids = set(db.execute(
        select(AuditLog.target_id).where(AuditLog.action == "password_reset_resolved")
    ).scalars().all())
    requests = []
    seen = set()
    for row in rows:
        public_id = row.target_id
        if not public_id or public_id in seen or public_id in resolved_ids:
            continue
        seen.add(public_id)
        user = db.scalar(select(User).where(User.public_id == public_id))
        if user is not None:
            requests.append({
                "public_id": user.public_id,
                "email": user.email,
                "requested_at": _iso(row.created_at),
            })
    return requests


def resolve_password_reset(db, admin: User, public_id: str, password) -> None:
    user = db.scalar(select(User).where(User.public_id == public_id))
    if user is None:
        raise AdminError("User not found.", 404)
    problem = password_problem(password, user.email)
    if problem:
        raise AdminError(problem)
    user.password_hash = hash_password(password)
    user.password_changed_at = utcnow()
    user.failed_login_count = 0
    user.locked_until = None
    revoke_all_for_user(db, user.id)
    audit(db, "password_reset_resolved", admin.id, "user", user.public_id, email=user.email)
    db.commit()


# ── Users ────────────────────────────────────────────────────────────
def _guard_target(admin: User, target: User, action: str) -> None:
    if target.id == admin.id:
        raise AdminError(f"You cannot {action} your own account.", 403)
    if target.is_admin:
        raise AdminError("Admin accounts are managed from the command line (auth.create_admin).", 403)


def create_user(db, admin: User, email_raw) -> dict:
    email = normalize_email(email_raw)
    if email is None:
        raise AdminError("Enter a valid email address.")
    if db.scalar(select(User.id).where(User.email == email)):
        raise AdminError("A user with this email already exists.", 409)
    from orgs.service import email_domain, managing_org
    managed = managing_org(db, email_domain(email))
    if managed is not None:
        raise AdminError(f"{email_domain(email)} is managed by {managed.name}. "
                         "Its administrator adds members from their organization dashboard.", 409)
    # Random 20-character password, shown to the admin exactly once.
    password = secrets.token_urlsafe(15)
    user = User(email=email, password_hash=hash_password(password),
                status="active", email_verified_at=utcnow())
    db.add(user)
    db.flush()
    audit(db, "admin.user_created", admin.id, "user", user.id)
    db.commit()
    return {"id": user.public_id, "email": email, "temporary_password": password}


MAX_REASON_LENGTH = 200


def set_status(db, admin: User, public_id: str, status: str, reason=None) -> None:
    """Block (status 'disabled') or unblock a user."""
    if status not in ("active", "disabled"):
        raise AdminError("Status must be 'active' or 'disabled'.")
    if reason is not None and not isinstance(reason, str):
        raise AdminError("Reason must be text.")
    reason = (reason or "").strip()
    if len(reason) > MAX_REASON_LENGTH:
        raise AdminError(f"Reason must be at most {MAX_REASON_LENGTH} characters.")
    user = get_user(db, public_id)
    _guard_target(admin, user, "block or unblock")
    if user.status == "pending" and status == "active":
        user.email_verified_at = user.email_verified_at or utcnow()
    old = user.status
    user.status = status
    if status == "disabled":
        revoke_all_for_user(db, user.id)
    else:
        user.locked_until = None
        user.failed_login_count = 0
    action = "admin.user_blocked" if status == "disabled" else "admin.user_unblocked"
    audit(db, action, admin.id, "user", user.id, old=old, reason=reason or None)
    db.commit()


def _block_info(db, user: User):
    """When, by whom and why the user was blocked (from the audit log)."""
    if user.status != "disabled":
        return None
    actor = aliased(User)
    row = db.execute(
        select(AuditLog, actor.email)
        .outerjoin(actor, actor.id == AuditLog.actor_user_id)
        .where(AuditLog.action == "admin.user_blocked",
               AuditLog.target_type == "user", AuditLog.target_id == str(user.id))
        .order_by(AuditLog.id.desc()).limit(1)
    ).first()
    if row is None:
        return {"at": None, "by": None, "reason": None}
    event, by = row
    return {"at": _iso(event.created_at), "by": by, "reason": (event.metadata_ or {}).get("reason")}


def delete_user(db, admin: User, public_id: str, confirm_email) -> None:
    user = get_user(db, public_id)
    _guard_target(admin, user, "delete")
    if (confirm_email or "").strip().lower() != user.email:
        raise AdminError("Type the user's email address exactly to confirm deletion.")

    if db.scalar(select(Subscription.id).where(
            Subscription.user_id == user.id, Subscription.provider.isnot(None), live_clause())):
        raise AdminError("This user has a paid subscription managed by the payment provider. "
                         "Cancel it there before deleting the account.", 409)

    # Organizations created by this user: hand over or remove.
    for org in db.scalars(select(Organization).where(Organization.created_by == user.id)).all():
        successor = db.scalar(
            select(OrgMembership).where(OrgMembership.org_id == org.id,
                                        OrgMembership.user_id != user.id)
            .order_by(case((OrgMembership.org_role == "owner", 0),
                           (OrgMembership.org_role == "admin", 1), else_=2),
                      OrgMembership.joined_at))
        if successor is not None:
            org.created_by = successor.user_id
            successor.org_role = "owner"
            audit(db, "admin.org_ownership_transferred", admin.id, "organization", org.id,
                  to_user=successor.user_id)
        else:
            if db.scalar(select(Subscription.id).where(
                    Subscription.org_id == org.id, Subscription.provider.isnot(None), live_clause())):
                raise AdminError(f"Organization '{org.name}' has a provider-managed subscription. "
                                 "Cancel it there first.", 409)
            db.execute(delete(Subscription).where(Subscription.org_id == org.id))
            db.flush()
            db.delete(org)
            audit(db, "admin.org_deleted", admin.id, "organization", org.id, name=org.name)

    db.execute(delete(Subscription).where(Subscription.user_id == user.id))
    db.flush()
    audit(db, "admin.user_deleted", admin.id, "user", user.id, email=user.email)
    db.delete(user)          # sessions, tokens, scans, memberships cascade in the DB
    db.commit()


# ── Subscriptions ────────────────────────────────────────────────────
def _end_existing(db, admin: User, *, user_id=None, org_id=None) -> None:
    """End every still-granting subscription of an owner before a new grant."""
    owner = Subscription.user_id == user_id if user_id else Subscription.org_id == org_id
    current = db.scalars(select(Subscription).where(
        owner, Subscription.status.in_(GRANTING_STATUSES + ("incomplete",)))).all()
    now = utcnow()
    for sub in current:
        if sub.provider and db.scalar(
                select(Subscription.id).where(Subscription.id == sub.id, live_clause())):
            raise AdminError("A provider-managed (paid) subscription is active. "
                             "Change it through the payment provider instead.", 409)
        expired = sub.current_period_end is not None and sub.current_period_end <= now
        sub.status = "expired" if expired else "canceled"
        if not expired:
            sub.current_period_end = now
        audit(db, "admin.subscription_replaced", admin.id, "subscription", sub.id)
    db.flush()


def _unique_slug(db, name: str) -> str:
    base = re.sub(r"[^a-z0-9]+", "-", name.lower()).strip("-")[:48] or "org"
    slug, n = base, 1
    while db.scalar(select(Organization.id).where(Organization.slug == slug)):
        n += 1
        slug = f"{base}-{n}"
    return slug


def _parse_end(days):
    if days in (None, "", 0, "0"):
        return None, None
    try:
        days = int(days)
    except (TypeError, ValueError):
        raise AdminError("Duration must be a whole number of days.")
    if not 1 <= days <= MAX_GRANT_DAYS:
        raise AdminError(f"Duration must be between 1 and {MAX_GRANT_DAYS} days (or empty for no end).")
    return days, utcnow() + timedelta(days=days)


def _parse_seats(seats) -> int:
    try:
        seats = int(seats)
    except (TypeError, ValueError):
        raise AdminError("Seats must be a whole number.")
    if not 1 <= seats <= MAX_SEATS:
        raise AdminError(f"Seats must be between 1 and {MAX_SEATS}.")
    return seats


def _grant_org_plan(db, admin: User, org: Organization, seats: int, end) -> Subscription:
    plan = db.scalar(select(Plan).where(Plan.code == "org", Plan.is_active.is_(True)))
    if plan is None:
        raise AdminError("The Organization plan is not available.")
    members = db.scalar(select(func.count()).select_from(OrgMembership)
                        .where(OrgMembership.org_id == org.id))
    if seats < members:
        raise AdminError(f"Seats ({seats}) cannot be fewer than current members ({members}).")
    _end_existing(db, admin, org_id=org.id)
    now = utcnow()
    sub = Subscription(plan_id=plan.id, org_id=org.id, status="active", seats=seats,
                       current_period_start=now, current_period_end=end)
    db.add(sub)
    db.flush()
    return sub


def grant_subscription(db, admin: User, public_id: str, plan_code, days=None,
                       seats=None, org_name=None) -> None:
    user = get_user(db, public_id)
    if user.status != "active":
        raise AdminError("Only active accounts can receive a subscription.")
    plan = db.scalar(select(Plan).where(Plan.code == plan_code, Plan.is_active.is_(True)))
    if plan is None or plan.code == "free":
        raise AdminError("Choose a paid plan (Pro or Organization).")

    days, end = _parse_end(days)
    now = utcnow()
    if plan.scope == "user":
        _end_existing(db, admin, user_id=user.id)
        sub = Subscription(plan_id=plan.id, user_id=user.id, status="active", seats=1,
                           current_period_start=now, current_period_end=end)
        db.add(sub)
        db.flush()
    else:
        seats = _parse_seats(seats)
        membership = db.scalar(select(OrgMembership).where(OrgMembership.user_id == user.id))
        if membership is None:
            name = (org_name or "").strip()
            if not 2 <= len(name) <= 120:
                raise AdminError("Enter an organization name (2–120 characters).")
            org = Organization(name=name, slug=_unique_slug(db, name), created_by=user.id,
                               status="active", reviewed_at=now)
            db.add(org)
            db.flush()
            db.add(OrgMembership(org_id=org.id, user_id=user.id, org_role="owner"))
            audit(db, "admin.org_created", admin.id, "organization", org.id, name=name)
        else:
            org = db.get(Organization, membership.org_id)
            if org.status != "active":
                raise AdminError(f"Their organization is {org.status}. Review it in the "
                                 "Organizations tab instead.", 409)
        sub = _grant_org_plan(db, admin, org, seats, end)
    audit(db, "admin.subscription_granted", admin.id, "user", user.id,
          plan=plan.code, subscription_id=sub.id, days=days if end else None,
          seats=sub.seats)
    db.commit()


def revoke_subscription(db, admin: User, subscription_id: int) -> None:
    sub = db.get(Subscription, subscription_id)
    if sub is None:
        raise AdminError("Subscription not found.", 404)
    if sub.status not in GRANTING_STATUSES + ("incomplete",):
        raise AdminError("This subscription has already ended.")
    if sub.provider:
        raise AdminError("This subscription is managed by the payment provider. "
                         "Cancel it there so billing stops too.", 409)
    sub.status = "canceled"
    sub.current_period_end = utcnow()
    target_user = sub.user_id or db.scalar(
        select(OrgMembership.user_id).where(OrgMembership.org_id == sub.org_id,
                                            OrgMembership.org_role == "owner").limit(1))
    audit(db, "admin.subscription_revoked", admin.id, "user", target_user,
          subscription_id=sub.id, plan=sub.plan.code)
    db.commit()


# ── Plans ────────────────────────────────────────────────────────────
def update_plan(db, admin: User, plan_code: str, changes) -> None:
    plan = db.scalar(select(Plan).where(Plan.code == plan_code))
    if plan is None:
        raise AdminError("Plan not found.", 404)
    if not isinstance(changes, dict) or not changes:
        raise AdminError("No changes supplied.")
    current = {f.feature_key: f for f in plan.features}
    diff = {}
    for key, raw in changes.items():
        if key not in current:
            raise AdminError(f"Unknown setting '{key}' for this plan.")
        if isinstance(raw, bool) or not isinstance(raw, (int, str)):
            raise AdminError(f"'{key}' must be a whole number.")
        try:
            value = int(raw)
        except ValueError:
            raise AdminError(f"'{key}' must be a whole number.")
        if key in FLAG_FEATURES:
            if value not in (0, 1):
                raise AdminError(f"'{key}' must be on (1) or off (0).")
        elif not (value == -1 or 0 <= value <= MAX_LIMIT_VALUE):
            raise AdminError(f"'{key}' must be -1 (unlimited) or between 0 and {MAX_LIMIT_VALUE:,}.")
        if current[key].value_int != value:
            diff[key] = {"old": current[key].value_int, "new": value}
            current[key].value_int = value
    if diff:
        audit(db, "admin.plan_updated", admin.id, "plan", plan.code, changes=diff)
    db.commit()


def _iso(dt):
    return dt.isoformat(timespec="seconds") + "Z" if dt else None
