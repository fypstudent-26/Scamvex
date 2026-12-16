"""
Entitlements: which plan applies to a user, what it allows, and atomic
daily quota enforcement.

Resolution order: live org subscription → live personal subscription → free.
"""

from dataclasses import dataclass, field

from flask import g
from sqlalchemy import and_, or_, select, text

from db.database import utcnow
from db.models import Organization, OrgMembership, Plan, PlanFeature, Subscription, User

UNLIMITED = -1
GRANTING_STATUSES = ("trialing", "active", "past_due")

# Platform administrators are not limited by any plan.
ADMIN_FEATURES = {
    "scans_per_day": UNLIMITED,
    "history_days": UNLIMITED,
    "batch_max_urls": UNLIMITED,
    "api_access": 1,
    "shared_history": 1,
    "audit_log_access": 1,
}


@dataclass(frozen=True)
class Entitlements:
    plan_code: str                     # 'free' | 'paid' | 'org' | 'admin'
    plan_name: str
    quota_subject: str                 # usage_counters.subject
    features: dict = field(default_factory=dict)
    org_id: int | None = None

    def get(self, key: str, default: int = 0) -> int:
        return self.features.get(key, default)

    def allows(self, key: str) -> bool:
        value = self.get(key)
        return value == UNLIMITED or value > 0

    @property
    def scans_per_day(self) -> int:
        return self.get("scans_per_day")


def _plan_features(db, plan_id: int) -> dict:
    rows = db.execute(
        select(PlanFeature.feature_key, PlanFeature.value_int)
        .where(PlanFeature.plan_id == plan_id)
    )
    return {key: value for key, value in rows}


def live_clause(now=None):
    """SQL condition for a subscription that currently grants access."""
    now = now or utcnow()
    return and_(
        Subscription.status.in_(GRANTING_STATUSES),
        # past_due keeps access only inside its grace window
        or_(Subscription.status != "past_due", Subscription.grace_until > now),
        # Admin-granted (provider IS NULL) subscriptions end at their period end;
        # provider-managed ones are kept current by payment webhooks.
        or_(Subscription.provider.isnot(None),
            Subscription.current_period_end.is_(None),
            Subscription.current_period_end > now),
    )


def _live_subscription(db, *, user_id=None, org_id=None):
    owner = Subscription.user_id == user_id if user_id else Subscription.org_id == org_id
    return db.scalar(select(Subscription).where(owner, live_clause()))


def resolve(db, user: User) -> Entitlements:
    if user.is_admin:
        return Entitlements("admin", "Admin", f"u:{user.id}", dict(ADMIN_FEATURES))

    membership = db.scalar(select(OrgMembership).where(
        OrgMembership.user_id == user.id, OrgMembership.status == "active"))
    org_active = membership is not None and db.scalar(
        select(Organization.status).where(Organization.id == membership.org_id)) == "active"
    if org_active:
        sub = _live_subscription(db, org_id=membership.org_id)
        if sub is not None:
            features = _plan_features(db, sub.plan_id)
            per_seat = features.get("scans_per_seat_per_day")
            if features.get("scans_per_day") == UNLIMITED and per_seat:
                features["scans_per_day"] = per_seat * max(sub.seats, 1)   # pooled org quota
            return Entitlements("org", sub.plan.name, f"o:{membership.org_id}",
                                features, org_id=membership.org_id)

    sub = _live_subscription(db, user_id=user.id)
    if sub is not None:
        return Entitlements(sub.plan.code, sub.plan.name, f"u:{user.id}",
                            _plan_features(db, sub.plan_id))

    free = db.scalar(select(Plan).where(Plan.code == "free"))
    return Entitlements("free", free.name, f"u:{user.id}", _plan_features(db, free.id))


def current(db) -> Entitlements:
    """Entitlements of the signed-in user for this request, cached on flask.g."""
    if g.get("user") is None:
        raise RuntimeError("entitlements.current() requires a signed-in user")
    if getattr(g, "entitlements", None) is None:
        g.entitlements = resolve(db, g.user)
    return g.entitlements


# ── Quotas ───────────────────────────────────────────────────────────
def consume(db, ent: Entitlements, metric: str = "scans", limit: int | None = None) -> bool:
    """
    Atomically count one unit of usage. Returns False (and counts nothing)
    when the daily limit is reached. Safe under concurrent requests: the
    limit check and the increment happen in a single UPDATE statement.
    """
    limit = ent.scans_per_day if limit is None else limit
    params = {"s": ent.quota_subject, "m": metric, "d": utcnow().date(), "lim": limit}
    db.execute(text(
        "INSERT IGNORE INTO usage_counters (subject, metric, period_date, count) "
        "VALUES (:s, :m, :d, 0)"
    ), params)
    if limit == UNLIMITED:
        db.execute(text(
            "UPDATE usage_counters SET count = count + 1 "
            "WHERE subject = :s AND metric = :m AND period_date = :d"), params)
        db.commit()
        return True
    result = db.execute(text(
        "UPDATE usage_counters SET count = count + 1 "
        "WHERE subject = :s AND metric = :m AND period_date = :d AND count < :lim"), params)
    db.commit()
    return result.rowcount == 1


def used_today(db, ent: Entitlements, metric: str = "scans") -> int:
    return db.scalar(text(
        "SELECT count FROM usage_counters WHERE subject = :s AND metric = :m AND period_date = :d"
    ), {"s": ent.quota_subject, "m": metric, "d": utcnow().date()}) or 0


def quota_summary(db, ent: Entitlements) -> dict:
    return {"used": used_today(db, ent), "limit": ent.scans_per_day, "plan": ent.plan_code}
