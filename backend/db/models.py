"""
ORM models mirroring schema_mariadb.sql / schema.sql.

The SQL file is the source of truth for constraints (CHECKs, unique rules,
foreign-key actions). These models map the same tables for application use;
`python -m db.check_db` verifies that the two stay in sync.
"""

from __future__ import annotations

import uuid
from datetime import date, datetime
from decimal import Decimal
from typing import Any, Optional

from sqlalchemy import JSON, Computed, ForeignKey, String, text
from sqlalchemy.dialects.mysql import (
    BIGINT, BINARY, DATETIME, ENUM, INTEGER, SMALLINT, VARBINARY,
)
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, relationship
from sqlalchemy.types import Boolean, Date, Numeric

# Reusable column types
ID = BIGINT(unsigned=True)
PLAN_ID = SMALLINT(unsigned=True)
TS = DATETIME(fsp=3)
NOW = text("CURRENT_TIMESTAMP(3)")


def new_public_id() -> str:
    return str(uuid.uuid4())


class Base(DeclarativeBase):
    pass


# ---------------------------------------------------------------------------
# Users
# ---------------------------------------------------------------------------
class User(Base):
    __tablename__ = "users"

    id: Mapped[int] = mapped_column(ID, primary_key=True, autoincrement=True)
    public_id: Mapped[str] = mapped_column(String(36), unique=True, default=new_public_id)
    email: Mapped[str] = mapped_column(String(254), unique=True)
    email_verified_at: Mapped[Optional[datetime]] = mapped_column(TS)
    password_hash: Mapped[Optional[str]] = mapped_column(String(255))   # NULL: Google-only account
    password_changed_at: Mapped[datetime] = mapped_column(TS, server_default=NOW)
    role: Mapped[str] = mapped_column(ENUM("user", "admin"), server_default="user")
    status: Mapped[str] = mapped_column(
        ENUM("pending", "active", "disabled"), server_default="pending"
    )
    failed_login_count: Mapped[int] = mapped_column(
        SMALLINT(unsigned=True), server_default=text("0")
    )
    locked_until: Mapped[Optional[datetime]] = mapped_column(TS)
    last_login_at: Mapped[Optional[datetime]] = mapped_column(TS)
    created_at: Mapped[datetime] = mapped_column(TS, server_default=NOW)
    updated_at: Mapped[datetime] = mapped_column(TS, server_default=NOW)

    # Deletes cascade in the database (ON DELETE CASCADE); the ORM must not
    # try to null out primary-key columns itself.
    membership: Mapped[Optional["OrgMembership"]] = relationship(
        back_populates="user", uselist=False, passive_deletes="all"
    )

    @property
    def is_admin(self) -> bool:
        return self.role == "admin"

    def __repr__(self) -> str:  # never include the hash or secrets
        return f"<User id={self.id} email={self.email!r} role={self.role} status={self.status}>"


class UserIdentity(Base):
    """External sign-in identity (e.g. Google), keyed on the provider's stable ID."""
    __tablename__ = "user_identities"

    id: Mapped[int] = mapped_column(ID, primary_key=True, autoincrement=True)
    user_id: Mapped[int] = mapped_column(ID, ForeignKey("users.id"))
    provider: Mapped[str] = mapped_column(String(32))
    subject: Mapped[str] = mapped_column(String(255))
    email_at_link: Mapped[Optional[str]] = mapped_column(String(254))
    created_at: Mapped[datetime] = mapped_column(TS, server_default=NOW)
    last_login_at: Mapped[Optional[datetime]] = mapped_column(TS)


# ---------------------------------------------------------------------------
# Organizations
# ---------------------------------------------------------------------------
class Organization(Base):
    __tablename__ = "organizations"

    id: Mapped[int] = mapped_column(ID, primary_key=True, autoincrement=True)
    public_id: Mapped[str] = mapped_column(String(36), unique=True, default=new_public_id)
    name: Mapped[str] = mapped_column(String(120))
    slug: Mapped[str] = mapped_column(String(64), unique=True)
    status: Mapped[str] = mapped_column(
        ENUM("pending", "active", "suspended", "rejected"), server_default="pending")
    reviewed_at: Mapped[Optional[datetime]] = mapped_column(TS)
    created_by: Mapped[int] = mapped_column(ID, ForeignKey("users.id"))
    created_at: Mapped[datetime] = mapped_column(TS, server_default=NOW)
    updated_at: Mapped[datetime] = mapped_column(TS, server_default=NOW)

    members: Mapped[list["OrgMembership"]] = relationship(back_populates="org", passive_deletes="all")


class OrgMembership(Base):
    __tablename__ = "org_memberships"

    org_id: Mapped[int] = mapped_column(ID, ForeignKey("organizations.id"), primary_key=True)
    user_id: Mapped[int] = mapped_column(ID, ForeignKey("users.id"), primary_key=True)
    org_role: Mapped[str] = mapped_column(
        ENUM("owner", "admin", "member"), server_default="member"
    )
    # invited: added by the organization, account not activated yet
    status: Mapped[str] = mapped_column(ENUM("invited", "active"), server_default="active")
    added_by: Mapped[Optional[int]] = mapped_column(ID)
    invited_at: Mapped[Optional[datetime]] = mapped_column(TS)
    joined_at: Mapped[datetime] = mapped_column(TS, server_default=NOW)

    org: Mapped[Organization] = relationship(back_populates="members")
    user: Mapped[User] = relationship(back_populates="membership")


class OrgDomain(Base):
    """Email domain claimed by an organization; usable once verified."""
    __tablename__ = "org_domains"

    id: Mapped[int] = mapped_column(ID, primary_key=True, autoincrement=True)
    org_id: Mapped[int] = mapped_column(ID, ForeignKey("organizations.id"))
    domain: Mapped[str] = mapped_column(String(253))
    verification_token: Mapped[str] = mapped_column(String(32))
    verified_at: Mapped[Optional[datetime]] = mapped_column(TS)
    verified_by: Mapped[Optional[str]] = mapped_column(ENUM("dns", "admin"))
    last_checked_at: Mapped[Optional[datetime]] = mapped_column(TS)
    created_at: Mapped[datetime] = mapped_column(TS, server_default=NOW)
    verified_domain: Mapped[Optional[str]] = mapped_column(
        String(253), Computed("verified_domain", persisted=True))


class OrgInvitation(Base):
    __tablename__ = "org_invitations"

    id: Mapped[int] = mapped_column(ID, primary_key=True, autoincrement=True)
    org_id: Mapped[int] = mapped_column(ID, ForeignKey("organizations.id"))
    email: Mapped[str] = mapped_column(String(254))
    org_role: Mapped[str] = mapped_column(ENUM("admin", "member"), server_default="member")
    token_hash: Mapped[bytes] = mapped_column(BINARY(32), unique=True)
    invited_by: Mapped[int] = mapped_column(ID, ForeignKey("users.id"))
    expires_at: Mapped[datetime] = mapped_column(TS)
    accepted_at: Mapped[Optional[datetime]] = mapped_column(TS)
    revoked_at: Mapped[Optional[datetime]] = mapped_column(TS)
    created_at: Mapped[datetime] = mapped_column(TS, server_default=NOW)


# ---------------------------------------------------------------------------
# Plans, subscriptions, payments
# ---------------------------------------------------------------------------
class Plan(Base):
    __tablename__ = "plans"

    id: Mapped[int] = mapped_column(PLAN_ID, primary_key=True, autoincrement=True)
    code: Mapped[str] = mapped_column(String(32), unique=True)
    name: Mapped[str] = mapped_column(String(64))
    scope: Mapped[str] = mapped_column(ENUM("user", "org"))
    is_active: Mapped[bool] = mapped_column(Boolean, server_default=text("1"))

    features: Mapped[list["PlanFeature"]] = relationship(back_populates="plan")


class PlanFeature(Base):
    __tablename__ = "plan_features"

    plan_id: Mapped[int] = mapped_column(PLAN_ID, ForeignKey("plans.id"), primary_key=True)
    feature_key: Mapped[str] = mapped_column(String(64), primary_key=True)
    value_int: Mapped[int] = mapped_column(INTEGER)   # 0/1 for flags, -1 = unlimited

    plan: Mapped[Plan] = relationship(back_populates="features")


SUBSCRIPTION_STATUSES = ("trialing", "active", "past_due", "canceled", "incomplete", "expired")


class Subscription(Base):
    __tablename__ = "subscriptions"

    id: Mapped[int] = mapped_column(ID, primary_key=True, autoincrement=True)
    plan_id: Mapped[int] = mapped_column(PLAN_ID, ForeignKey("plans.id"))
    user_id: Mapped[Optional[int]] = mapped_column(ID, ForeignKey("users.id"))
    org_id: Mapped[Optional[int]] = mapped_column(ID, ForeignKey("organizations.id"))
    status: Mapped[str] = mapped_column(ENUM(*SUBSCRIPTION_STATUSES))
    seats: Mapped[int] = mapped_column(INTEGER(unsigned=True), server_default=text("1"))
    current_period_start: Mapped[Optional[datetime]] = mapped_column(TS)
    current_period_end: Mapped[Optional[datetime]] = mapped_column(TS)
    cancel_at_period_end: Mapped[bool] = mapped_column(Boolean, server_default=text("0"))
    grace_until: Mapped[Optional[datetime]] = mapped_column(TS)
    provider: Mapped[Optional[str]] = mapped_column(String(32))
    provider_customer_id: Mapped[Optional[str]] = mapped_column(String(128))
    provider_subscription_id: Mapped[Optional[str]] = mapped_column(String(128))
    created_at: Mapped[datetime] = mapped_column(TS, server_default=NOW)
    updated_at: Mapped[datetime] = mapped_column(TS, server_default=NOW)
    # Generated by the database; never written by the app.
    live_owner_key: Mapped[Optional[str]] = mapped_column(
        String(40), Computed("live_owner_key", persisted=True)
    )

    plan: Mapped[Plan] = relationship()


class PaymentEvent(Base):
    __tablename__ = "payment_events"

    id: Mapped[int] = mapped_column(ID, primary_key=True, autoincrement=True)
    provider: Mapped[str] = mapped_column(String(32))
    event_id: Mapped[str] = mapped_column(String(128))
    event_type: Mapped[str] = mapped_column(String(64))
    payload: Mapped[dict[str, Any]] = mapped_column(JSON)
    received_at: Mapped[datetime] = mapped_column(TS, server_default=NOW)
    processed_at: Mapped[Optional[datetime]] = mapped_column(TS)
    error: Mapped[Optional[str]] = mapped_column(String(500))


# ---------------------------------------------------------------------------
# Authentication artefacts
# ---------------------------------------------------------------------------
class UserSession(Base):
    __tablename__ = "sessions"

    id: Mapped[int] = mapped_column(ID, primary_key=True, autoincrement=True)
    token_hash: Mapped[bytes] = mapped_column(BINARY(32), unique=True)
    user_id: Mapped[int] = mapped_column(ID, ForeignKey("users.id"))
    ip_address: Mapped[Optional[bytes]] = mapped_column(VARBINARY(16))
    user_agent: Mapped[Optional[str]] = mapped_column(String(255))
    created_at: Mapped[datetime] = mapped_column(TS, server_default=NOW)
    last_seen_at: Mapped[datetime] = mapped_column(TS, server_default=NOW)
    idle_expires_at: Mapped[datetime] = mapped_column(TS)
    abs_expires_at: Mapped[datetime] = mapped_column(TS)
    revoked_at: Mapped[Optional[datetime]] = mapped_column(TS)

    user: Mapped[User] = relationship()


class AuthToken(Base):
    __tablename__ = "auth_tokens"

    id: Mapped[int] = mapped_column(ID, primary_key=True, autoincrement=True)
    user_id: Mapped[int] = mapped_column(ID, ForeignKey("users.id"))
    purpose: Mapped[str] = mapped_column(ENUM("email_verify", "password_reset", "org_activation"))
    token_hash: Mapped[bytes] = mapped_column(BINARY(32), unique=True)
    expires_at: Mapped[datetime] = mapped_column(TS)
    used_at: Mapped[Optional[datetime]] = mapped_column(TS)
    created_at: Mapped[datetime] = mapped_column(TS, server_default=NOW)


class ApiKey(Base):
    __tablename__ = "api_keys"

    id: Mapped[int] = mapped_column(ID, primary_key=True, autoincrement=True)
    user_id: Mapped[int] = mapped_column(ID, ForeignKey("users.id"))
    org_id: Mapped[Optional[int]] = mapped_column(ID, ForeignKey("organizations.id"))
    name: Mapped[str] = mapped_column(String(64))
    key_prefix: Mapped[str] = mapped_column(String(12))
    key_hash: Mapped[bytes] = mapped_column(BINARY(32), unique=True)
    last_used_at: Mapped[Optional[datetime]] = mapped_column(TS)
    expires_at: Mapped[Optional[datetime]] = mapped_column(TS)
    revoked_at: Mapped[Optional[datetime]] = mapped_column(TS)
    created_at: Mapped[datetime] = mapped_column(TS, server_default=NOW)


# ---------------------------------------------------------------------------
# Usage, history, audit
# ---------------------------------------------------------------------------
class UsageCounter(Base):
    __tablename__ = "usage_counters"

    subject: Mapped[str] = mapped_column(String(40), primary_key=True)    # 'u:<id>' / 'o:<id>'
    metric: Mapped[str] = mapped_column(String(32), primary_key=True)
    period_date: Mapped[date] = mapped_column(Date, primary_key=True)
    count: Mapped[int] = mapped_column(INTEGER(unsigned=True), server_default=text("0"))


class Scan(Base):
    __tablename__ = "scans"

    id: Mapped[int] = mapped_column(ID, primary_key=True, autoincrement=True)
    user_id: Mapped[int] = mapped_column(ID, ForeignKey("users.id"))
    org_id: Mapped[Optional[int]] = mapped_column(ID, ForeignKey("organizations.id"))
    url: Mapped[str] = mapped_column(String(2048))
    final_url: Mapped[Optional[str]] = mapped_column(String(2048))
    risk_score: Mapped[Decimal] = mapped_column(Numeric(5, 2))
    threat_level: Mapped[str] = mapped_column(ENUM("LOW", "MEDIUM", "HIGH", "CRITICAL"))
    result: Mapped[Optional[dict[str, Any]]] = mapped_column(JSON)
    created_at: Mapped[datetime] = mapped_column(TS, server_default=NOW)


class AuditLog(Base):
    __tablename__ = "audit_log"

    id: Mapped[int] = mapped_column(ID, primary_key=True, autoincrement=True)
    actor_user_id: Mapped[Optional[int]] = mapped_column(ID)
    action: Mapped[str] = mapped_column(String(64))
    target_type: Mapped[Optional[str]] = mapped_column(String(32))
    target_id: Mapped[Optional[str]] = mapped_column(String(64))
    ip_address: Mapped[Optional[bytes]] = mapped_column(VARBINARY(16))
    metadata_: Mapped[Optional[dict[str, Any]]] = mapped_column("metadata", JSON)
    created_at: Mapped[datetime] = mapped_column(TS, server_default=NOW)
