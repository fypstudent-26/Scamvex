"""
Account operations. Routes stay thin; all security decisions live here.
"""

from dataclasses import dataclass
from datetime import timedelta

from flask import has_request_context, request
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError

from db.database import utcnow
from db.models import AuditLog, User

from .security import (
    hash_password, needs_rehash, normalize_email,
    packed_ip, password_problem, verify_password,
)

MAX_FAILED_LOGINS = 5
LOCKOUT_DURATION = timedelta(minutes=15)


class AuthError(Exception):
    def __init__(self, message: str, status: int = 400, code: str = "invalid"):
        super().__init__(message)
        self.message, self.status, self.code = message, status, code


# Same message for unknown email, wrong password, locked or disabled account,
# so responses never reveal whether an account exists.
INVALID_LOGIN = AuthError(
    "Invalid email or password. Repeated failures temporarily lock the account.",
    401, "invalid_credentials",
)


def audit(db, action: str, actor_id: int | None = None, target_type: str | None = None,
          target_id=None, **metadata) -> None:
    db.add(AuditLog(
        actor_user_id=actor_id, action=action, target_type=target_type,
        target_id=str(target_id) if target_id is not None else None,
        ip_address=packed_ip(request.remote_addr) if has_request_context() else None,
        metadata_=metadata or None,
    ))


# ── Registration ─────────────────────────────────────────────────────
def register(db, email_raw, password) -> User:
    """Create and immediately activate a user account."""
    email = normalize_email(email_raw)
    if email is None:
        raise AuthError("Enter a valid email address.", 400, "invalid_email")
    problem = password_problem(password, email)
    if problem:
        raise AuthError(problem, 400, "weak_password")
    from orgs.service import check_signup_allowed    # local import: orgs depends on auth
    check_signup_allowed(db, email)

    existing = db.scalar(select(User).where(User.email == email))
    if existing is not None:
        audit(db, "register.existing_email", existing.id, "user", existing.id)
        db.commit()
        raise AuthError("An account with this email already exists. Please sign in.", 409, "email_exists")

    now = utcnow()
    user = User(
        email=email,
        password_hash=hash_password(password),
        status="active",
        email_verified_at=now,
    )
    db.add(user)
    try:
        db.flush()
    except IntegrityError:          # concurrent registration with the same email
        db.rollback()
        raise AuthError("An account with this email already exists. Please sign in.", 409, "email_exists")
    audit(db, "register.created", user.id, "user", user.id)
    return user


# ── Login ────────────────────────────────────────────────────────────
@dataclass
class LoginResult:
    user: User


def authenticate(db, email_raw, password, context: str = "individual") -> LoginResult:
    """
    Password sign-in. context is "individual" (regular /login) or "org"
    (/org/login); each page only accepts its own kind of account.
    """
    email = normalize_email(email_raw)
    if email is None or not isinstance(password, str) or len(password) > 128:
        verify_password(None, "x")          # keep timing uniform
        raise INVALID_LOGIN

    user = db.scalar(select(User).where(User.email == email).with_for_update())
    now = utcnow()

    if user is None:
        verify_password(None, password)
        audit(db, "login.failed", reason="unknown_email")
        db.commit()
        raise INVALID_LOGIN

    if user.locked_until and user.locked_until > now:
        verify_password(None, password)
        audit(db, "login.blocked", user.id, "user", user.id, reason="locked")
        db.commit()
        raise INVALID_LOGIN

    if not verify_password(user.password_hash, password):
        user.failed_login_count += 1
        reason = "bad_password"
        if user.failed_login_count >= MAX_FAILED_LOGINS:
            user.locked_until = now + LOCKOUT_DURATION
            user.failed_login_count = 0
            reason = "locked_out"
        audit(db, "login.failed", user.id, "user", user.id, reason=reason)
        db.commit()
        raise INVALID_LOGIN

    # Correct password from here on: safe to be specific about account state.
    if user.status == "disabled":
        # Only reached with the correct password, so this reveals nothing
        # to someone guessing which accounts exist.
        audit(db, "login.blocked", user.id, "user", user.id, reason="blocked")
        db.commit()
        raise AuthError("This account has been blocked. Contact the administrator.",
                        403, "account_blocked")
    from orgs.service import check_login              # local import: orgs depends on auth
    try:
        check_login(db, user, context)
    except AuthError:
        audit(db, "login.blocked", user.id, "user", user.id, reason="wrong_login_page", context=context)
        db.commit()
        raise
    if needs_rehash(user.password_hash):
        user.password_hash = hash_password(password)
    user.failed_login_count = 0
    user.locked_until = None
    user.last_login_at = now
    audit(db, "login.success", user.id, "user", user.id, context=context)
    return LoginResult(user)
