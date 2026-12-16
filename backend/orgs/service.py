"""
Organizations (e.g. City University, cityuniversity.edu.pk).

1. An official registers the organization (creating their own account at the
   same time), verifies the domain via DNS, and a platform admin approves it.
2. The official adds members by email. Each member receives an activation
   link, sets a password (or uses Google), then signs in at /org/login.
3. Once the organization is active, only listed members with that domain can
   sign in; nobody else can register an account on the domain.
Individuals with any other email keep using the regular sign-in.
"""

import re
import secrets
from datetime import timedelta

import dns.exception
import dns.resolver
from sqlalchemy import func, select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import aliased

from auth import mailer
from auth.entitlements import _live_subscription
from auth.security import hash_password, hash_token, new_token, normalize_email, password_problem
from auth.service import AuthError, _issue_verification, audit
from auth.sessions import revoke_all_for_user
from db.database import utcnow
from db.models import AuditLog, AuthToken, Organization, OrgDomain, OrgMembership, User

TXT_HOST_PREFIX = "_scamvex"
TXT_VALUE_PREFIX = "scamvex-verify="
ORG_NAME_MIN, ORG_NAME_MAX = 2, 120
ACTIVATION_TTL = timedelta(days=7)
MAX_EMAILS_PER_REQUEST = 500

# Consumer mailbox providers: nobody may register these as an organization.
PUBLIC_EMAIL_DOMAINS = {
    "gmail.com", "googlemail.com", "outlook.com", "hotmail.com", "live.com", "msn.com",
    "icloud.com", "me.com", "mac.com", "aol.com", "proton.me", "protonmail.com", "pm.me",
    "gmx.com", "gmx.net", "mail.com", "zoho.com", "zohomail.com", "yandex.com", "yandex.ru",
    "tutanota.com", "tuta.io", "hey.com", "fastmail.com", "inbox.com", "rediffmail.com",
    "qq.com", "163.com", "126.com", "naver.com", "mail.ru", "rocketmail.com", "ymail.com",
}
_PUBLIC_PREFIXES = ("yahoo.", "hotmail.", "outlook.", "live.", "gmx.", "yandex.", "web.")


class OrgError(Exception):
    def __init__(self, message: str, status: int = 400):
        super().__init__(message)
        self.message, self.status = message, status


# ── Helpers ──────────────────────────────────────────────────────────
def email_domain(email: str) -> str:
    return email.rsplit("@", 1)[-1].lower()


def is_public_domain(domain: str) -> bool:
    return domain in PUBLIC_EMAIL_DOMAINS or domain.startswith(_PUBLIC_PREFIXES)


def membership_of(db, user: User):
    """(membership, organization) for user, or (None, None)."""
    row = db.execute(
        select(OrgMembership, Organization)
        .join(Organization, Organization.id == OrgMembership.org_id)
        .where(OrgMembership.user_id == user.id)
    ).first()
    return (row[0], row[1]) if row else (None, None)


def managing_org(db, domain: str):
    """The ACTIVE organization that owns a verified domain, if any."""
    return db.scalar(
        select(Organization).join(OrgDomain, OrgDomain.org_id == Organization.id)
        .where(OrgDomain.verified_domain == domain, Organization.status == "active")
    )


def seats_used(db, org_id: int) -> int:
    return db.scalar(select(func.count()).select_from(OrgMembership)
                     .where(OrgMembership.org_id == org_id))


def _require_role(db, user: User, roles=("owner", "admin")):
    membership, org = membership_of(db, user)
    if membership is None or membership.status != "active":
        raise OrgError("You are not a member of an organization.", 404)
    if membership.org_role not in roles:
        raise OrgError("Only organization owners and admins can do that.", 403)
    return membership, org


def _unique_slug(db, name: str) -> str:
    base = re.sub(r"[^a-z0-9]+", "-", name.lower()).strip("-")[:48] or "org"
    slug, n = base, 1
    while db.scalar(select(Organization.id).where(Organization.slug == slug)):
        n += 1
        slug = f"{base}-{n}"
    return slug


def _org_audit(db, actor_id, action, org: Organization, **meta):
    audit(db, action, actor_id, "organization", org.id, org=org.name, **meta)


# ── Sign-in rules (called from password and Google sign-in) ──────────
def check_login(db, user: User, context: str) -> None:
    """
    Enforce which login page an account uses.
      context "org":        organization members only
      context "individual": everyone else; never accounts on a domain an
                            active organization manages
    Raises AuthError. Called only after the password (or Google) succeeded.
    """
    membership, org = membership_of(db, user)
    if context == "org":
        if user.is_admin or membership is None:
            raise AuthError("This account is not part of an organization. "
                            "Use the regular sign-in.", 403, "use_regular_login")
        if membership.status != "active":
            raise AuthError("Activate your account first, using the link your "
                            "organization sent you.", 403, "activation_required")
        return
    if user.is_admin:
        return
    if membership is not None:
        raise AuthError("This is an organization account. Use Organization sign-in.",
                        403, "use_org_login")
    managed = managing_org(db, email_domain(user.email))
    if managed is not None:
        raise AuthError(f"Accounts on {email_domain(user.email)} are managed by {managed.name}. "
                        "Ask your organization's administrator to add you.", 403, "org_managed")


def check_signup_allowed(db, email: str) -> None:
    """Individual sign-up is closed on domains an active organization manages."""
    managed = managing_org(db, email_domain(email))
    if managed is not None:
        raise AuthError(f"Accounts on {email_domain(email)} are managed by {managed.name}. "
                        "Ask your organization's administrator to add you.", 403, "org_managed")


# ── Organization registration ────────────────────────────────────────
def register(db, *, name, email=None, password=None, current_user: User = None) -> dict:
    """
    Register an organization. An official who is not signed in gives their
    work email and a password (their account is created and must be
    verified); a signed-in individual registers with their existing account.
    """
    if current_user is not None:
        if current_user.is_admin:
            raise OrgError("Platform admin accounts cannot register an organization.", 403)
        if current_user.email_verified_at is None:
            raise OrgError("Verify your email address first.", 403)
        if membership_of(db, current_user)[0] is not None:
            raise OrgError("You already belong to an organization.", 409)
        email = current_user.email
    else:
        email = normalize_email(email)
        if email is None:
            raise OrgError("Enter a valid official email address.")

    # Eligibility first: no name would fix these.
    domain = email_domain(email)
    if is_public_domain(domain):
        raise OrgError(f"{domain} is a public email provider. Use your organization's "
                       "official email address (e.g. name@youruniversity.edu.pk).")
    owner_name = db.scalar(select(Organization.name).join(OrgDomain, OrgDomain.org_id == Organization.id)
                           .where(OrgDomain.verified_domain == domain))
    if owner_name:
        raise OrgError(f"{domain} is already registered by {owner_name}.", 409)

    name = name.strip() if isinstance(name, str) else ""
    if not ORG_NAME_MIN <= len(name) <= ORG_NAME_MAX:
        raise OrgError(f"Organization name must be {ORG_NAME_MIN}–{ORG_NAME_MAX} characters.")

    user = current_user
    if user is None:
        if db.scalar(select(User.id).where(User.email == email)):
            raise OrgError("An account already exists for this email. Sign in with it first, "
                           "then register your organization.", 409)
        problem = password_problem(password, email)
        if problem:
            raise OrgError(problem)
        user = User(email=email, password_hash=hash_password(password), status="pending")
        db.add(user)
        db.flush()
        audit(db, "register.created", user.id, "user", user.id, via="org_registration")

    org = Organization(name=name, slug=_unique_slug(db, name), created_by=user.id, status="pending")
    db.add(org)
    db.flush()
    db.add(OrgMembership(org_id=org.id, user_id=user.id, org_role="owner", status="active"))
    db.add(OrgDomain(org_id=org.id, domain=domain, verification_token=secrets.token_hex(16)))
    _org_audit(db, user.id, "org.registered", org, domain=domain)
    if current_user is None:
        _issue_verification(db, user)          # commits and emails the official
    db.commit()
    return {"needs_email_verification": current_user is None, "email": email}


def cancel_registration(db, user: User) -> None:
    _, org = _require_role(db, user, roles=("owner",))
    if org.status not in ("pending", "rejected"):
        raise OrgError("Only a pending or rejected registration can be cancelled.", 409)
    if _live_subscription(db, org_id=org.id) is not None:
        raise OrgError("This organization has a plan. Contact support to close it.", 409)
    _org_audit(db, user.id, "org.cancelled", org)
    db.delete(org)       # domains and memberships cascade
    db.commit()


# ── Domain verification (DNS TXT) ────────────────────────────────────
def lookup_txt(hostname: str) -> list[str]:
    """TXT strings at hostname. Raises dns.exception.DNSException on failure."""
    resolver = dns.resolver.Resolver()
    resolver.lifetime = 5.0
    answer = resolver.resolve(hostname, "TXT")
    return [b"".join(r.strings).decode("utf-8", "replace") for r in answer]


def txt_record(domain_row: OrgDomain) -> dict:
    return {"host": f"{TXT_HOST_PREFIX}.{domain_row.domain}",
            "value": f"{TXT_VALUE_PREFIX}{domain_row.verification_token}"}


def _mark_verified(db, org: Organization, domain_row: OrgDomain, method: str, actor_id) -> None:
    domain_row.verified_at = utcnow()
    domain_row.verified_by = method
    try:
        db.flush()
    except IntegrityError:
        db.rollback()
        raise OrgError(f"{domain_row.domain} has already been verified by another organization.", 409)
    _org_audit(db, actor_id, "org.domain_verified", org, domain=domain_row.domain, method=method)


def check_domain(db, user: User) -> dict:
    _, org = _require_role(db, user)
    domain_row = db.scalar(select(OrgDomain).where(OrgDomain.org_id == org.id))
    if domain_row is None:
        raise OrgError("This organization has no domain to verify.", 404)
    if domain_row.verified_at:
        return {"verified": True, "message": "Domain already verified."}

    record = txt_record(domain_row)
    domain_row.last_checked_at = utcnow()
    try:
        values = lookup_txt(record["host"])
    except dns.resolver.NXDOMAIN:
        db.commit()
        return {"verified": False, "message": f"No DNS record found at {record['host']} yet."}
    except dns.resolver.NoAnswer:
        db.commit()
        return {"verified": False, "message": f"{record['host']} exists but has no TXT record."}
    except dns.exception.DNSException:
        db.commit()
        return {"verified": False, "message": "DNS lookup failed. Try again in a minute."}

    if record["value"] not in (v.strip() for v in values):
        db.commit()
        return {"verified": False,
                "message": "A TXT record was found but its value doesn't match. "
                           "Check for typos or extra quotes; DNS changes can take up to an hour."}
    _mark_verified(db, org, domain_row, "dns", user.id)
    db.commit()
    return {"verified": True, "message": "Domain verified."}


# ── Members: adding, activation, removal ─────────────────────────────
def _issue_activation(db, user: User, org: Organization) -> None:
    db.execute(update(AuthToken)
               .where(AuthToken.user_id == user.id, AuthToken.purpose == "org_activation",
                      AuthToken.used_at.is_(None))
               .values(used_at=utcnow()))
    raw, digest = new_token()
    db.add(AuthToken(user_id=user.id, purpose="org_activation", token_hash=digest,
                     expires_at=utcnow() + ACTIVATION_TTL))
    link = f"{mailer.base_url()}/org/activate?token={raw}"
    mailer.send_email(
        user.email, f"You've been added to {org.name} on ScamVex AI",
        f"{org.name} has given you access to ScamVex AI.\n\n"
        f"Activate your account and choose a password:\n\n{link}\n\n"
        f"This link expires in {ACTIVATION_TTL.days} days. Afterwards, sign in at "
        f"{mailer.base_url()}/org/login",
    )


def _parse_emails(raw) -> list[str]:
    if isinstance(raw, str):
        raw = re.split(r"[\s,;]+", raw)
    if not isinstance(raw, list):
        raise OrgError("Provide a list of email addresses.")
    seen, out = set(), []
    for item in raw:
        text = item.strip().lower() if isinstance(item, str) else ""
        if text and text not in seen:
            seen.add(text)
            out.append(text)
    if not out:
        raise OrgError("No email addresses provided.")
    if len(out) > MAX_EMAILS_PER_REQUEST:
        raise OrgError(f"Add at most {MAX_EMAILS_PER_REQUEST} addresses at a time.")
    return out


def add_members(db, actor: User, raw_emails) -> dict:
    _, org = _require_role(db, actor)
    if org.status != "active":
        raise OrgError("Members can be added once ScamVex approves your organization.", 409)
    domains = set(db.scalars(select(OrgDomain.verified_domain).where(
        OrgDomain.org_id == org.id, OrgDomain.verified_domain.isnot(None))).all())
    if not domains:
        raise OrgError("Verify your domain before adding members.", 409)
    sub = _live_subscription(db, org_id=org.id)
    if sub is None:
        raise OrgError("Your organization has no active plan.", 409)

    used = seats_used(db, org.id)
    results = []
    for raw in _parse_emails(raw_emails):
        def skip(reason):
            results.append({"email": raw, "result": "skipped", "reason": reason})
        email = normalize_email(raw)
        if email is None:
            skip("not a valid email address"); continue
        if email_domain(email) not in domains:
            skip(f"not an address on {', '.join(sorted(domains))}"); continue
        user = db.scalar(select(User).where(User.email == email))
        if user is not None:
            m, other = membership_of(db, user)
            if user.is_admin:
                skip("platform admin account"); continue
            if m is not None:
                skip("already a member" if other.id == org.id else "belongs to another organization"); continue
            if user.status == "disabled":
                skip("account blocked by ScamVex"); continue
        if used >= sub.seats:
            skip("no seats left"); continue

        now = utcnow()
        if user is not None and user.status == "active" and user.email_verified_at is not None:
            # Already proved they own this mailbox: add directly, keep their password.
            db.add(OrgMembership(org_id=org.id, user_id=user.id, org_role="member",
                                 status="active", added_by=actor.id))
            revoke_all_for_user(db, user.id)    # they now sign in on the organization page
            mailer.send_email(user.email, f"You've been added to {org.name} on ScamVex AI",
                              f"{org.name} has added your account. From now on, sign in at "
                              f"{mailer.base_url()}/org/login with your existing password.")
            results.append({"email": email, "result": "added"})
        else:
            if user is None:
                user = User(email=email, password_hash=None, status="pending")
                db.add(user)
                db.flush()
            else:
                # Unverified account: whoever set its password never proved ownership.
                user.password_hash = None
                user.password_changed_at = now
                revoke_all_for_user(db, user.id)
            db.add(OrgMembership(org_id=org.id, user_id=user.id, org_role="member",
                                 status="invited", added_by=actor.id, invited_at=now))
            db.flush()
            _issue_activation(db, user, org)
            results.append({"email": email, "result": "invited"})
        used += 1
        _org_audit(db, actor.id, "org.member_added", org, email=email)
    db.commit()
    return {"added": sum(r["result"] != "skipped" for r in results), "results": results}


def _member(db, org: Organization, public_id: str):
    row = db.execute(
        select(OrgMembership, User).join(User, User.id == OrgMembership.user_id)
        .where(OrgMembership.org_id == org.id, User.public_id == public_id)
    ).first()
    if row is None:
        raise OrgError("Member not found.", 404)
    return row


def resend_invite(db, actor: User, public_id: str) -> None:
    _, org = _require_role(db, actor)
    membership, user = _member(db, org, public_id)
    if membership.status != "invited":
        raise OrgError("This member has already activated their account.", 409)
    membership.invited_at = utcnow()
    _issue_activation(db, user, org)
    _org_audit(db, actor.id, "org.invite_resent", org, email=user.email)
    db.commit()


def request_activation(db, email_raw) -> None:
    """Self-service resend from the organization login page (generic response)."""
    email = normalize_email(email_raw)
    user = db.scalar(select(User).where(User.email == email)) if email else None
    if user is None:
        return
    membership, org = membership_of(db, user)
    if membership is not None and membership.status == "invited":
        _issue_activation(db, user, org)
        db.commit()


def _activation_token(db, raw: str, lock: bool = False):
    if not raw or len(raw) > 128:
        return None
    stmt = select(AuthToken).where(AuthToken.token_hash == hash_token(raw),
                                   AuthToken.purpose == "org_activation")
    token = db.scalar(stmt.with_for_update() if lock else stmt)
    if token is None or token.used_at is not None or token.expires_at <= utcnow():
        return None
    return token


def activation_info(db, raw: str):
    token = _activation_token(db, raw)
    if token is None:
        return None
    user = db.get(User, token.user_id)
    membership, org = membership_of(db, user)
    if membership is None or membership.status != "invited":
        return None
    return {"email": user.email, "org": org.name}


def activate(db, raw: str, password) -> User:
    token = _activation_token(db, raw, lock=True)
    if token is None:
        raise OrgError("This activation link is invalid, already used, or expired. "
                       "Request a new one from the organization sign-in page.", 400)
    user = db.get(User, token.user_id)
    membership, org = membership_of(db, user)
    if membership is None or membership.status != "invited":
        raise OrgError("This activation link is no longer valid.", 400)
    problem = password_problem(password, user.email)
    if problem:
        raise OrgError(problem)
    now = utcnow()
    token.used_at = now
    user.password_hash = hash_password(password)
    user.password_changed_at = now
    user.status = "active"
    user.email_verified_at = user.email_verified_at or now
    membership.status = "active"
    membership.joined_at = now
    _org_audit(db, user.id, "org.member_activated", org, email=user.email)
    return user


def activate_via_google(db, user: User) -> None:
    """Google verified the email: an invited member is activated without a password."""
    membership, org = membership_of(db, user)
    if membership is None or membership.status != "invited":
        return
    now = utcnow()
    membership.status = "active"
    membership.joined_at = now
    user.status = "active"
    user.email_verified_at = user.email_verified_at or now
    db.execute(update(AuthToken)
               .where(AuthToken.user_id == user.id, AuthToken.purpose == "org_activation",
                      AuthToken.used_at.is_(None)).values(used_at=now))
    _org_audit(db, user.id, "org.member_activated", org, email=user.email, method="google")


def remove_member(db, actor: User, public_id: str) -> None:
    actor_m, org = _require_role(db, actor)
    target_m, target = _member(db, org, public_id)
    if target.id == actor.id:
        raise OrgError("You cannot remove yourself.", 403)
    if target_m.org_role == "owner":
        raise OrgError("The owner cannot be removed.", 403)
    if target_m.org_role == "admin" and actor_m.org_role != "owner":
        raise OrgError("Only the owner can remove an admin.", 403)
    _org_audit(db, actor.id, "org.member_removed", org, email=target.email)
    if target_m.status == "invited" and target.password_hash is None and target.email_verified_at is None:
        db.delete(target)           # never activated: the placeholder account goes too
    else:
        db.delete(target_m)
        revoke_all_for_user(db, target.id)
    db.commit()


def set_role(db, actor: User, public_id: str, role) -> None:
    _, org = _require_role(db, actor, roles=("owner",))
    if role not in ("admin", "member"):
        raise OrgError("Role must be 'admin' or 'member'.")
    target_m, target = _member(db, org, public_id)
    if target_m.org_role == "owner":
        raise OrgError("The owner's role cannot be changed.", 403)
    if target_m.status != "active":
        raise OrgError("Members can be promoted after they activate their account.", 409)
    old = target_m.org_role
    target_m.org_role = role
    _org_audit(db, actor.id, "org.member_role", org, email=target.email, old=old, new=role)
    db.commit()


# ── Dashboard view ───────────────────────────────────────────────────
def _iso(dt):
    return dt.isoformat(timespec="seconds") + "Z" if dt else None


def dashboard(db, user: User) -> dict:
    membership, org = membership_of(db, user)
    if membership is None:
        domain = email_domain(user.email)
        return {"org": None, "email_domain": domain,
                "can_register": (not user.is_admin and not is_public_domain(domain)
                                 and user.email_verified_at is not None
                                 and managing_org(db, domain) is None)}

    manage = membership.org_role in ("owner", "admin")
    sub = _live_subscription(db, org_id=org.id)
    domain_row = db.scalar(select(OrgDomain).where(OrgDomain.org_id == org.id))
    view = {
        "org": {"name": org.name, "status": org.status, "created_at": _iso(org.created_at)},
        "my_role": membership.org_role, "can_manage": manage,
        "can_add_members": manage and org.status == "active" and sub is not None
                           and domain_row is not None and domain_row.verified_at is not None,
        "plan": ({"seats": sub.seats, "used": seats_used(db, org.id),
                  "ends": _iso(sub.current_period_end)} if sub else None),
        "domain": None,
    }
    if domain_row is not None:
        view["domain"] = {"domain": domain_row.domain, "verified": domain_row.verified_at is not None,
                          "verified_at": _iso(domain_row.verified_at),
                          "last_checked_at": _iso(domain_row.last_checked_at)}
        if manage and not domain_row.verified_at:
            view["domain"]["txt"] = txt_record(domain_row)
    if not manage:
        return view

    members = db.execute(
        select(OrgMembership, User).join(User, User.id == OrgMembership.user_id)
        .where(OrgMembership.org_id == org.id)
        .order_by(OrgMembership.org_role.desc(), OrgMembership.status, User.email)
    ).all()
    view["members"] = [{"id": u.public_id, "email": u.email, "role": m.org_role, "status": m.status,
                        "added_at": _iso(m.invited_at or m.joined_at),
                        "last_login_at": _iso(u.last_login_at)} for m, u in members]
    actor = aliased(User)
    events = db.execute(
        select(AuditLog, actor.email).outerjoin(actor, actor.id == AuditLog.actor_user_id)
        .where(AuditLog.target_type == "organization", AuditLog.target_id == str(org.id))
        .order_by(AuditLog.id.desc()).limit(50)
    ).all()
    view["activity"] = [{"at": _iso(a.created_at), "action": a.action, "actor": email,
                         "details": {k: v for k, v in (a.metadata_ or {}).items() if k != "org"} or None}
                        for a, email in events]
    return view
