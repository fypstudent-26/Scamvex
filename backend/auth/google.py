"""
"Continue with Google" (OpenID Connect, authorization-code flow with PKCE).

Authlib handles the protocol: state (CSRF), nonce (replay), PKCE, and
verification of Google's signed ID token (signature, issuer, audience,
expiry). This module decides what a verified Google identity may do here.

Linking rules:
- Accounts are matched on Google's permanent account ID ("sub"), never on email.
- An existing account with the same email is linked only if Google says the
  email is verified.
- Linking to a never-verified account wipes its password and sessions
  (prevents "account pre-hijacking": someone registering your email first).
- Admin accounts cannot use Google sign-in; blocked accounts stay blocked.

Enabled only when GOOGLE_CLIENT_ID and GOOGLE_CLIENT_SECRET are set.
"""

import os
from urllib.parse import urlencode, urlparse

import requests
from authlib.integrations.flask_client import OAuth, OAuthError
from flask import Blueprint, current_app, g, redirect, request, session
from sqlalchemy import select, update
from joserfc.errors import JoseError
from sqlalchemy.exc import IntegrityError

from db.database import get_session_factory, utcnow
from db.models import AuthToken, User, UserIdentity
from extensions import limiter

from . import sessions
from .mailer import base_url
from .routes import _safe_next
from .security import normalize_email
from .service import AuthError, audit

PROVIDER = "google"
GOOGLE_METADATA_URL = "https://accounts.google.com/.well-known/openid-configuration"
CALLBACK_PATH = "/auth/google/callback"

oauth = OAuth()
bp = Blueprint("google", __name__)

# Error codes passed back to /login; the page maps them to fixed messages,
# so nothing from the URL is ever displayed verbatim.
ERROR_MESSAGES = {
    "cancelled": "Google sign-in was cancelled.",
    "failed": "Google sign-in failed. Please try again.",
    "unverified": "Your Google account's email address is not verified.",
    "blocked": "This account has been blocked. Contact the administrator.",
    "admin": "Admin accounts must sign in with email and password.",
    "conflict": "This account is already linked to a different Google account.",
    "use_org_login": "This is an organization account. Use Organization sign-in.",
    "use_regular_login": "This account is not part of an organization. Use the regular sign-in.",
    "org_managed": "Your email domain is managed by an organization. Ask its administrator to add you.",
    "not_member": "This Google account's email is not on any organization's member list.",
    "activation_required": "Activate your account first, using the link your organization sent you.",
}


class GoogleSignInError(Exception):
    def __init__(self, code: str):
        super().__init__(code)
        self.code = code


def is_enabled() -> bool:
    return bool(os.getenv("GOOGLE_CLIENT_ID") and os.getenv("GOOGLE_CLIENT_SECRET"))


def init_google(app) -> None:
    @app.context_processor
    def _google_context():
        logo = os.path.join(app.static_folder, "img", "google-g.svg")
        return {"google_enabled": is_enabled(), "google_logo": os.path.exists(logo)}

    if not is_enabled():
        return
    oauth.init_app(app)
    oauth.register(
        PROVIDER,
        client_id=os.environ["GOOGLE_CLIENT_ID"],
        client_secret=os.environ["GOOGLE_CLIENT_SECRET"],
        server_metadata_url=GOOGLE_METADATA_URL,
        client_kwargs={"scope": "openid email profile", "code_challenge_method": "S256"},
    )
    app.register_blueprint(bp)


# ── Account rules ────────────────────────────────────────────────────
def sign_in_with_google(db, claims: dict, context: str = "individual") -> User:
    """
    Return the user for a verified Google identity, creating or linking as needed.
    context is "individual" (regular sign-in) or "org" (organization sign-in).
    """
    from orgs import service as orgs      # local import: orgs depends on auth
    subject = claims.get("sub")
    if not subject:
        raise GoogleSignInError("failed")
    now = utcnow()

    identity = db.scalar(
        select(UserIdentity)
        .where(UserIdentity.provider == PROVIDER, UserIdentity.subject == subject)
        .with_for_update()
    )
    if identity is not None:
        user = db.get(User, identity.user_id)
    else:
        email = normalize_email(claims.get("email"))
        if email is None or claims.get("email_verified") is not True:
            raise GoogleSignInError("unverified")

        user = db.scalar(select(User).where(User.email == email).with_for_update())
        if user is None:
            if context == "org":
                raise GoogleSignInError("not_member")
            if orgs.managing_org(db, orgs.email_domain(email)) is not None:
                raise GoogleSignInError("org_managed")
            user = User(email=email, password_hash=None, status="active",
                        email_verified_at=now, password_changed_at=now)
            db.add(user)
            db.flush()
            audit(db, "register.created", user.id, "user", user.id, method="google")
        else:
            if user.is_admin:
                audit(db, "login.blocked", user.id, "user", user.id, reason="admin_google")
                raise GoogleSignInError("admin")
            if db.scalar(select(UserIdentity.id).where(
                    UserIdentity.user_id == user.id, UserIdentity.provider == PROVIDER)):
                raise GoogleSignInError("conflict")
            if user.email_verified_at is None:
                # Whoever set this password never proved they own the email.
                user.password_hash = None
                user.password_changed_at = now
                sessions.revoke_all_for_user(db, user.id)
                db.execute(update(AuthToken)
                           .where(AuthToken.user_id == user.id, AuthToken.used_at.is_(None))
                           .values(used_at=now))
                user.email_verified_at = now
                if user.status == "pending":
                    user.status = "active"
            audit(db, "identity.linked", user.id, "user", user.id, provider=PROVIDER)

        identity = UserIdentity(user_id=user.id, provider=PROVIDER,
                                subject=subject, email_at_link=email)
        db.add(identity)

    if user.is_admin:
        audit(db, "login.blocked", user.id, "user", user.id, reason="admin_google")
        raise GoogleSignInError("admin")
    if user.status == "disabled":
        audit(db, "login.blocked", user.id, "user", user.id, reason="blocked", method="google")
        raise GoogleSignInError("blocked")
    orgs.activate_via_google(db, user)      # invited member: Google proved the mailbox
    if user.status != "active":
        raise GoogleSignInError("failed")
    try:
        orgs.check_login(db, user, context)
    except AuthError as err:
        audit(db, "login.blocked", user.id, "user", user.id, reason="wrong_login_page",
              context=context, method="google")
        raise GoogleSignInError(err.code)

    identity.last_login_at = now
    user.last_login_at = now
    user.failed_login_count = 0
    audit(db, "login.success", user.id, "user", user.id, method="google", context=context)
    return user


# ── Routes ───────────────────────────────────────────────────────────
def _login_redirect(code: str, context: str = "individual"):
    page = "/org/login" if context == "org" else "/login"
    return redirect(page + "?" + urlencode({"error": code}))


@bp.get("/auth/google")
@limiter.limit("20 per minute")
def start():
    nxt = _safe_next(request.args.get("next"))
    context = "org" if request.args.get("ctx") == "org" else "individual"
    canonical = urlparse(base_url())
    # The state cookie must live on the same host Google returns to.
    if request.host != canonical.netloc:
        return redirect(f"{base_url()}/auth/google?{urlencode({'next': nxt, 'ctx': context})}")
    session["google_next"] = nxt
    session["google_ctx"] = context
    try:
        return oauth.google.authorize_redirect(base_url() + CALLBACK_PATH)
    except (requests.RequestException, ValueError) as exc:   # discovery document unreachable
        current_app.logger.warning("Google sign-in unavailable: %r", exc)
        return _login_redirect("failed", context)


@bp.get(CALLBACK_PATH)
@limiter.limit("20 per minute")
def callback():
    nxt = _safe_next(session.pop("google_next", None))
    context = session.pop("google_ctx", "individual")
    if request.args.get("error"):
        return _login_redirect("cancelled" if request.args["error"] == "access_denied" else "failed", context)
    try:
        # Exchanges the code (with the PKCE verifier) and verifies the ID
        # token's signature, issuer, audience, expiry and nonce.
        token = oauth.google.authorize_access_token()
    except (OAuthError, JoseError) as exc:          # invalid state, code or token
        current_app.logger.warning("Google sign-in rejected: %r", exc)
        return _login_redirect("failed", context)
    except (requests.RequestException, ValueError, KeyError) as exc:   # Google unreachable / bad response
        current_app.logger.warning("Google sign-in error: %r", exc)
        return _login_redirect("failed", context)
    claims = token.get("userinfo") or {}

    db = get_session_factory()()
    try:
        user = sign_in_with_google(db, claims, context)
        sessions.revoke_current(db)
        raw = sessions.create_session(db, user)
        db.commit()
    except GoogleSignInError as err:
        db.commit()          # keep the audit entry
        return _login_redirect(err.code, context)
    except IntegrityError:   # simultaneous first sign-in for the same account
        db.rollback()
        return _login_redirect("failed", context)

    g.user = user
    response = redirect(nxt)
    sessions.set_cookie(response, raw)
    return response
