"""
Cryptographic helpers: Argon2id password hashing, password policy,
breached-password check, and random tokens stored only as SHA-256 hashes.
"""

import hashlib
import ipaddress
import logging
import os
import re
import secrets

import requests
from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError

log = logging.getLogger(__name__)

# argon2-cffi defaults follow RFC 9106's recommended low-memory profile
# (Argon2id, t=3, m=64 MiB, p=4).
_hasher = PasswordHasher()

# Verified against when the email does not exist, so a login attempt takes
# the same time whether or not the account exists (prevents user enumeration).
_DUMMY_HASH = _hasher.hash(secrets.token_urlsafe(32))

PASSWORD_MIN = 12
PASSWORD_MAX = 128          # caps hashing cost for oversized inputs
EMAIL_MAX = 254
_EMAIL_RE = re.compile(r"^[^@\s]{1,64}@[^@\s]+\.[^@\s]{2,}$")


# ── Passwords ────────────────────────────────────────────────────────
def hash_password(password: str) -> str:
    return _hasher.hash(password)


def verify_password(password_hash: str | None, password: str) -> bool:
    """Constant-effort check. Pass None for unknown users."""
    try:
        return _hasher.verify(password_hash or _DUMMY_HASH, password) and password_hash is not None
    except (VerifyMismatchError, VerificationError, InvalidHashError):
        return False


def needs_rehash(password_hash: str) -> bool:
    """True when the stored hash uses weaker parameters than current defaults."""
    return _hasher.check_needs_rehash(password_hash)


def _is_breached(password: str) -> bool:
    """
    Have I Been Pwned range API (k-anonymity: only the first 5 characters of
    the SHA-1 hash leave the server). Fails open if the service is unreachable.
    """
    if os.getenv("AUTH_BREACH_CHECK", "1") != "1":
        return False
    digest = hashlib.sha1(password.encode("utf-8")).hexdigest().upper()
    prefix, suffix = digest[:5], digest[5:]
    try:
        resp = requests.get(
            f"https://api.pwnedpasswords.com/range/{prefix}",
            headers={"Add-Padding": "true", "User-Agent": "ScamVex-AI"},
            timeout=3,
        )
        resp.raise_for_status()
    except requests.RequestException as exc:
        log.warning("Breached-password check unavailable: %s", exc)
        return False
    for line in resp.text.splitlines():
        candidate, _, count = line.partition(":")
        if candidate == suffix and count.strip() not in ("", "0"):
            return True
    return False


def password_problem(password: str, email: str) -> str | None:
    """Return a user-facing reason the password is unacceptable, or None."""
    if not isinstance(password, str) or len(password) < PASSWORD_MIN:
        return f"Password must be at least {PASSWORD_MIN} characters."
    if len(password) > PASSWORD_MAX:
        return f"Password must be at most {PASSWORD_MAX} characters."
    if len(set(password)) < 4:
        return "Password is too repetitive."
    local_part = email.split("@")[0]
    if len(local_part) >= 4 and local_part.lower() in password.lower():
        return "Password must not contain your email name."
    if _is_breached(password):
        return "This password has appeared in a data breach. Please choose another."
    return None


# ── Email ────────────────────────────────────────────────────────────
def normalize_email(email) -> str | None:
    if not isinstance(email, str):
        return None
    email = email.strip().lower()
    if len(email) > EMAIL_MAX or not _EMAIL_RE.match(email):
        return None
    return email


# ── Tokens ───────────────────────────────────────────────────────────
def new_token() -> tuple[str, bytes]:
    """Return (raw token for the user, SHA-256 digest for the database)."""
    raw = secrets.token_urlsafe(32)
    return raw, hash_token(raw)


def hash_token(raw: str) -> bytes:
    return hashlib.sha256(raw.encode("utf-8")).digest()


# ── Network ──────────────────────────────────────────────────────────
def packed_ip(ip: str | None) -> bytes | None:
    """IP in the same binary form as MySQL INET6_ATON() (4 or 16 bytes)."""
    try:
        return ipaddress.ip_address(ip).packed if ip else None
    except ValueError:
        return None
