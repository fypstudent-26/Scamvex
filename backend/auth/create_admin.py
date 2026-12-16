"""
Administrator management (command line only, by design: a compromised
web session can never create new admins).

Run from the backend folder:
    python -m auth.create_admin admin@example.com                 create, or promote an existing user
    python -m auth.create_admin admin@example.com --set-password  set a new password for an admin
    python -m auth.create_admin admin@example.com --demote        back to a normal user
"""

import argparse
import getpass
import os
import sys

from dotenv import load_dotenv

_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
load_dotenv(os.path.join(_ROOT, ".env"))

from sqlalchemy import select  # noqa: E402

from db.database import session_scope, utcnow  # noqa: E402
from db.models import User  # noqa: E402

from .security import hash_password, normalize_email, password_problem  # noqa: E402
from .service import audit  # noqa: E402
from .sessions import revoke_all_for_user  # noqa: E402


def fail(message: str) -> None:
    print(f"\n[ERROR] {message}")
    sys.exit(1)


def ask_password(email: str) -> str:
    print("\nChoose a password for this admin (input is hidden).")
    print("Use a long, unique passphrase: it is the only thing protecting this account.")
    for _ in range(3):
        first = getpass.getpass("Password: ")
        problem = password_problem(first, email)
        if problem:
            print(f"  {problem}")
            continue
        if getpass.getpass("Repeat password: ") != first:
            print("  Passwords do not match.")
            continue
        return first
    fail("Too many attempts. Nothing was changed.")


def main() -> None:
    parser = argparse.ArgumentParser(description="Manage ScamVex AI administrators.")
    parser.add_argument("email")
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--set-password", action="store_true", help="set a new password for an admin")
    group.add_argument("--demote", action="store_true", help="remove admin rights")
    args = parser.parse_args()

    email = normalize_email(args.email)
    if not email:
        fail("Invalid email address.")

    with session_scope() as db:
        user = db.scalar(select(User).where(User.email == email))

        now = utcnow()
        if args.demote:
            if user is None or not user.is_admin:
                fail("That account is not an admin.")
            user.role = "user"
            revoke_all_for_user(db, user.id)
            audit(db, "admin.demoted", None, "user", user.id, via="cli")
            print(f"\n{email} is now a normal user. Their sessions were signed out.")
            return

        if args.set_password:
            if user is None or not user.is_admin:
                fail("That account is not an admin.")
            user.password_hash = hash_password(ask_password(email))
            user.password_changed_at = utcnow()
            user.failed_login_count = 0
            user.locked_until = None
            revoke_all_for_user(db, user.id)
            audit(db, "admin.password_set", None, "user", user.id, via="cli")
            print(f"\nPassword updated for {email}. Existing sessions were signed out.")
            return

        if user is None:
            print(f"\nCreating a new admin account for {email}.")
            user = User(email=email, password_hash=hash_password(ask_password(email)),
                        password_changed_at=now)
            db.add(user)
        else:
            if user.is_admin:
                fail("Already an admin. Use --set-password to change the password.")
            answer = input(f"\n{email} exists as a normal user. Promote to admin? [y/N] ")
            if answer.strip().lower() != "y":
                fail("Cancelled. Nothing was changed.")
            if not user.password_hash:
                print("This account signs in with Google only. Admins must use a password.")
                user.password_hash = hash_password(ask_password(email))
                user.password_changed_at = now

        user.role = "admin"
        user.status = "active"
        user.email_verified_at = user.email_verified_at or now
        user.failed_login_count = 0
        user.locked_until = None
        db.flush()
        revoke_all_for_user(db, user.id)   # existing sessions get admin's shorter lifetime on next login
        audit(db, "admin.created", None, "user", user.id, via="cli")

    print(f"\nDone. {email} can now sign in at /login and open the admin panel at /admin.")


if __name__ == "__main__":
    main()
