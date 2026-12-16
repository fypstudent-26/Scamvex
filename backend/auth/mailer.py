"""
Outgoing email. Development mode prints messages to the console so the
verification flow works without an SMTP server. Swap send_email() for a
real provider (SMTP / transactional email API) before production.
"""

import os


def base_url() -> str:
    # Links must never be built from the request's Host header: an attacker
    # could otherwise make the app email links that point to their domain.
    return os.getenv("APP_BASE_URL", "http://127.0.0.1:5001").rstrip("/")


def send_email(to: str, subject: str, body: str) -> None:
    banner = "=" * 64
    print(f"\n{banner}\n[DEV MAIL] To: {to}\nSubject: {subject}\n\n{body}\n{banner}\n", flush=True)


def send_verification(to: str, raw_token: str) -> None:
    link = f"{base_url()}/verify-email?token={raw_token}"
    send_email(
        to, "Verify your ScamVex AI account",
        f"Confirm your email address to activate your account:\n\n{link}\n\n"
        "This link expires in 24 hours. If you did not sign up, ignore this email.",
    )


def send_already_registered(to: str) -> None:
    send_email(
        to, "Sign-up attempt on ScamVex AI",
        "Someone tried to create an account with this email, but you already have one.\n"
        f"Sign in here: {base_url()}/login\n\n"
        "If this wasn't you, no action is needed.",
    )
