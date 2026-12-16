"""Domain age (WHOIS) and SSL certificate checks."""

import socket
import ssl
from datetime import datetime, timezone
from urllib.parse import urlparse

import whois

from ._domains import is_ip_host, registered_domain


def _as_utc_naive(value):
    """WHOIS dates come as datetime (naive or aware), lists, or strings."""
    if isinstance(value, datetime):
        return value.astimezone(timezone.utc).replace(tzinfo=None) if value.tzinfo else value
    if isinstance(value, str):
        text = value.strip().replace("Z", "+00:00")
        for parse in (datetime.fromisoformat,
                      lambda s: datetime.strptime(s[:10], "%Y-%m-%d"),
                      lambda s: datetime.strptime(s[:11], "%d-%b-%Y")):
            try:
                return _as_utc_naive(parse(text))
            except ValueError:
                continue
    return None


def _domain_age_days(host: str):
    """(age_in_days or -1, note)."""
    if is_ip_host(host):
        return -1, "IP address: no domain registration to look up"
    domain = registered_domain(host)
    try:
        created = whois.whois(domain).creation_date
    except Exception as exc:                             # registry unreachable / blocked
        return -1, f"WHOIS lookup failed ({type(exc).__name__})"
    values = created if isinstance(created, list) else [created]
    dates = [d for d in (_as_utc_naive(v) for v in values) if d is not None]
    if not dates:
        return -1, "WHOIS record has no creation date"
    age = (datetime.now(timezone.utc).replace(tzinfo=None) - min(dates)).days
    if age < 0:
        return -1, "WHOIS creation date is in the future"
    return age, f"Registered {min(dates):%Y-%m-%d}"


def _ssl_status(host: str, port: int):
    """(has_valid_cert, issuer, note). The certificate must validate for the host."""
    ctx = ssl.create_default_context()
    try:
        with socket.create_connection((host, port), timeout=3.0) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as tls:
                cert = tls.getpeercert()
        issuer = dict(x[0] for x in cert.get("issuer", ()))
        return 1, issuer.get("organizationName", "Unknown"), "Valid certificate"
    except ssl.SSLCertVerificationError as exc:
        return 0, "None", f"Invalid certificate: {exc.verify_message or 'verification failed'}"
    except (ssl.SSLError, ConnectionError, socket.timeout, OSError) as exc:
        return 0, "None", f"No HTTPS service on port {port} ({type(exc).__name__})"


def extract_domain_features(url):
    """WHOIS domain age and SSL certificate details."""
    if not url.startswith(("http://", "https://")):
        url = "http://" + url
    parsed = urlparse(url)
    try:
        host = (parsed.hostname or "").lower()
        port = parsed.port if parsed.scheme == "https" and parsed.port else 443
    except ValueError:
        host, port = "", 443

    age, whois_note = _domain_age_days(host) if host else (-1, "No host")
    has_ssl, issuer, ssl_note = _ssl_status(host, port) if host else (0, "None", "No host")
    return {
        "domain_age_days": age,
        "has_ssl": has_ssl,
        "ssl_issuer": issuer,
        "whois_note": whois_note,
        "ssl_note": ssl_note,
    }
