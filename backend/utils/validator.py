import re
import socket
import ipaddress
import requests
from urllib.parse import urlparse


def format_input(user_input):
    """
    Checks if the user typed an IP address or naked domain.
    Defaults to modern HTTPS instead of legacy HTTP.
    """
    user_input = str(user_input).strip()
    if not re.match(r'^https?:\/\/', user_input):
        return 'https://' + user_input
    return user_input


_LABEL_RE = re.compile(r'^(?!-)[a-z0-9-]{1,63}(?<!-)$')
_TLD_RE   = re.compile(r'^(?:[a-z]{2,63}|xn--[a-z0-9-]{1,59})$')
MAX_URL_LENGTH = 2048


def is_valid_url(url):
    """
    Structural validation: http(s) scheme, no whitespace or control
    characters, and a host that is a valid IP address or domain name.
    Userinfo (user@host) is allowed on purpose: it is a common phishing
    trick (e.g. http://paypal.com@evil.example) that should be analyzed.
    """
    if not isinstance(url, str) or not url or len(url) > MAX_URL_LENGTH:
        return False
    if any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in url):
        return False
    try:
        result = urlparse(url)
        result.port                      # raises ValueError for an invalid port
    except ValueError:
        return False
    if result.scheme not in ('http', 'https') or not result.hostname:
        return False

    host = result.hostname
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        pass
    try:
        host = host.encode('idna').decode('ascii')   # internationalized domains
    except UnicodeError:
        return False
    labels = host.rstrip('.').split('.')
    if len(host) > 253 or len(labels) < 2:
        return False
    return all(_LABEL_RE.match(label) for label in labels) and bool(_TLD_RE.match(labels[-1]))


def is_safe_url(url):
    """
    SSRF Protection — blocks requests to private, loopback,
    link-local, and reserved IP ranges.

    Attackers can submit URLs like:
      - http://127.0.0.1        (loopback)
      - http://192.168.1.1      (private network)
      - http://169.254.169.254  (AWS/cloud metadata endpoint)
      - http://0.0.0.0          (wildcard)
      - http://10.0.0.1         (private network)

    This function resolves the hostname to its real IP address
    and blocks it if it falls into any protected range.

    Returns True  → URL is safe to fetch
    Returns False → URL targets an internal/reserved address
    """
    try:
        parsed   = urlparse(url)
        hostname = parsed.hostname

        # No hostname found — block it
        if not hostname:
            return False

        # Resolve hostname to IP address
        # If DNS resolution fails, we block it (fail-safe)
        try:
            ip_str = socket.gethostbyname(hostname)
        except socket.gaierror:
            return False

        ip = ipaddress.ip_address(ip_str)

        # Block every protected range
        if (
            ip.is_loopback        or  # 127.0.0.0/8  — localhost
            ip.is_private         or  # 10.x, 172.16.x, 192.168.x
            ip.is_link_local      or  # 169.254.x.x  — AWS metadata
            ip.is_reserved        or  # 240.0.0.0/4  — reserved
            ip.is_multicast       or  # 224.0.0.0/4  — multicast
            ip.is_unspecified         # 0.0.0.0
        ):
            return False

        return True

    except Exception:
        # Any unexpected error → block the request (fail-safe)
        return False


def is_reachable(url):
    """
    Acts as a 'Ping Check'. Tries to connect to the URL/IP.
    Returns True if the site is active, False if it is dead/offline.
    NOTE: Always call is_safe_url() before this function.
    """
    try:
        headers  = {'User-Agent': 'Mozilla/5.0'}
        response = requests.get(url, headers=headers, timeout=3, stream=True)
        return True
    except requests.RequestException:
        return False