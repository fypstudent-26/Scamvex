"""Lexical URL features (no network access)."""

import math
from urllib.parse import urlparse

from ._domains import is_ip_host


def get_entropy(text):
    """Shannon entropy of a string (bits per character)."""
    if not text:
        return 0
    entropy = 0.0
    for ch in set(text):
        p = text.count(ch) / len(text)
        entropy -= p * math.log2(p)
    return round(entropy, 2)


def extract_url_features(url):
    """Extract lexical features from a URL."""
    if not url.startswith(("http://", "https://")):
        url = "http://" + url
    parsed = urlparse(url)
    try:
        host = (parsed.hostname or "").lower()       # excludes user@ and :port
    except ValueError:
        host = ""

    return {
        "url_length":      len(url),
        "hostname_length": len(host),
        "count_at":        url.count("@"),
        "count_dash":      url.count("-"),
        "count_dot":       url.count("."),
        "count_dir":       parsed.path.count("/"),
        "entropy":         get_entropy(url),
        "is_https":        1 if parsed.scheme == "https" else 0,
        # IP instead of a domain: IPv4, IPv6, and decimal/hex/octal encodings
        "has_ip":          1 if is_ip_host(host) else 0,
    }
