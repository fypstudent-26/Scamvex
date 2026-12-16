"""Domain helpers shared by the analysis modules."""

import ipaddress
from urllib.parse import urlparse

import tldextract

# Use the public-suffix snapshot bundled with tldextract: no network request
# at runtime, and no log noise when the list can't be downloaded.
_extract = tldextract.TLDExtract(suffix_list_urls=())


def hostname_of(url: str) -> str:
    if not url:
        return ""
    if "://" not in url and not url.startswith("//"):
        url = "http://" + url
    try:
        return (urlparse(url).hostname or "").lower()
    except ValueError:
        return ""


def is_ip_host(host: str) -> bool:
    """True for IPv4/IPv6 literals and numeric IPv4 forms (decimal, hex, octal)."""
    if not host:
        return False
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        pass
    if host.isdigit():                                   # http://3232235777/
        return int(host) < 2 ** 32
    if host.startswith("0x") and all(c in "0123456789abcdef" for c in host[2:]) and host[2:]:
        return True                                      # http://0xC0A80001/
    parts = host.split(".")
    if 1 < len(parts) <= 4 and all(p and (p.isdigit() or (p.startswith("0x") and len(p) > 2)) for p in parts):
        return True                                      # http://0x7f.0.0.1/
    return False


def registered_domain(url_or_host: str) -> str:
    """'login.bank.example.co.uk' -> 'example.co.uk'; IP hosts are returned as-is."""
    host = hostname_of(url_or_host) if ("/" in url_or_host or ":" in url_or_host) else url_or_host.lower()
    if is_ip_host(host):
        return host
    ext = _extract(host)
    if ext.suffix:
        return f"{ext.domain}.{ext.suffix}"
    # Unknown suffix (e.g. a TLD newer than the bundled list): use the last two labels
    return ".".join(host.split(".")[-2:])


def is_external(target: str, page_url: str) -> bool:
    """True when an absolute or protocol-relative link points to another registered domain."""
    target = (target or "").strip()
    if not (target.lower().startswith(("http://", "https://")) or target.startswith("//")):
        return False
    target_host = hostname_of(target)
    page_host = hostname_of(page_url)
    if not target_host or not page_host:
        return bool(target_host)
    return registered_domain(target_host) != registered_domain(page_host)
