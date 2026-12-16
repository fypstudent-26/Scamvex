"""
Human-readable breakdown of the 17 model features, shown to admins and
organization members after a scan.

Each feature becomes {key, label, value, display, status, note}, where status is
"ok", "warn", "risk" or "na" (not available). URL-length thresholds follow the
UCI phishing-websites research the model is based on.
"""

FEATURE_ORDER = [
    # URL structure
    "url_length", "hostname_length", "has_ip", "count_at", "count_dash",
    "count_dot", "count_dir", "entropy", "is_https",
    # Domain & certificate
    "has_ssl", "domain_age_days",
    # Page content
    "has_password_field", "suspicious_form_action", "has_hidden_iframe",
    # Scripts
    "has_obfuscated_js", "has_right_click_disabled", "has_suspicious_redirect",
]

GROUPS = [
    ("URL structure", FEATURE_ORDER[0:9]),
    ("Domain & certificate", FEATURE_ORDER[9:11]),
    ("Page content", FEATURE_ORDER[11:14]),
    ("Scripts", FEATURE_ORDER[14:17]),
]

PAGE_FEATURES = set(FEATURE_ORDER[11:17])


def _range(value, ok_max, warn_max):
    return "ok" if value <= ok_max else ("warn" if value <= warn_max else "risk")


def _flag(value, risk_status="risk"):
    return risk_status if value else "ok"


def _yes_no(value):
    return "Yes" if value else "No"


def _describe(key, v, f):
    """(label, display, status, note) for one feature."""
    if key == "url_length":
        return "URL length", f"{v} characters", _range(v, 53, 75), \
            "Long URLs are used to hide the real destination. Under 54 is typical."
    if key == "hostname_length":
        return "Hostname length", f"{v} characters", _range(v, 30, 50), \
            "Very long hostnames often imitate brands with extra words."
    if key == "has_ip":
        return "IP address instead of domain", _yes_no(v), _flag(v), \
            "Legitimate sites rarely send users to a raw IP address."
    if key == "count_at":
        return "'@' symbols", str(v), _flag(v), \
            "Browsers ignore everything before '@', a classic trick to fake the real site."
    if key == "count_dash":
        return "Hyphens", str(v), _range(v, 2, 4), \
            "Hyphenated look-alikes (secure-paypal-login) are common in phishing."
    if key == "count_dot":
        return "Dots", str(v), _range(v, 4, 6), \
            "Many dots usually mean deep subdomains that bury the real domain."
    if key == "count_dir":
        return "Path depth", f"{v} levels", _range(v, 4, 7), \
            "Deeply nested paths are typical of phishing kits on compromised hosts."
    if key == "entropy":
        return "Randomness (entropy)", f"{v:.2f} bits/char", _range(v, 4.5, 5.0), \
            "High randomness suggests auto-generated or obfuscated URLs."
    if key == "is_https":
        return "Uses HTTPS", _yes_no(v), _flag(not v, "warn"), \
            "Without HTTPS anything typed on the page travels unencrypted."
    if key == "has_ssl":
        return "Valid SSL certificate", _yes_no(v), _flag(not v), \
            f.get("ssl_note") or "Checks that the certificate is valid for this host."
    if key == "domain_age_days":
        if v is None or v < 0:
            return "Domain age", "Unknown", "na", f.get("whois_note") or "WHOIS information unavailable."
        years = f" (~{v / 365:.1f} years)" if v >= 365 else ""
        status = "risk" if v < 30 else ("warn" if v < 180 else "ok")
        return "Domain age", f"{v} days{years}", status, \
            "Most phishing domains are only days or weeks old. " + (f.get("whois_note") or "")
    if key == "has_password_field":
        return "Asks for a password", _yes_no(v), _flag(v, "warn"), \
            "Login pages are normal, but this is where stolen credentials are entered."
    if key == "suspicious_form_action":
        return "Form sends data elsewhere", _yes_no(v), _flag(v), \
            "A form submits to another website or a non-web target (e.g. mailto:)."
    if key == "has_hidden_iframe":
        return "Hidden iframe", _yes_no(v), _flag(v), \
            "Invisible frames can load other sites or malware without the user noticing."
    if key == "has_obfuscated_js":
        return "Obfuscated JavaScript", _yes_no(v), _flag(v), \
            "Code deliberately disguised (eval/packers/encoded strings) to evade scanners."
    if key == "has_right_click_disabled":
        return "Right-click disabled", _yes_no(v), _flag(v, "warn"), \
            "Blocks users from inspecting the page; common on phishing pages."
    if key == "has_suspicious_redirect":
        return "Redirects to another site", _yes_no(v), _flag(v), \
            "The page forwards visitors to a different domain via script or meta refresh."
    raise KeyError(key)


def build_breakdown(features: dict, *, page_fetched: bool, whitelisted: bool) -> dict:
    groups = []
    for title, keys in GROUPS:
        items = []
        for key in keys:
            value = features.get(key)
            if whitelisted and key not in FEATURE_ORDER[0:9]:
                items.append({"key": key, "label": _describe(key, 0, features)[0], "value": None,
                              "display": "Skipped", "status": "na",
                              "note": "Trusted domain: deeper checks were skipped."})
                continue
            if key in PAGE_FEATURES and not page_fetched:
                items.append({"key": key, "label": _describe(key, 0, features)[0], "value": None,
                              "display": "Not available", "status": "na",
                              "note": "The page could not be downloaded, so its content was not analyzed."})
                continue
            label, display, status, note = _describe(key, value if value is not None else 0, features)
            items.append({"key": key, "label": label, "value": value, "display": display,
                          "status": status, "note": note.strip()})
        groups.append({"title": title, "items": items})
    counts = {s: sum(i["status"] == s for g in groups for i in g["items"]) for s in ("ok", "warn", "risk", "na")}
    return {"total": len(FEATURE_ORDER), "counts": counts, "groups": groups}
