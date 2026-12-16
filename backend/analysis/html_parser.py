"""Page structure features from the fetched HTML."""

import re

from bs4 import BeautifulSoup

from ._domains import is_external

DANGEROUS_EXTENSIONS = (".exe", ".bat", ".vbs", ".scr", ".apk", ".msi", ".cmd", ".jar", ".ps1")
_UNSAFE_ACTION_SCHEMES = ("mailto:", "javascript:", "data:", "about:blank")


def _pixels(value) -> int | None:
    match = re.fullmatch(r"\s*(\d+)\s*(px)?\s*", str(value or ""))
    return int(match.group(1)) if match else None


def _is_hidden_iframe(iframe) -> bool:
    style = re.sub(r"\s+", "", (iframe.get("style") or "").lower())
    if "display:none" in style or "visibility:hidden" in style:
        return True
    if iframe.has_attr("hidden"):
        return True
    width, height = _pixels(iframe.get("width")), _pixels(iframe.get("height"))
    # zero-size or 1x1 frames are invisible to the user
    return (width is not None and width <= 1) or (height is not None and height <= 1)


def analyze_html(html_content, url):
    """Hidden iframes, password fields, suspicious form targets, drive-by downloads."""
    features = {
        "has_hidden_iframe": 0,
        "has_password_field": 0,
        "suspicious_form_action": 0,
        "has_suspicious_download": 0,
    }
    if not html_content:
        return features
    try:
        soup = BeautifulSoup(html_content, "html.parser")

        if any(_is_hidden_iframe(f) for f in soup.find_all("iframe")):
            features["has_hidden_iframe"] = 1

        if soup.find("input", attrs={"type": lambda t: t and t.strip().lower() == "password"}):
            features["has_password_field"] = 1

        # A form is suspicious when it submits to another site or a non-web target.
        # (Empty or "#" actions submit to the same page and are normal.)
        for form in soup.find_all("form"):
            action = (form.get("action") or "").strip()
            if action.lower().startswith(_UNSAFE_ACTION_SCHEMES) or is_external(action, url):
                features["suspicious_form_action"] = 1
                break

        for link in soup.find_all("a", href=True):
            href = link["href"].lower().split("?")[0].split("#")[0]
            if href.endswith(DANGEROUS_EXTENSIONS) or (link.has_attr("download") and href.endswith(DANGEROUS_EXTENSIONS + (".zip", ".rar", ".iso"))):
                features["has_suspicious_download"] = 1
                break
    except Exception as exc:
        print(f"HTML parsing error: {exc}")
    return features
