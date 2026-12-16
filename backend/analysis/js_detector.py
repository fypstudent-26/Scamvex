"""Script behaviour features: obfuscation, right-click blocking, forced redirects."""

import re

from bs4 import BeautifulSoup

from ._domains import is_external

_RIGHT_CLICK = [
    re.compile(r"oncontextmenu\s*=\s*[\"']?\s*(return\s+false|(event|e)\.preventDefault)", re.I),
    re.compile(r"addEventListener\(\s*[\"']contextmenu[\"']", re.I),
    re.compile(r"\.oncontextmenu\s*=", re.I),
    re.compile(r"\b(event|e|evt)\.button\s*===?\s*2\b", re.I),
    re.compile(r"\b(event|e|evt)\.which\s*===?\s*3\b", re.I),
]

_JS_REDIRECT = [
    re.compile(r"(?:window\.|document\.|top\.|self\.|parent\.)?location(?:\.href)?\s*=\s*[\"']([^\"']+)[\"']", re.I),
    re.compile(r"location\.(?:replace|assign)\(\s*[\"']([^\"']+)[\"']", re.I),
]

_PACKER = re.compile(r"eval\(\s*function\s*\(\s*p\s*,\s*a\s*,\s*c\s*,\s*k\s*,\s*e\s*,", re.I)
_EVAL_DECODE = re.compile(r"eval\s*\(\s*(atob|unescape|decodeURIComponent|String\.fromCharCode|window\.atob)\s*\(", re.I)
_WRITE_UNESCAPE = re.compile(r"document\.write\s*\(\s*(unescape|atob|decodeURIComponent)\s*\(", re.I)
_CHARCODE = re.compile(r"String\.fromCharCode\(\s*((?:\d+\s*,\s*){9,}\d+)\s*\)", re.I)
_ESCAPES = re.compile(r"\\x[0-9a-f]{2}|\\u[0-9a-f]{4}", re.I)
_BLOB = re.compile(r"[A-Za-z0-9+/=]{1500,}")


def _scripts(soup) -> str:
    """Inline script code plus inline event handlers (external files are not fetched)."""
    parts = [s.get_text() for s in soup.find_all("script") if not s.get("src")]
    for tag in soup.find_all(True):
        parts.extend(f'{k}="{v}"' for k, v in tag.attrs.items()
                     if k.lower().startswith("on") and isinstance(v, str))
    return "\n".join(parts)


def _is_obfuscated(code: str) -> bool:
    if _PACKER.search(code) or _EVAL_DECODE.search(code) or _WRITE_UNESCAPE.search(code):
        return True
    if _CHARCODE.search(code):                 # long character-code chains hide strings
        return True
    if len(_ESCAPES.findall(code)) >= 40:      # heavy \x / \u escaping
        return True
    return "eval(" in code and bool(_BLOB.search(code))


def _redirect_targets(soup, code: str) -> list[str]:
    targets = []
    for meta in soup.find_all("meta", attrs={"http-equiv": re.compile(r"^\s*refresh\s*$", re.I)}):
        match = re.search(r"url\s*=\s*['\"]?([^'\";]+)", meta.get("content") or "", re.I)
        if match:
            targets.append(match.group(1).strip())
    for pattern in _JS_REDIRECT:
        targets.extend(m.group(1) for m in pattern.finditer(code))
    return targets


def analyze_javascript(html_content, url=""):
    features = {"has_obfuscated_js": 0, "has_right_click_disabled": 0, "has_suspicious_redirect": 0}
    if not html_content:
        return features
    try:
        soup = BeautifulSoup(html_content, "html.parser")
        code = _scripts(soup)
    except Exception:
        soup, code = BeautifulSoup("", "html.parser"), html_content

    if _is_obfuscated(code):
        features["has_obfuscated_js"] = 1
    if any(p.search(code) for p in _RIGHT_CLICK):
        features["has_right_click_disabled"] = 1
    # Only redirects that leave the site (or use script/data URLs) are suspicious;
    # same-site navigation such as location.href = '/dashboard' is normal.
    for target in _redirect_targets(soup, code):
        if target.lower().startswith(("javascript:", "data:")) or is_external(target, url):
            features["has_suspicious_redirect"] = 1
            break
    return features
