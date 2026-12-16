import os
import requests
from dotenv import load_dotenv

load_dotenv()

def check_safe_browsing(url):
    api_key = os.getenv('GOOGLE_SAFE_BROWSING_API_KEY')

    if not api_key:
        return {'is_google_flagged': 0}

    api_url = f"https://safebrowsing.googleapis.com/v4/threatMatches:find?key={api_key}"

    payload = {
        "client": {
            "clientId":      "scamvex-ai",
            "clientVersion": "1.0.0"
        },
        "threatInfo": {
            "threatTypes":      ["MALWARE", "SOCIAL_ENGINEERING", "UNWANTED_SOFTWARE"],
            "platformTypes":    ["ANY_PLATFORM"],
            "threatEntryTypes": ["URL"],
            "threatEntries":    [{"url": url}]
        }
    }

    try:
        response = requests.post(api_url, json=payload, timeout=5)
        data     = response.json()

        if 'matches' in data:
            return {'is_google_flagged': 1}
        else:
            return {'is_google_flagged': 0}

    except Exception:
        return {'is_google_flagged': 0}