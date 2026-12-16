from flask import Flask, request, jsonify, render_template, g
from dotenv import load_dotenv
import os
import requests
import joblib
import pandas as pd
from concurrent.futures import ThreadPoolExecutor, TimeoutError as FuturesTimeoutError

# Analysis modules
from analysis.url_features import extract_url_features
from analysis.ssl_checker import extract_domain_features
from analysis.html_parser import analyze_html
from analysis.js_detector import analyze_javascript

# Threat Intelligence APIs
from api.safe_browsing import check_safe_browsing
from api.phishtank import check_phishtank
from api.urlscan import check_urlscan
from api.virustotal import check_virustotal

# Utilities
from utils.validator import format_input, is_valid_url, is_safe_url
from utils.scorer import calculate_final_risk

# Accounts, sessions, plans
from extensions import limiter, csrf
from db import database
from db.models import Scan
from auth import init_auth, entitlements
from auth.decorators import login_required
from analysis.feature_report import build_breakdown
from admin import init_admin
from orgs import init_orgs

load_dotenv()

print("🚨🚨🚨 STARTING SCAMVEX AI ENGINE 🚨🚨🚨")

BASE_DIR     = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
template_dir = os.path.join(BASE_DIR, 'web', 'templates')
static_dir   = os.path.join(BASE_DIR, 'web', 'static')

app = Flask(__name__, template_folder=template_dir, static_folder=static_dir)
app.secret_key = os.getenv('FLASK_SECRET_KEY')
app.config['MAX_CONTENT_LENGTH']     = 64 * 1024   # reject oversized request bodies
app.config['RATELIMIT_STORAGE_URI']  = os.getenv('RATELIMIT_STORAGE_URI', 'memory://')

# ── Extensions: rate limiter, CSRF, database, auth ──────────
limiter.init_app(app)
csrf.init_app(app)
database.init_app(app)      # fails fast if MariaDB is unreachable
init_auth(app)
init_admin(app)
init_orgs(app)

# ── Trusted Domain Whitelist ────────────────────────────────
TRUSTED_DOMAINS = {
    "google.com", "www.google.com",
    "youtube.com", "www.youtube.com",
    "facebook.com", "www.facebook.com",
    "instagram.com", "www.instagram.com",
    "twitter.com", "www.twitter.com",
    "x.com", "www.x.com",
    "tiktok.com", "www.tiktok.com",
    "linkedin.com", "www.linkedin.com",
    "microsoft.com", "www.microsoft.com",
    "apple.com", "www.apple.com",
    "amazon.com", "www.amazon.com",
    "netflix.com", "www.netflix.com",
    "whatsapp.com", "www.whatsapp.com",
    "reddit.com", "www.reddit.com",
    "wikipedia.org", "www.wikipedia.org",
    "bing.com", "www.bing.com",
    "yahoo.com", "www.yahoo.com",
    "github.com", "www.github.com",
    "stackoverflow.com", "www.stackoverflow.com",
    "dropbox.com", "www.dropbox.com",
    "zoom.us", "www.zoom.us",
    "spotify.com", "www.spotify.com",
    "twitch.tv", "www.twitch.tv",
    "adobe.com", "www.adobe.com",
    "salesforce.com", "www.salesforce.com",
    "paypal.com", "www.paypal.com",
    "ebay.com", "www.ebay.com",
    "pinterest.com", "www.pinterest.com",
    "snapchat.com", "www.snapchat.com",
    "discord.com", "www.discord.com",
    "telegram.org", "www.telegram.org",
    "openai.com", "www.openai.com",
    "anthropic.com", "www.anthropic.com",
    "cloudflare.com", "www.cloudflare.com",
    "hec.gov.pk", "www.hec.gov.pk",
    "nadra.gov.pk", "www.nadra.gov.pk",
    "fbr.gov.pk", "www.fbr.gov.pk",
    "pta.gov.pk", "www.pta.gov.pk",
    "jazz.com.pk", "www.jazz.com.pk",
    "telenor.com.pk", "www.telenor.com.pk",
    "ufone.com", "www.ufone.com",
    "hbl.com", "www.hbl.com",
    "mcb.com.pk", "www.mcb.com.pk",
    "ubl.com.pk", "www.ubl.com.pk",
    "daraz.pk", "www.daraz.pk",
    "geo.tv", "www.geo.tv",
    "dawn.com", "www.dawn.com",
    "arynews.tv", "www.arynews.tv",
    "gogle.com", "www.gogle.com",  # Common typo for google.com

}

def is_trusted_domain(url):
    try:
        from urllib.parse import urlparse
        import tldextract
        parsed   = urlparse(url)
        hostname = parsed.netloc.lower().replace("www.", "")
        full     = parsed.netloc.lower()
        if full in TRUSTED_DOMAINS or hostname in TRUSTED_DOMAINS:
            return True
        extracted = tldextract.extract(url)
        root = f"{extracted.domain}.{extracted.suffix}".lower()
        return root in TRUSTED_DOMAINS
    except Exception:
        return False

# ── Safe API caller ─────────────────────────────────────────
# Wraps each threat API call in a thread with a hard timeout.
# If the API hangs (e.g. DNS failure on a dead phishing domain),
# the thread is abandoned after MAX_API_TIMEOUT seconds and a
# safe default is returned — preventing the entire request from hanging.

MAX_API_TIMEOUT = 8  # seconds per API call

def safe_api_call(fn, url, default):
    """
    Executes fn(url) in a thread pool with a hard timeout.
    Returns default dict if the call times out or raises any exception.
    This is the core fix for the getaddrinfo hang on CRITICAL URLs.
    """
    try:
        with ThreadPoolExecutor(max_workers=1) as executor:
            future = executor.submit(fn, url)
            return future.result(timeout=MAX_API_TIMEOUT)
    except FuturesTimeoutError:
        print(f"⚠️ API timeout ({MAX_API_TIMEOUT}s): {fn.__name__} — returning default")
        return default
    except Exception as e:
        print(f"⚠️ API error in {fn.__name__}: {e} — returning default")
        return default

# ── ML Model ────────────────────────────────────────────────
MODEL_PATH = os.path.join(os.path.dirname(__file__), 'model', 'phishing_model.pkl')
try:
    model = joblib.load(MODEL_PATH)
    print("✅ AI Model Loaded Successfully!")
except Exception as e:
    print(f"❌ Error loading model: {e}")
    model = None

# Feature order — must match train_model.py ALL_FEATURES exactly
FEATURE_NAMES = [
    'has_ip', 'url_length', 'count_at', 'count_dash', 'count_dot',
    'has_ssl', 'domain_age_days', 'has_hidden_iframe',
    'suspicious_form_action', 'has_right_click_disabled',
    'has_suspicious_redirect',
    'hostname_length', 'count_dir', 'entropy',
    'is_https', 'has_password_field', 'has_obfuscated_js',
]

@app.route('/')
def home():
    return render_template('index.html')

@app.route('/api/analyze', methods=['POST'])
@limiter.limit("10 per minute")
@login_required                 # every scan needs an account, including the Free plan
def analyze_url():
    data    = request.get_json(silent=True)
    raw_url = data.get('url', '') if isinstance(data, dict) else ''
    if not isinstance(raw_url, str):
        raw_url = ''

    # 1. Format & structural validation
    url = format_input(raw_url)
    if not is_valid_url(url):
        return jsonify({"error": "Invalid format. Please enter a valid URL or IP address."}), 400

    # 2. SSRF protection
    if not is_safe_url(url):
        return jsonify({"error": "Access denied: private, loopback, and reserved IP addresses are not permitted."}), 403

    # 3. Plan quota (counted only for valid, permitted targets)
    db  = database.get_session_factory()()
    ent = entitlements.current(db)
    if not entitlements.consume(db, ent):
        hint = "Upgrade your plan for a higher daily limit."

        return jsonify({
            "error": f"Daily scan limit reached ({ent.scans_per_day}). {hint}",
            "code":  "quota_exceeded",
            "quota": entitlements.quota_summary(db, ent),
        }), 429

    # 4. Whitelist shortcut
    if is_trusted_domain(url):
        return finish_scan(db, ent, {
            "status":       "success",
            "url_analyzed": url,
            "risk_score":   "0.0%",
            "threat_level": "LOW",
            "whitelisted":  True,
            "page_fetched": False,
            "features": {
                **extract_url_features(url),
                "is_https": 1, "has_ssl": 1, "ssl_issuer": "Trusted Domain",
                "domain_age_days": 3650,
                "has_hidden_iframe": 0, "has_password_field": 0, "has_obfuscated_js": 0,
                "suspicious_form_action": 0, "has_suspicious_download": 0,
                "has_right_click_disabled": 0, "has_suspicious_redirect": 0,
                "is_google_flagged": 0, "is_phishtank_flagged": 0,
                "urlscan_malicious_votes": 0, "virustotal_malicious_votes": 0,
            }
        })

    # 5. Fetch HTML — with SSRF re-check after redirect
    html_content = ""
    try:
        headers  = {'User-Agent': 'Mozilla/5.0'}
        response = requests.get(url, headers=headers, timeout=6)
        url      = response.url

        # Re-validate after redirect — attackers can redirect public→private
        if not is_safe_url(url):
            return jsonify({"error": "Access denied: redirect destination is a private or reserved address."}), 403

        if response.status_code == 200:
            html_content = response.text

    except requests.exceptions.ConnectionError as e:
        # DNS resolution failure on the target URL itself — still run API checks
        # This is normal for taken-down phishing domains
        print(f"⚠️ Connection error fetching {url}: {e} — continuing with API checks only")

    except requests.exceptions.Timeout:
        print(f"⚠️ Timeout fetching {url} — continuing with API checks only")

    except requests.RequestException as e:
        return jsonify({"error": "Target Offline: This URL does not exist or is currently unreachable."}), 404

    # 5. Static analysis (local — no network calls, always fast)
    url_features    = extract_url_features(url)
    domain_features = extract_domain_features(url)
    html_features   = analyze_html(html_content, url)
    js_features     = analyze_javascript(html_content, url)

    # 6. Threat Intelligence APIs — each wrapped in safe_api_call()
    # If any API's DNS fails or times out, it returns a safe default
    # instead of hanging the entire request thread.
    google_features     = safe_api_call(
        check_safe_browsing, url, {'is_google_flagged': 0}
    )
    phishtank_features  = safe_api_call(
        check_phishtank, url, {'is_phishtank_flagged': 0}
    )
    urlscan_features    = safe_api_call(
        check_urlscan, url, {'urlscan_malicious_votes': 0}
    )
    virustotal_features = safe_api_call(
        check_virustotal, url, {'virustotal_malicious_votes': 0}
    )

    # 7. Merge all features
    all_features = {
        **url_features, **domain_features, **html_features, **js_features,
        **google_features, **phishtank_features, **urlscan_features, **virustotal_features
    }

    # 8. ML Prediction
    ml_prob = 0
    if model:
        try:
            feature_vector = [all_features.get(f, 0) for f in FEATURE_NAMES]
            feature_df     = pd.DataFrame([feature_vector], columns=FEATURE_NAMES)
            probabilities  = model.predict_proba(feature_df)[0]
            ml_prob        = probabilities[1]
        except Exception as e:
            print(f"⚠️ ML prediction error: {e}")
            ml_prob = 0

    # 9. Risk scoring
    api_flags = [
        all_features.get('is_google_flagged', 0),
        all_features.get('is_phishtank_flagged', 0),
        all_features.get('urlscan_malicious_votes', 0),
        all_features.get('virustotal_malicious_votes', 0)
    ]
    final_results = calculate_final_risk(ml_prob, api_flags)

    # 10. Return response
    return finish_scan(db, ent, {
        "status":       "success",
        "page_fetched": bool(html_content),
        "url_analyzed": url,
        "risk_score":   f"{final_results['risk_percentage']}%",
        "threat_level": final_results['threat_level'],
        "whitelisted":  False,
        "features":     all_features
    })


def finish_scan(db, ent, payload):
    """Attach quota info, save history for signed-in users, return JSON."""
    if g.get('user') is not None:
        try:
            db.add(Scan(
                user_id      = g.user.id,
                org_id       = ent.org_id,
                url          = payload['url_analyzed'][:2048],
                risk_score   = float(str(payload['risk_score']).rstrip('%')),
                threat_level = payload['threat_level'],
                result       = payload.get('features'),
            ))
            db.commit()
        except Exception as e:      # history must never break a scan
            db.rollback()
            print(f"⚠️ Could not save scan history: {e}")
    payload['quota'] = entitlements.quota_summary(db, ent)
    # Detailed 17-feature breakdown: platform admins and organization members only
    if ent.plan_code in ('admin', 'org'):
        payload['feature_breakdown'] = build_breakdown(
            payload.get('features', {}),
            page_fetched=payload.get('page_fetched', False),
            whitelisted=payload.get('whitelisted', False),
        )
    return jsonify(payload)

if __name__ == '__main__':
    app.run(debug=False, port=5001)
