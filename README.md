# ScamVex AI

> Multi-layer phishing and scam URL detection for individuals and organizations, combining machine learning, page and script analysis, and global threat-intelligence feeds behind a secure, plan-based account system.

ScamVex AI analyzes a URL in seconds and returns a risk score, a threat level, and the evidence behind it. Individuals sign up with any email; universities and companies register as **organizations** and manage their own members; platform **admins** run everything from a web console.

---

## Table of Contents

1. [Features](#1-features)
2. [Architecture](#2-architecture)
3. [Project Structure](#3-project-structure)
4. [Requirements](#4-requirements)
5. [Installation](#5-installation)
6. [Configuration Reference (`.env`)](#6-configuration-reference-env)
7. [Creating the First Admin](#7-creating-the-first-admin)
8. [Using ScamVex AI](#8-using-scamvex-ai)
9. [Organizations](#9-organizations)
10. [Admin Console](#10-admin-console)
11. [Sign in with Google (Optional)](#11-sign-in-with-google-optional)
12. [Plans and Limits](#12-plans-and-limits)
13. [How Detection Works](#13-how-detection-works)
14. [Security Model](#14-security-model)
15. [API Reference](#15-api-reference)
16. [Database and Migrations](#16-database-and-migrations)
17. [Troubleshooting](#17-troubleshooting)
18. [Known Limitations and Roadmap](#18-known-limitations-and-roadmap)
19. [Credits](#19-credits)

---

## 1. Features

**Detection**
- URL lexical analysis (length, entropy, special characters, IP-in-URL, subdomain depth)
- SSL certificate and WHOIS domain-age checks
- HTML analysis (hidden iframes, password fields, suspicious form targets, drive-by downloads)
- JavaScript behaviour analysis (obfuscation, forced redirects, right-click blocking)
- Threat intelligence: Google Safe Browsing, VirusTotal, PhishTank, URLScan.io
- Random Forest classifier and a combined risk score (LOW / MEDIUM / HIGH / CRITICAL)
- One-click reporting of dangerous URLs to Google Safe Browsing and VirusTotal
- **17-feature breakdown** for admins and organization members: every model signal with its value, a status (OK / Caution / Risk / N/A) and a plain-language explanation

**Accounts and plans**
- Email/password accounts with email verification, or **Continue with Google**
- Plans: **Free**, **Pro**, **Organization**; admins are unlimited
- Daily scan quotas enforced per plan; scans require signing in
- Scan history stored per user

**Organizations**
- Self-registration by an organization's official (e.g. a university registrar)
- Domain ownership proven with a DNS TXT record, then approved by a platform admin
- Officials add members by email or CSV upload; members activate via email link
- Dedicated organization sign-in page; only listed members of a registered domain can sign in

**Administration**
- Web admin console: users, subscriptions, plan limits, organizations, activity log
- Block/unblock users with a reason, grant/revoke subscriptions, approve organizations
- Command-line tool for creating and managing admin accounts

**Security**
- Argon2id password hashing, server-side sessions, CSRF protection, rate limiting
- Account lockout, breached-password rejection, full audit trail
- See [Security Model](#14-security-model)

---

## 2. Architecture

```mermaid
flowchart LR
    B[Browser] -->|HTTPS / HTTP| F[Flask app<br/>backend/app.py]
    F --> A[auth/<br/>sessions · Google · plans]
    F --> O[orgs/<br/>organizations · members]
    F --> AD[admin/<br/>admin console API]
    F --> AN[analysis/ + model/<br/>URL, SSL, HTML, JS, ML]
    F --> TI[api/<br/>threat-intel clients]
    A & O & AD --> DB[(MariaDB / MySQL<br/>SQLAlchemy)]
    TI --> EXT[Google Safe Browsing<br/>VirusTotal · PhishTank · URLScan]
    A --> G[Google OAuth<br/>optional]
    O --> DNS[DNS TXT lookup]
```

| Layer | Technology |
|---|---|
| Web framework | Flask 3, Jinja2 templates, vanilla JavaScript |
| Database | MariaDB 10.4+ (XAMPP) or MySQL 8.0.16+, via SQLAlchemy 2 + PyMySQL |
| Authentication | Argon2id (argon2-cffi), server-side sessions, Flask-WTF CSRF |
| Google sign-in | OpenID Connect with PKCE (Authlib) |
| Rate limiting | Flask-Limiter |
| Machine learning | scikit-learn Random Forest, pandas, numpy |
| Domain verification | dnspython |

---

## 3. Project Structure

```
scamvex-ai/
├── backend/
│   ├── app.py                    # Flask entry point, scan endpoint, app wiring
│   ├── extensions.py             # Shared rate limiter and CSRF objects
│   ├── auth/                     # Accounts and sign-in
│   │   ├── routes.py             #   /login, /register, /api/auth/*
│   │   ├── service.py            #   registration, verification, login, lockout, audit
│   │   ├── sessions.py           #   server-side sessions (hashed tokens)
│   │   ├── security.py           #   Argon2id, password policy, breach check, tokens
│   │   ├── google.py             #   "Continue with Google" (OIDC)
│   │   ├── entitlements.py       #   plan resolution and daily quotas
│   │   ├── decorators.py         #   login_required, admin_required, require_feature
│   │   ├── mailer.py             #   outgoing email (prints to console in development)
│   │   └── create_admin.py       #   CLI: create / manage admin accounts
│   ├── orgs/                     # Organizations
│   │   ├── routes.py             #   /org, /org/login, /org/register, /org/activate, /api/org/*
│   │   └── service.py            #   registration, DNS verification, members, sign-in rules
│   ├── admin/                    # Admin console API
│   │   ├── routes.py
│   │   └── service.py
│   ├── db/
│   │   ├── database.py           # Engine, sessions, UTC handling
│   │   ├── models.py             # ORM models for every table
│   │   └── check_db.py           # Setup self-test: python -m db.check_db
│   ├── analysis/                 # url_features, ssl_checker, html_parser, js_detector
│   ├── api/                      # safe_browsing, virustotal, phishtank, urlscan
│   ├── model/                    # train_model.py, preprocess.py, phishing_model.pkl, datasets/
│   └── utils/                    # validator.py (URL validation, SSRF guard), scorer.py
├── web/
│   ├── templates/                # index, login, register, verify_email, admin,
│   │                             # org, org_login, org_register, org_activate
│   └── static/
│       ├── css/                  # style.css, auth.css, admin.css
│       └── js/                   # main.js, auth.js, admin.js, org.js
├── database/
│   ├── schema_mariadb.sql        # Fresh install for MariaDB / XAMPP
│   ├── schema.sql                # Fresh install for MySQL 8
│   └── migrations/               # 002–006: upgrades for existing databases
├── .env.example                  # Template for .env (no real values)
├── requirements.txt              # Pinned Python dependencies
└── README.md
```

---

## 4. Requirements

| Requirement | Version | Notes |
|---|---|---|
| Python | 3.12 or newer | Tested on 3.12 and 3.14; runs on 3.15 |
| Database | MariaDB 10.4+ **or** MySQL 8.0.16+ | XAMPP ships MariaDB; use `schema_mariadb.sql` |
| OS | Windows 10/11, Linux, macOS | Commands below show Windows first |
| Internet | Required | Threat-intel APIs, WHOIS, breach check, Google sign-in |

> On Windows, tick **"Add Python to PATH"** when installing Python.

---

## 5. Installation

### 5.1 Get the code and create a virtual environment

```cmd
cd C:\Users\<you>\scamvex-ai
python -m venv venv
venv\Scripts\activate
python -m pip install -r requirements.txt
```

Linux / macOS: `source venv/bin/activate`.
Every `python` command in this README runs **inside the activated venv** (your prompt starts with `(venv)`).

### 5.2 Set up the database (XAMPP)

1. Open the **XAMPP Control Panel** and click **Start** next to **MySQL**.
   *Tip:* **Config → Autostart of modules → MySQL** starts it automatically.
2. Open **http://localhost/phpmyadmin** and check **Server version** is **10.4 or newer**.
3. **Set a root password:** *User accounts → root (localhost) → Edit privileges → Change password*.
   Then set `$cfg['Servers'][$i]['auth_type'] = 'cookie';` in `C:\xampp\phpMyAdmin\config.inc.php` so phpMyAdmin asks for it. The username is `root`.
4. **Import the schema:** *Import* tab (top level, no database selected) → choose `database/schema_mariadb.sql` → **Import**.
5. **Create the app's own database user** (SQL tab):

```sql
CREATE USER 'phishguard_app'@'localhost' IDENTIFIED BY 'a-long-random-password';
GRANT SELECT, INSERT, UPDATE, DELETE ON phishguard.* TO 'phishguard_app'@'localhost';
FLUSH PRIVILEGES;
```

The app account can read and write data but cannot drop or alter tables.

> **Note on names:** the database is called `phishguard` and its user `phishguard_app`. These internal names date from before the rename to ScamVex AI and are kept so existing installations keep working; users never see them.

**MySQL 8 instead of XAMPP:** import `database/schema.sql` (`mysql -u root -p < database/schema.sql`) and run the same `CREATE USER` statements.

### 5.3 Create `.env`

Copy `.env.example` to `.env` in the project root and fill it in (see [Configuration Reference](#6-configuration-reference-env)). Minimum for local use:

```env
FLASK_SECRET_KEY=<python -c "import secrets; print(secrets.token_hex(32))">
DB_HOST=127.0.0.1
DB_PORT=3306
DB_NAME=phishguard
DB_USER=phishguard_app
DB_PASSWORD=a-long-random-password
APP_BASE_URL=http://localhost:5001
COOKIE_SECURE=0
GOOGLE_SAFE_BROWSING_API_KEY=...
VIRUSTOTAL_API_KEY=...
```

> `.env` holds secrets. Never commit it, zip it, or share it. Share `.env.example` instead.

### 5.4 Verify the setup

```cmd
cd backend
python -m db.check_db
```

Expected:

```
[ OK ] Connected as phishguard_app@localhost
[ OK ] Server version: 10.4.x-MariaDB
[ OK ] App user is limited to SELECT/INSERT/UPDATE/DELETE
[ OK ] All tables present and in sync with the models
[ OK ] Plans seeded: free (4 limits), org (7 limits), paid (4 limits)

Database setup looks good.
```

If a check fails, the script names the problem and the fix.

### 5.5 Machine-learning model

A trained model (`backend/model/phishing_model.pkl`) is included. To retrain:

```cmd
cd backend\model\datasets
python converter.py
cd ..
python -c "from preprocess import clean_dataset; clean_dataset('datasets/raw_data.csv', 'datasets/phishing_data.csv')"
cd ..
python model\train_model.py
```

Read [Known Limitations](#18-known-limitations-and-roadmap) before relying on the model's scores.

### 5.6 Run

```cmd
cd backend
python app.py
```

Open **http://localhost:5001**. Use `localhost` (not `127.0.0.1`) consistently; see [Troubleshooting](#17-troubleshooting).

### 5.7 Upgrading an existing installation

If your database was created from an older schema, apply the migrations you haven't run yet, **in order**, as root in phpMyAdmin's SQL tab:

| Migration | Adds / changes |
|---|---|
| `002_admin_mfa.sql` | MFA column (historical; removed again by 003) |
| `003_remove_mfa.sql` | Removes authenticator MFA |
| `004_google_sign_in.sql` | Google identities; nullable passwords |
| `005_organizations.sql` | Organization status, verified domains |
| `006_org_member_lists.sql` | Organization member lists and activation |

Then run `python -m db.check_db`; it reports any missing migration as a column mismatch.

---

## 6. Configuration Reference (`.env`)

| Variable | Required | Default | Purpose |
|---|---|---|---|
| `FLASK_SECRET_KEY` | Yes | — | Signs the CSRF cookie. 64 random hex characters. |
| `DB_HOST`, `DB_PORT` | Yes | `3306` | Database server. |
| `DB_NAME` | Yes | — | `phishguard`. |
| `DB_USER`, `DB_PASSWORD` | Yes | — | The limited app account (never root). |
| `APP_BASE_URL` | Yes | `http://127.0.0.1:5001` | Public address used in emailed links and Google redirects. Use `http://localhost:5001` locally. |
| `COOKIE_SECURE` | Yes (local) | `1` | `0` for plain `http://` during development; `1` when served over HTTPS. |
| `GOOGLE_SAFE_BROWSING_API_KEY` | Recommended | — | Google Safe Browsing lookups. |
| `VIRUSTOTAL_API_KEY` | Recommended | — | VirusTotal lookups. |
| `URLSCAN_API_KEY` | Optional | — | URLScan.io lookups. |
| `GOOGLE_CLIENT_ID`, `GOOGLE_CLIENT_SECRET` | Optional | — | Enables "Continue with Google" when both are set. |
| `AUTH_BREACH_CHECK` | Optional | `1` | Reject passwords found in Have I Been Pwned (k-anonymity API). |
| `RATELIMIT_STORAGE_URI` | Optional | `memory://` | Use `redis://localhost:6379` when running several workers. |

**Getting the threat-intel keys (free tiers):**
- **Google Safe Browsing:** Google Cloud Console → APIs & Services → Library → *Safe Browsing API* → Enable → Credentials → *Create credentials → API key*.
- **VirusTotal:** sign up at virustotal.com → profile menu → *API key*.

---

## 7. Creating the First Admin

Admins are created **only from the command line**, so a compromised web session can never create new admins. From `backend` with the venv active and MySQL running:

```cmd
python -m auth.create_admin you@example.com                 # create, or promote an existing user
python -m auth.create_admin you@example.com --set-password  # new password (signs out old sessions)
python -m auth.create_admin you@example.com --demote        # remove admin rights
```

Sign in at `/login` with that email and password; an **ADMIN** button appears in the header. Admin accounts have unlimited scans and cannot use Google sign-in.

---

## 8. Using ScamVex AI

### Individuals

1. **Create an account** at `/register` (or **Continue with Google**).
2. **Verify the email.** In development the verification email is **printed in the terminal** running Flask, inside a `[DEV MAIL]` block; open the link.
3. **Sign in** and scan. New accounts start on the **Free** plan.

Scanning requires an account. A signed-out visitor who presses **SCAN NOW** gets a sign-in window; after signing in (password or Google) the scanner reopens and **scans the entered URL automatically**.

### Reading a result

| Element | Meaning |
|---|---|
| Risk score + gauge | Combined score from all layers (0–100%) |
| Threat level | LOW · MEDIUM · HIGH · CRITICAL |
| Critical banner | At least one threat-intel feed flagged the URL |
| Evidence panels | SSL, domain age, page and script findings |
| Report buttons | Shown for high-risk results: report to Google Safe Browsing or VirusTotal |
| Model features panel | Admins and organization members only: all 17 signals, grouped and explained (see below) |
| Scans left today | Remaining daily quota (∞ for admins) |

---

## 9. Organizations

Example: **City University**, domain `cityuniversity.edu.pk`.

```mermaid
flowchart LR
    R[Official registers<br/>/org/register] --> V[Verifies own email]
    V --> D[Adds DNS TXT record<br/>verifies domain]
    D --> P[Platform admin<br/>approves + assigns seats]
    P --> M[Official adds members<br/>emails or CSV]
    M --> A[Members activate<br/>via email link]
    A --> L[Members sign in<br/>/org/login]
```

1. **Register:** the official opens **FOR ORGANIZATIONS → Register it** (`/org/register`) and enters the organization name, their official email (`registrar@cityuniversity.edu.pk`) and a password. Public email providers (Gmail, Outlook, Yahoo, …) are refused.
2. **Verify email**, then sign in at **`/org/login`**.
3. **Verify the domain:** the dashboard (`/org`) shows a DNS record to add at the domain's DNS provider:

   | Type | Name / Host | Value |
   |---|---|---|
   | TXT | `_scamvex.cityuniversity.edu.pk` | `scamvex-verify=<token shown on dashboard>` |

   Click **CHECK NOW**. DNS changes can take a few minutes to an hour. A domain can be claimed by several pending registrations but **verified by only one**, so squatters cannot block the real organization.
4. **Approval:** a platform admin approves the organization and assigns **seats** (and optionally a duration).
5. **Add members:** paste emails or **UPLOAD CSV** (any CSV/text file; addresses are extracted automatically). Only addresses on the verified domain are accepted, up to the seat limit. Each member receives an activation email.
6. **Members activate** at `/org/activate` (set a password, or use Google) and from then on sign in at **`/org/login`**.

**Rules once an organization is active**
- Only listed members with the organization's domain can sign in; nobody else can create an account on that domain.
- Organization accounts use `/org/login`; individual accounts use `/login`. Each page points users to the other when needed.
- Removing a member signs them out and blocks sign-in until they are added again.
- Roles: **owner** (the registrant), **admin** (can add/remove members), **member**.
- Suspending an organization drops its members to the Free plan until it is reactivated.

**Testing locally without a real domain:** register with a made-up domain (e.g. `registrar@acme.test`); verification emails print in the terminal. As platform admin, use **Organizations → MARK DOMAIN VERIFIED**, then **APPROVE**.

---

## 10. Admin Console

Open `/admin` as an admin.

| Tab | What you can do |
|---|---|
| **Overview** | Totals by plan, blocked accounts, organizations, scans today |
| **Users** | Search and filter by plan/status; **ADD USER** (random one-time password); **MANAGE**: grant/revoke subscriptions, block/unblock (with optional reason), delete (type email to confirm); see sign-in methods (password / Google) |
| **Plans** | Edit limits for Free, Pro and Organization (e.g. Pro 500 → 100 scans/day); `-1` = unlimited; applies immediately |
| **Organizations** | Approve (seats, duration), reject, suspend, reactivate, mark a domain verified manually |
| **Activity** | Audit log of sign-ins, registrations, admin and organization actions |

Safeguards: admins cannot block or delete themselves or other admins from the console, and subscriptions managed by a future payment provider cannot be changed there.

---

## 11. Sign in with Google (Optional)

Works on `localhost` without a domain, HTTPS or Google verification.

1. **Google Cloud Console** → create a project → **Google Auth Platform → Get started**: app name *ScamVex AI*, audience **External**.
2. **Clients → Create client → Web application**, and add the **Authorized redirect URI**:
   ```
   http://localhost:5001/auth/google/callback
   ```
   Leave *Authorized JavaScript origins* empty.
3. Copy the **Client ID** and **Client secret** into `.env` as `GOOGLE_CLIENT_ID` / `GOOGLE_CLIENT_SECRET`, set `APP_BASE_URL=http://localhost:5001`, and restart.

The button appears on the sign-in pages and in the scanner's sign-in window. Google identities are matched on Google's permanent account ID (not the email); an existing account is linked only if Google confirms the email is verified. For the official "G" logo, download it from Google's sign-in branding guidelines and save it as `web/static/img/google-g.svg`.

---

## 12. Plans and Limits

Defaults (editable in **Admin → Plans**):

| | Free | Pro | Organization | Admin |
|---|---|---|---|---|
| Scans per day | 20 | 500 | 500 × seats (pooled) | Unlimited |
| History retention | 7 days | 90 days | 365 days | Unlimited |
| 17-feature breakdown | — | — | ✓ | ✓ |
| Batch scan size* | — | 50 | 500 | Unlimited |
| API access* | — | ✓ | ✓ | ✓ |
| How to get it | Sign up | Granted by admin | Organization approval | `create_admin` CLI |

\* Configured limits for features on the roadmap; see [Known Limitations](#18-known-limitations-and-roadmap).

Quotas reset daily (UTC) and are enforced atomically, so simultaneous requests cannot exceed them. Payments are not integrated yet; paid plans are granted by an admin.

---

## 13. How Detection Works

| Layer | Module | What it checks |
|---|---|---|
| 1 | `analysis/url_features.py` | URL structure (9 features) |
| 2 | `analysis/ssl_checker.py` | SSL certificate validity and WHOIS domain age |
| 3 | `analysis/html_parser.py` | Password fields, form targets, hidden iframes, drive-by downloads |
| 4 | `analysis/js_detector.py` | Obfuscation, right-click blocking, redirects |
| 5 | `api/*` | Google Safe Browsing, VirusTotal, PhishTank, URLScan.io |
| 6 | `model/phishing_model.pkl` | Random Forest probability over the 17 features |

**Scoring:** if any threat-intel feed flags the URL, the verdict is forced to **CRITICAL**; otherwise the ML probability determines the level. URLs on the trusted-domain list return immediately with 0% risk (their URL features are still computed; deeper checks are marked *Skipped*).

**Before analysis**, every URL is validated (http/https only, valid host, no control characters, ≤ 2048 characters) and checked against private/internal addresses to prevent server-side request forgery. Bare domains and IP addresses (e.g. `45.33.12.9`) are accepted.

### The 17 model features

Shown to **admins and organization members** after each scan, grouped as below. Status: **OK**, **Caution**, **Risk**, or **N/A** (could not be measured; the reason is shown).

| # | Feature | Group | Caution / Risk when |
|---|---|---|---|
| 1 | `url_length` | URL structure | 54–75 / over 75 characters |
| 2 | `hostname_length` | URL structure | 31–50 / over 50 characters (real host only; ignores `user@` and `:port`) |
| 3 | `has_ip` | URL structure | Host is an IP: IPv4, IPv6, or decimal/hex-encoded (`http://3232235777/`) |
| 4 | `count_at` | URL structure | Any `@` (browsers ignore everything before it) |
| 5 | `count_dash` | URL structure | 3–4 / 5+ hyphens |
| 6 | `count_dot` | URL structure | 5–6 / 7+ dots |
| 7 | `count_dir` | URL structure | 5–7 / 8+ path levels |
| 8 | `entropy` | URL structure | 4.5–5.0 / over 5.0 bits per character |
| 9 | `is_https` | URL structure | Caution when the URL uses plain HTTP |
| 10 | `has_ssl` | Domain & certificate | No valid certificate for the host (honours non-standard ports; reason shown) |
| 11 | `domain_age_days` | Domain & certificate | Under 180 / under 30 days; N/A when WHOIS is unavailable or the host is an IP |
| 12 | `has_password_field` | Page content | Caution when the page asks for a password |
| 13 | `suspicious_form_action` | Page content | A form submits to **another domain** or to `mailto:`/`javascript:`/`data:` (same-site and empty actions are normal) |
| 14 | `has_hidden_iframe` | Page content | Iframe hidden by `display:none`, `visibility:hidden`, the `hidden` attribute, or a size of 0–1 px |
| 15 | `has_obfuscated_js` | Scripts | Packers, `eval(atob/unescape/…)`, long `String.fromCharCode` chains, heavy `\x` escaping |
| 16 | `has_right_click_disabled` | Scripts | Caution when the page blocks the context menu (`oncontextmenu`, `contextmenu` listeners, mouse-button checks) |
| 17 | `has_suspicious_redirect` | Scripts | Meta refresh or script redirect to **another domain** (same-site navigation is normal) |

Page and script features are N/A when the page could not be downloaded (e.g. the site is offline); only inline scripts are analyzed.

---

## 14. Security Model

| Area | Measure |
|---|---|
| Passwords | Argon2id; minimum 12 characters; must not contain the email name; breached passwords rejected (k-anonymity) |
| Sessions | Random token in an HttpOnly, SameSite=Lax cookie; only its SHA-256 hash is stored; 30-minute idle and 12-hour absolute timeout (8 h for admins); rotated on sign-in; revoked on logout, block or password change |
| Brute force | Generic error messages; 5 failures lock an account for 15 minutes; per-IP rate limits |
| User enumeration | Identical responses for unknown email vs. wrong password, and for new vs. existing registrations |
| CSRF | Token required on every state-changing request |
| Email links | Single-use, hashed, expiring tokens; built from `APP_BASE_URL`, never from the request's Host header |
| Account pre-hijacking | A password set on a never-verified account is wiped when the real owner verifies via Google or an organization invitation |
| Google sign-in | Authorization code + PKCE; state and nonce checked; ID-token signature, issuer, audience and expiry verified |
| Organizations | DNS-verified domains, one verifier per domain, public email providers refused, platform approval required |
| Admin | Created only via CLI; console actions audited; cannot act on own or other admin accounts |
| Database | App account limited to SELECT/INSERT/UPDATE/DELETE; all timestamps UTC |
| Frontend | Server data rendered with `textContent`; `X-Frame-Options: DENY`, `nosniff`, `Referrer-Policy: same-origin`, `no-store` on account pages |
| Requests | 64 KB body limit; malformed JSON returns 400 |

---

## 15. API Reference

All `POST`, `PATCH` and `DELETE` requests need the `X-CSRFToken` header (the token is in the page's `<meta name="csrf-token">`). JSON errors have the form `{"error": "...", "code": "..."}`.

**Scanning**

| Method | Path | Auth | Notes |
|---|---|---|---|
| POST | `/api/analyze` | Signed in | Body `{"url": "..."}`. Returns score, threat level, features and `quota`. `401` signed out, `429` quota exceeded. 10/min. |

**Accounts**

| Method | Path | Notes |
|---|---|---|
| GET | `/login`, `/register`, `/verify-email?token=` | Pages |
| POST | `/api/auth/register` | `{email, password}`; always `202` for valid input. 5/hour |
| POST | `/api/auth/resend-verification` | `{email}`. 3/hour |
| POST | `/api/auth/login` | `{email, password, context: "individual" or "org", next}`. 10/min |
| POST | `/api/auth/logout` | |
| GET | `/api/auth/me` | Current user, plan and quota (`{"user": null}` when signed out) |
| GET | `/auth/google?ctx=org&next=` | Starts Google sign-in |

**Organizations**

| Method | Path | Notes |
|---|---|---|
| GET | `/org/login`, `/org/register`, `/org/activate`, `/org` | Pages |
| POST | `/api/org/register` | `{name, email, password}` (or `{name}` when signed in) |
| POST | `/api/org/activate` | `{token, password}`; signs the member in |
| POST | `/api/org/activation-request` | `{email}`; generic `202` |
| GET | `/api/org` | Dashboard data (members and activity for owners/admins) |
| POST | `/api/org/domain/check` | Runs the DNS TXT check |
| POST | `/api/org/members` | `{emails: [...]}` or newline/comma-separated string; per-email results |
| POST | `/api/org/members/<id>/resend` · `/remove` · `/role` | `role`: `{role: "admin" or "member"}` (owner only) |
| POST | `/api/org/cancel` | Owner cancels a pending/rejected registration |

**Admin** (admin accounts only)

| Method | Path | Notes |
|---|---|---|
| GET | `/admin` | Console |
| GET | `/api/admin/stats` · `/users` · `/users/<id>` · `/orgs` · `/plans` · `/activity` | `/users?q=&plan=free|paid|org|admin&status=&page=` |
| POST | `/api/admin/users` | `{email}` → one-time password |
| POST | `/api/admin/users/<id>/status` | `{status: "active" or "disabled", reason}` |
| DELETE | `/api/admin/users/<id>` | `{confirm_email}` |
| POST | `/api/admin/users/<id>/subscription` | `{plan: "paid" or "org", days, seats, org_name}` |
| POST | `/api/admin/subscriptions/<id>/revoke` | |
| PATCH | `/api/admin/plans/<code>` | `{features: {scans_per_day: 100, ...}}` |
| POST | `/api/admin/orgs/<id>/approve` | `{seats, days}` |
| POST | `/api/admin/orgs/<id>/reject` · `/suspend` · `/reactivate` · `/verify-domain` | |

---

## 16. Database and Migrations

| Table | Purpose |
|---|---|
| `users` | Accounts (role, status, password hash, lockout state) |
| `sessions` | Server-side sessions (hashed tokens) |
| `auth_tokens` | Email verification, password reset, organization activation |
| `user_identities` | Linked Google accounts |
| `organizations`, `org_domains`, `org_memberships` | Organizations, verified domains, members (invited/active) |
| `plans`, `plan_features` | Plan definitions and editable limits |
| `subscriptions` | Pro and Organization plans (admin-granted now; payment-provider fields ready) |
| `payment_events` | Reserved for payment webhooks (idempotency) |
| `usage_counters` | Daily quota counters |
| `scans` | Scan history |
| `audit_log` | Security and admin activity |

Rules enforced by the database itself include: one live subscription per owner, exactly one owner per subscription, one organization per user, one verifying organization per domain.

---

## 17. Troubleshooting

| Symptom | Cause | Fix |
|---|---|---|
| `Can't connect to MySQL server on '127.0.0.1'` (2003) | XAMPP MySQL not running | Start MySQL in the XAMPP Control Panel |
| `Unknown column ...` (1054) | A migration wasn't applied | Run the missing file from `database/migrations/` as root; `python -m db.check_db` names it |
| `ModuleNotFoundError: No module named 'flask_wtf'` (or similar) | Packages not installed in the venv | `venv\Scripts\activate`, then `python -m pip install -r requirements.txt` |
| `TypeError: descriptor '__getitem__' requires a 'typing.Union'` | Old SQLAlchemy on Python 3.14+ | `python -m pip install -r requirements.txt` (pins SQLAlchemy 2.0.52) |
| Signed in but immediately signed out again | Secure cookie on plain HTTP | `COOKIE_SECURE=0` in `.env` for local development |
| "Security token expired. Refresh the page" | Stale CSRF token | Reload the page |
| No verification email arrives | No SMTP configured | Emails are printed in the Flask terminal (`[DEV MAIL]`) |
| Google: `redirect_uri_mismatch` | Redirect URI differs from the one registered | Register exactly `http://localhost:5001/auth/google/callback`; set `APP_BASE_URL=http://localhost:5001` |
| Google: sign-in fails, log shows `invalid_client` | Wrong or disabled client secret | Copy the currently enabled secret into `.env`; restart |
| Google sign-in fails after starting on `127.0.0.1` | Cookies are per host | Always open `http://localhost:5001` |
| "Accounts on <domain> are managed by <org>" | Domain belongs to an active organization | Ask the organization's admin to add you; sign in at `/org/login` |
| "This is an organization account" | Organization member on `/login` | Use `/org/login` |
| `Error trying to connect to socket ... getaddrinfo failed` in terminal | WHOIS server unreachable for that domain | Harmless; the scan completes without domain age |
| `429 Too Many Requests` | Rate limit or daily quota | Wait, or raise the plan limit in Admin → Plans |
| phpMyAdmin login: what username? | — | `root` |

---

## 18. Known Limitations and Roadmap

These are known issues in the current version, listed so results are interpreted correctly.

**Detection**
- **ML model training/serving mismatch.** The model was trained on the UCI dataset's −1/0/1 encoded features but receives raw values (e.g. URL length 92) at runtime, and one feature has inverted meaning. Its probability is therefore unreliable; threat-intel hits remain trustworthy. *Planned:* retrain on raw features produced by the same extraction code the app uses.
- **Trusted-domain list** matches whole registered domains (so content hosted on e.g. `sites.google.com` is trusted) and currently includes the typo domain `gogle.com`. *Planned:* remove typo entries and narrow matching.
- **SSRF hardening:** redirects are followed before the final address is checked, and the DNS lookup used for the check is separate from the one used to connect. *Planned:* validate every redirect hop and connect to the verified IP.
- **Threat feeds:** URLScan.io needs `URLSCAN_API_KEY`; PhishTank's public lookup may not return results without an application key.
- **Feature extraction** was reworked and validated (60 test cases across all 17 features). Script analysis covers inline code only; external `.js` files are not downloaded.

**Platform**
- Email is printed to the console; an SMTP / transactional email provider is needed for production.
- **Password reset** is not built yet (admins can use `create_admin --set-password` for admin accounts).
- **Payments** are not integrated; paid plans are granted by admins. The schema is ready for a provider.
- **Scan history** is stored but has no history page yet; **batch scanning** and **API keys** are planned (their plan limits already exist).
- The default rate-limit storage is in memory; use Redis when running more than one worker.

**Production checklist:** HTTPS with `COOKIE_SECURE=1`, real `APP_BASE_URL`, SMTP provider, Redis rate-limit storage, a WSGI server (gunicorn behind a reverse proxy), regular database backups, and rotated secrets.

---

## 19. Credits

- **Dataset:** UCI Machine Learning Repository, *Phishing Websites Dataset* (Mohammad, Thabtah & McCluskey).
- **Threat intelligence:** Google Safe Browsing, VirusTotal, PhishTank, URLScan.io.
- Built with Flask, SQLAlchemy, scikit-learn, Authlib, argon2-cffi and dnspython.

*ScamVex AI*
