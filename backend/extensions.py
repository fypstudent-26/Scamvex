"""
Shared Flask extensions, created unbound and initialised in app.py.
Keeping them here lets blueprints import them without circular imports.
"""

from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
from flask_wtf.csrf import CSRFProtect

# Storage comes from app.config["RATELIMIT_STORAGE_URI"] (set in app.py).
# memory:// is fine for one local process; use Redis for multiple workers.
#
# Defaults apply per route to anything without its own limit (pages, /me).
# Sensitive endpoints (login, registration, scanning) set stricter
# limits explicitly with @limiter.limit.
limiter = Limiter(
    get_remote_address,
    default_limits=["2000 per day", "300 per hour"],
)

csrf = CSRFProtect()
