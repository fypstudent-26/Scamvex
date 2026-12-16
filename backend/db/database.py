"""
Database connection layer for ScamVex AI.

- Reads connection settings from environment variables (.env).
- One shared engine with connection pooling per process.
- All timestamps are stored and handled in UTC.
- The schema is owned by schema_mariadb.sql / schema.sql; this module
  never creates or alters tables.
"""

import os
from contextlib import contextmanager
from datetime import datetime, timezone

import certifi
from sqlalchemy import create_engine, text
from sqlalchemy.engine import URL, Engine
from sqlalchemy.orm import Session, scoped_session, sessionmaker

_REQUIRED_VARS = ("DB_HOST", "DB_NAME", "DB_USER", "DB_PASSWORD")

_engine: Engine | None = None
_session_factory: scoped_session | None = None


class DatabaseConfigError(RuntimeError):
    """Raised when required DB settings are missing from the environment."""


def utcnow() -> datetime:
    """Naive UTC datetime, matching how the DB session stores DATETIME values."""
    return datetime.now(timezone.utc).replace(tzinfo=None)


def _build_url() -> URL:
    missing = [name for name in _REQUIRED_VARS if not os.getenv(name)]
    if missing:
        raise DatabaseConfigError(
            f"Missing database settings in .env: {', '.join(missing)}"
        )
    # URL.create escapes special characters in the password safely.
    return URL.create(
        drivername="mysql+pymysql",
        username=os.environ["DB_USER"],
        password=os.environ["DB_PASSWORD"],
        host=os.environ["DB_HOST"],
        port=int(os.getenv("DB_PORT", "3306")),
        database=os.environ["DB_NAME"],
        query={"charset": "utf8mb4"},
    )


def get_engine() -> Engine:
    """Create the engine on first use and reuse it afterwards."""
    global _engine
    if _engine is None:
        # Cloud databases require an encrypted connection (set DB_SSL=1).
        ssl_args = {}
        if os.getenv("DB_SSL") == "1":
            ssl_args = {
                "ssl_ca": certifi.where(),
                "ssl_verify_cert": True,
                "ssl_verify_identity": True,
            }
        _engine = create_engine(
            _build_url(),
            pool_size=5,
            max_overflow=10,
            pool_pre_ping=True,     # detect connections dropped by the server
            pool_recycle=280,       # stay below typical wait_timeout values
            connect_args={
                "connect_timeout": 5,
                **ssl_args,
                # Force UTC so CURRENT_TIMESTAMP defaults match utcnow().
                "init_command": "SET time_zone = '+00:00'",
            },
            future=True,
        )
    return _engine


def get_session_factory() -> scoped_session:
    global _session_factory
    if _session_factory is None:
        _session_factory = scoped_session(
            sessionmaker(bind=get_engine(), expire_on_commit=False, future=True)
        )
    return _session_factory


@contextmanager
def session_scope() -> Session:
    """
    Transactional scope for scripts and services:

        with session_scope() as db:
            db.add(obj)

    Commits on success, rolls back on any exception.
    """
    session = get_session_factory()()
    try:
        yield session
        session.commit()
    except Exception:
        session.rollback()
        raise
    finally:
        session.close()


def init_app(app) -> None:
    """
    Attach the database to a Flask app. Verifies connectivity at startup
    (fail fast) and releases the request-scoped session after each request.
    """
    with get_engine().connect() as conn:
        conn.execute(text("SELECT 1"))

    @app.teardown_appcontext
    def _remove_session(exc=None):
        if _session_factory is not None:
            _session_factory.remove()
