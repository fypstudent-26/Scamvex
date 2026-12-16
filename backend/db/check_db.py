"""
Verify the database setup.

Run from the backend folder:
    python -m db.check_db

Checks: .env settings, connectivity, server version, least-privilege
grants, tables present, ORM models in sync with the schema, seed plans.
"""

import os
import sys

from dotenv import load_dotenv
from sqlalchemy import inspect, select, text
from sqlalchemy.exc import OperationalError

# Load backend/../.env (project root) regardless of the working directory.
_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
load_dotenv(os.path.join(_ROOT, ".env"))

from db.database import DatabaseConfigError, get_engine, session_scope  # noqa: E402
from db.models import Base, Plan  # noqa: E402

OK, WARN, FAIL = "[ OK ]", "[WARN]", "[FAIL]"
DDL_PRIVILEGES = ("ALL PRIVILEGES", "CREATE", "DROP", "ALTER", "GRANT OPTION", "SUPER")


def main() -> int:
    problems = 0

    # 1. Connect
    try:
        engine = get_engine()
        with engine.connect() as conn:
            version = conn.execute(text("SELECT VERSION()")).scalar()
            current_user = conn.execute(text("SELECT CURRENT_USER()")).scalar()
            grants = [row[0] for row in conn.execute(text("SHOW GRANTS"))]
    except DatabaseConfigError as exc:
        print(f"{FAIL} {exc}")
        return 1
    except OperationalError as exc:
        code = exc.orig.args[0] if exc.orig and exc.orig.args else None
        print(f"{FAIL} Could not connect to the database (error {code}).")
        if code == 1045:
            print("       Access denied: DB_USER / DB_PASSWORD in .env do not match the")
            print("       user created in phpMyAdmin. Re-check both, or reset with:")
            print("       ALTER USER 'phishguard_app'@'localhost' IDENTIFIED BY '...';")
        elif code == 1049:
            print("       Database not found: import schema_mariadb.sql first.")
        elif code in (2003, 2002):
            print("       Server unreachable: start MySQL in the XAMPP Control Panel")
            print("       and check DB_HOST / DB_PORT in .env.")
        else:
            print(f"       {exc.orig}")
        return 1

    print(f"{OK} Connected as {current_user}")
    print(f"{OK} Server version: {version}")

    # 2. Least privilege: the app account must not be able to change the schema
    if current_user.split("@")[0] == "root":
        print(f"{FAIL} Connected as root. Use the dedicated phishguard_app account in .env.")
        problems += 1
    else:
        db_name = os.environ["DB_NAME"].lower()

        def applies_here(grant: str) -> bool:
            # Only grants on *.* or on this database matter, e.g. MariaDB's
            # default PUBLIC grants on the `test` database are irrelevant.
            target = grant.split(" ON ", 1)[1].split(" TO ", 1)[0].replace("`", "").lower()
            return target.startswith("*.") or target.split(".")[0] == db_name

        risky = [
            g for g in grants
            if " ON " in g and applies_here(g)
            and any(p in g.upper().split(" ON ")[0] for p in DDL_PRIVILEGES)
        ]
        if risky:
            print(f"{WARN} App user has schema-changing privileges:")
            for g in risky:
                print(f"       {g}")
        else:
            print(f"{OK} App user is limited to SELECT/INSERT/UPDATE/DELETE")

    # 3. Tables and model/schema drift
    inspector = inspect(engine)
    db_tables = set(inspector.get_table_names())
    for table in Base.metadata.sorted_tables:
        if table.name not in db_tables:
            print(f"{FAIL} Missing table: {table.name}")
            problems += 1
            continue
        db_cols = {c["name"] for c in inspector.get_columns(table.name)}
        model_cols = {c.name for c in table.columns}
        if db_cols != model_cols:
            print(f"{FAIL} Column mismatch in {table.name}: "
                  f"only in DB={sorted(db_cols - model_cols)}, "
                  f"only in model={sorted(model_cols - db_cols)}")
            problems += 1
    expected = len(Base.metadata.tables)
    found = len(db_tables & set(Base.metadata.tables))
    if found == expected and not problems:
        print(f"{OK} All {expected} tables present and in sync with the models")

    # 4. Seed data
    with session_scope() as db:
        plans = {p.code: len(p.features) for p in db.scalars(select(Plan))}
    if set(plans) == {"free", "paid", "org"}:
        summary = ", ".join(f"{k} ({v} limits)" for k, v in sorted(plans.items()))
        print(f"{OK} Plans seeded: {summary}")
    else:
        print(f"{FAIL} Expected plans free/paid/org, found: {sorted(plans) or 'none'}")
        problems += 1

    print()
    print("Database setup looks good." if not problems else f"{problems} problem(s) found.")
    return 0 if not problems else 1


if __name__ == "__main__":
    sys.exit(main())
