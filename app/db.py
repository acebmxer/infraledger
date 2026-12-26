"""The database connection and its schema upgrades."""

from __future__ import annotations

import logging
import time
from pathlib import Path

from alembic import command
from alembic.config import Config
from alembic.runtime.migration import MigrationContext
from alembic.script import ScriptDirectory
from alembic.util import CommandError
from sqlalchemy import Engine, create_engine, func, select, text
from sqlalchemy.engine import URL
from sqlalchemy.exc import OperationalError

from app.config import APP_ACCOUNT
from app.models import Base

log = logging.getLogger("infraledger.db")

# What the app's own account may do with a table, other than reading, adding, changing and
# deleting rows. The history lets nobody change a line, and only lets go of what is about a
# person. Whether something is one is told by its kind, so that stays as it was made.
_LINES_STAY = "changes"
_KIND_STAYS = "assets"

# Any fixed number: whoever holds this lock is the one upgrading the schema.
_UPGRADE_LOCK = 4_917_236_051


class SchemaError(RuntimeError):
    """The database cannot be used by this version of InfraLedger."""


def make_engine(url: URL) -> Engine:
    # hide_parameters: a failed statement must not write its values to the log.
    return create_engine(url, pool_pre_ping=True, hide_parameters=True)


def alembic_config() -> Config:
    config = Config()
    config.set_main_option("script_location", str(Path(__file__).parent / "migrations"))
    return config


def newest_revision() -> str | None:
    return ScriptDirectory.from_config(alembic_config()).get_current_head()


def current_revision(engine: Engine) -> str | None:
    with engine.connect() as conn:
        return MigrationContext.configure(conn).get_current_revision()


def wait_for_database(engine: Engine, seconds: float = 60) -> None:
    """Return once the database answers; raise its last error after ``seconds``."""
    deadline = time.monotonic() + seconds
    while True:
        try:
            with engine.connect() as conn:
                conn.execute(text("SELECT 1"))
            return
        except OperationalError:
            if time.monotonic() >= deadline:
                raise
            time.sleep(1)


def _newer(revision: str | None) -> SchemaError:
    return SchemaError(
        f"the database was last used by a newer InfraLedger (schema {revision}); "
        "run that version or newer"
    )


def upgrade_schema(engine: Engine, revision: str = "head") -> None:
    """Bring the tables up to date, all in one transaction: it happens whole or not at all."""
    config = alembic_config()
    with engine.begin() as conn:
        conn.execute(text("SELECT pg_advisory_xact_lock(:key)"), {"key": _UPGRADE_LOCK})
        before = MigrationContext.configure(conn).get_current_revision()
        config.attributes["connection"] = conn
        try:
            command.upgrade(config, revision)
        except CommandError as exc:
            raise _newer(before) from exc
        after = MigrationContext.configure(conn).get_current_revision()
    if before != after:
        log.info("database schema upgraded from %s to %s", before or "empty", after)


def check_schema(engine: Engine) -> None:
    """For who may not upgrade: refuse a database that is not the one of this version."""
    now = current_revision(engine)
    if now == newest_revision():
        return
    known = {one.revision for one in ScriptDirectory.from_config(alembic_config()).walk_revisions()}
    if now is None or now in known:
        raise SchemaError(
            "the database is not up to date; start everything with: docker compose up -d --wait"
        )
    raise _newer(now)


def allow_app(engine: Engine, password: str, account: str = APP_ACCOUNT) -> None:
    """Make the account of the web pages and the worker, or put its password and rights right.
    It owns nothing, so it cannot change a table or turn off what protects the history."""
    with engine.begin() as conn:
        conn.execute(text("SELECT pg_advisory_xact_lock(:key)"), {"key": _UPGRADE_LOCK})
        quote = conn.dialect.identifier_preparer.quote
        name, database = quote(account), quote(conn.scalar(text("SELECT current_database()")))
        # Hashed here, so that the password itself is never in a statement or a log.
        hashed = conn.connection.driver_connection.pgconn.encrypt_password(
            password.encode(), account.encode(), b"scram-sha-256"
        ).decode()
        known = select(func.count()).select_from(text("pg_roles")).where(text("rolname = :name"))
        if not conn.scalar(known, {"name": account}):
            conn.exec_driver_sql(f"CREATE ROLE {name}")
        # Nobody may make a table, a temporary one included: one named like a real one could
        # stand in for it where the history is protected.
        statements = [
            f"ALTER ROLE {name} WITH LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION "
            f"NOBYPASSRLS PASSWORD '{hashed}'",
            f"REVOKE ALL ON DATABASE {database} FROM PUBLIC",
            f"GRANT CONNECT ON DATABASE {database} TO {name}",
            "REVOKE ALL ON SCHEMA public FROM PUBLIC",
            f"GRANT USAGE ON SCHEMA public TO {name}",
            f"REVOKE ALL ON ALL TABLES IN SCHEMA public FROM {name}",
            f"GRANT SELECT ON ALL TABLES IN SCHEMA public TO {name}",
        ]
        for table in Base.metadata.sorted_tables:
            rights = "INSERT, DELETE"
            if table.name == _KIND_STAYS:
                columns = ", ".join(quote(one.name) for one in table.columns if one.name != "kind")
                rights += f", UPDATE ({columns})"
            elif table.name != _LINES_STAY:
                rights += ", UPDATE"
            statements.append(f"GRANT {rights} ON {quote(table.name)} TO {name}")
        for statement in statements:
            conn.exec_driver_sql(statement)
