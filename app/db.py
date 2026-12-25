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
from sqlalchemy import Engine, create_engine, text
from sqlalchemy.engine import URL
from sqlalchemy.exc import OperationalError

log = logging.getLogger("infraledger.db")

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
            raise SchemaError(
                f"the database was last used by a newer InfraLedger (schema {before}); "
                "run that version or newer"
            ) from exc
        after = MigrationContext.configure(conn).get_current_revision()
    if before != after:
        log.info("database schema upgraded from %s to %s", before or "empty", after)
