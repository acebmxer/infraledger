"""Brings the database up to date and gives the app its own account there.

Run by the short-lived ``upgrade`` container at every start. It is the only one of InfraLedger's
that gets the database's main password. The web pages and the worker use an account that can
read and write rows, but not switch off what protects the history.
"""

from __future__ import annotations

import os
import sys

from sqlalchemy.exc import OperationalError

from app.config import ConfigError, app_password, database_url, log_level
from app.db import SchemaError, allow_app, make_engine, upgrade_schema, wait_for_database
from app.logging_conf import configure_logging


def main() -> None:
    try:
        configure_logging(log_level(os.environ))
        password = app_password(os.environ)
        engine = make_engine(database_url(os.environ, main=True))
        wait_for_database(engine)
        upgrade_schema(engine)
        if password:
            allow_app(engine, password)
        engine.dispose()
    except (ConfigError, SchemaError) as exc:
        sys.exit(f"InfraLedger cannot start: {exc}")
    except OperationalError as exc:
        sys.exit(f"InfraLedger cannot start: the database does not answer ({exc.orig})")


if __name__ == "__main__":
    main()
