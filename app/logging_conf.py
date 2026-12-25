"""Logging: one line per event on standard output, for ``docker compose logs``."""

from __future__ import annotations

import logging


def configure_logging(level: str) -> None:
    logging.basicConfig(level=level, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    # Alembic announces itself on every look at the schema version, which the worker
    # does each minute. app/db.py logs a real upgrade.
    logging.getLogger("alembic").setLevel(logging.WARNING)
    # One line per request to a source is too much; app/worker.py logs each sync. At debug
    # level, httpcore also writes the headers of each answer, and those can hold a token.
    for library in ("httpx", "httpcore", "asyncssh", "smbprotocol", "spnego"):
        logging.getLogger(library).setLevel(logging.WARNING)
