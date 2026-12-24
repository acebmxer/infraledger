"""The worker container: work that happens without anyone opening a page.

For now that is housekeeping. The syncs join it with the first collector.
"""

from __future__ import annotations

import logging
import signal
import sys
import threading
from pathlib import Path

from sqlalchemy import Engine
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from app.config import ConfigError, Settings, load_settings
from app.db import current_revision, make_engine, newest_revision
from app.logging_conf import configure_logging
from app.security import purge_expired

ROUND_SECONDS = 60
# Touched after every good round; app/healthcheck.py looks at its age.
HEARTBEAT = Path("/tmp/worker-alive")

log = logging.getLogger("infraledger.worker")


def one_round(engine: Engine, settings: Settings) -> bool:
    """Do everything that is due. False while the web container still has to
    upgrade the database."""
    if current_revision(engine) != newest_revision():
        return False
    with Session(engine) as db:
        purge_expired(db, settings)
        db.commit()
    return True


def main() -> None:
    try:
        settings = load_settings()
    except ConfigError as exc:
        sys.exit(f"The InfraLedger worker cannot start: {exc}")
    configure_logging(settings.log_level)
    engine = make_engine(settings.database_url)
    stop = threading.Event()
    for name in (signal.SIGTERM, signal.SIGINT):
        signal.signal(name, lambda *_: stop.set())

    log.info("worker started")
    ready = False
    while not stop.is_set():
        try:
            ready = one_round(engine, settings)
            if ready:
                HEARTBEAT.touch()
        except SQLAlchemyError:
            log.exception("this round failed; trying again")
        stop.wait(ROUND_SECONDS if ready else 2)
    log.info("worker stopped")


if __name__ == "__main__":
    main()
