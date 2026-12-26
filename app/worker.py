"""The worker container: work that happens without anyone opening a page.

Each source that is on has a listener, which hears of changes as they happen and asks for
a sync. A sync always reads the whole source: that is quick, and leaves nothing to miss. The
reading itself has a process of its own (app/reading.py), so one that hangs stops no other.
Exports are made here too (app/exports/make.py).
"""

from __future__ import annotations

import logging
import signal
import sys
import threading
import time
from collections.abc import Callable
from pathlib import Path

from sqlalchemy import Engine, select, update
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from app import audit, matching, sources, sync, updates, zone
from app.collectors.base import CollectorError
from app.config import ConfigError, Settings, load_settings
from app.db import current_revision, make_engine, newest_revision
from app.exports import make as exports
from app.logging_conf import configure_logging
from app.models import Credential, Source
from app.security import purge_expired, utcnow

ROUND_SECONDS = 60
# How often to look for a requested sync.
_LOOK_SECONDS = 2
# Touched after every good round; app/healthcheck.py looks at its age.
HEARTBEAT = Path("/tmp/worker-alive")
_AT_ONCE = 4
_LIVE = [key for key, kind in sources.KINDS.items() if kind.live]

log = logging.getLogger("infraledger.worker")


def one_round(engine: Engine, settings: Settings) -> bool:
    """The housekeeping. False while the database still has to be upgraded."""
    if current_revision(engine) != newest_revision():
        return False
    with Session(engine) as db:
        settings = zone.applied(db, settings)
        purge_expired(db, settings)
        audit.forget_old(db)
        sync.forget_old_runs(db)
        exports.forget_old(db)
        db.commit()
        # Also what people added or changed by hand since the last sync.
        matching.run(db, settings)
        db.commit()
        sync.forget_people(db, settings)
        db.commit()
    return True


class Listener:
    """Hears of one source's changes on a thread of its own, until told to stop."""

    # A change seldom comes alone: wait for a quiet moment, but not for ever.
    QUIET = 5.0
    LONGEST = 30.0
    BETWEEN = 20.0
    RETRY = (5, 15, 60, 300)

    def __init__(self, engine: Engine, settings: Settings, source_id: int) -> None:
        self._engine = engine
        self._settings = settings
        self.source_id = source_id
        self._stop = threading.Event()
        self._lock = threading.Lock()
        self._first = self._last = 0.0
        self._asked = -self.BETWEEN
        self._thread = threading.Thread(target=self._listen, daemon=True)

    def start(self) -> Listener:
        self._thread.start()
        return self

    def stop(self) -> None:
        """Takes effect at the next event, at most half a minute away."""
        self._stop.set()

    def _note(self) -> None:
        with self._lock:
            self._last = time.monotonic()
            self._first = self._first or self._last

    def due(self) -> bool:
        """Whether changes are waiting that a sync should now pick up. Resets that."""
        with self._lock:
            now = time.monotonic()
            if not self._first or now - self._asked < self.BETWEEN:
                return False
            if now - self._last < self.QUIET and now - self._first < self.LONGEST:
                return False
            self._first, self._asked = 0.0, now
            return True

    def _live(self, on: bool) -> None:
        with Session(self._engine) as db:
            db.execute(
                update(Source)
                .where(Source.id == self.source_id)
                .values(live_since=utcnow() if on else None)
            )
            db.commit()

    def _listen(self) -> None:
        failures = 0
        while not self._stop.is_set():
            began = time.monotonic()
            try:
                with Session(self._engine) as db:
                    client = sources.open_client(
                        db, db.get_one(Source, self.source_id), self._settings
                    )
                with client:
                    for what, external_id in client.events():
                        if self._stop.is_set():
                            return
                        if what == "ready":
                            self._live(True)
                            # Whatever happened while nobody listened.
                            self._note()
                        elif what == "removed":
                            with Session(self._engine) as db:
                                sync.note_deleted(db, self.source_id, external_id)
                                db.commit()
                            self._note()
                        elif what == "changed":
                            self._note()
                log.info("source %d closed the stream of changes", self.source_id)
            except CollectorError as exc:
                log.warning("no live changes from source %d: %s", self.source_id, exc)
            except Exception:
                log.exception("listening to source %d failed", self.source_id)
            if self._stop.is_set():
                return
            try:
                self._live(False)
            except SQLAlchemyError:
                log.warning("the database did not answer")
            if time.monotonic() - began > max(self.RETRY):
                failures = 0  # it worked for a good while
            self._stop.wait(self.RETRY[min(failures, len(self.RETRY) - 1)])
            failures += 1


class Syncs:
    """Starts what is due, a few at a time, and keeps a listener on every source."""

    def __init__(self, engine: Engine, settings: Settings) -> None:
        self._engine = engine
        self._settings = settings
        self._slots = threading.Semaphore(_AT_ONCE)
        self._listeners: dict[int, tuple[object, Listener]] = {}

    def look(self) -> None:
        with Session(self._engine) as db:
            self._follow(db)
            for source_id, (_, listener) in self._listeners.items():
                if listener.due():
                    sync.request(db, source_id, "event")
            sync.queue_due(db)
            db.commit()
            for run_id in sync.claim(db):
                self._start(lambda run_id=run_id: self._run(run_id))

    @staticmethod
    def _start(work: Callable[[], None]) -> None:
        # Daemon threads: a stop does not wait for a slow source. The next start marks
        # what was cut off as failed, and the database keeps nothing half done.
        threading.Thread(target=work, daemon=True).start()

    def _run(self, run_id: int) -> None:
        with self._slots:
            try:
                with Session(self._engine) as db:
                    settings = zone.applied(db, self._settings)
                sync.run(self._engine, settings, run_id)
            except Exception:
                log.exception("sync %d could not be finished", run_id)
                self._give_up(run_id)

    def _give_up(self, run_id: int) -> None:
        """The database failed while writing the outcome. Without one, the source would
        count as busy until the next start."""
        for _ in range(30):
            try:
                with Session(self._engine) as db:
                    sync.fail(db, run_id, "The database failed during this.")
                    db.commit()
                return
            except SQLAlchemyError:
                time.sleep(10)

    def _follow(self, db: Session) -> None:
        """One listener per source that is on, replaced when its connection changes."""
        wanted = {
            source.id: (source.settings["url"], source.settings.get("certificate"), changed)
            for source, changed in db.execute(
                select(Source, Credential.changed_at)
                .join(Credential, Credential.id == Source.credential_id)
                .where(Source.enabled, Source.kind.in_(_LIVE))
            )
        }
        for source_id, (how, listener) in list(self._listeners.items()):
            if wanted.get(source_id) != how:
                listener.stop()
                del self._listeners[source_id]
        for source_id in wanted.keys() - self._listeners.keys():
            listener = Listener(self._engine, self._settings, source_id).start()
            self._listeners[source_id] = (wanted[source_id], listener)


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
    syncs: Syncs | None = None
    next_round = 0.0
    while not stop.is_set():
        try:
            if time.monotonic() >= next_round and one_round(engine, settings):
                next_round = time.monotonic() + ROUND_SECONDS
                if syncs is None:
                    with Session(engine) as db:
                        sync.abandon_running(db)
                        exports.abandon_running(db)
                        db.commit()
                    syncs = Syncs(engine, settings)
                    exports.Exports(engine, settings).start()
                updates.start_if_due(engine)
            if syncs is not None:
                syncs.look()
                HEARTBEAT.touch()
        except SQLAlchemyError:
            log.exception("this round failed; trying again")
        stop.wait(_LOOK_SECONDS)
    log.info("worker stopped")


if __name__ == "__main__":
    main()
