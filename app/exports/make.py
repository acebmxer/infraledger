"""From a choice to a file.

Someone who asks for an export gets a line in the table ``exports``. The worker makes them one
after the other, each in a process of its own (``python -m app.exports.make``), which has
write.py lay it out in another. The file is in the database for a day, only for that person. The
web pages wait a moment for it, so a small one is downloaded at once.
"""

from __future__ import annotations

import datetime as dt
import logging
import os
import re
import signal
import subprocess
import sys
import tempfile
import threading
import time
import unicodedata
from collections.abc import Callable, Iterator
from dataclasses import asdict
from pathlib import Path
from typing import IO
from zoneinfo import ZoneInfo

from sqlalchemy import ColumnElement, Engine, delete, func, insert, or_, select, update
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from app import zone
from app.config import Settings, database_url, log_level
from app.db import make_engine
from app.exports import excel, pdf
from app.exports.collect import Choice, ExportError, read, title_of
from app.logging_conf import configure_logging
from app.models import Export, ExportPiece, User
from app.security import utcnow

log = logging.getLogger("infraledger.exports")

KEPT = dt.timedelta(hours=24)
# So many of one person can wait or be made at a time.
MOST_WAITING = 5
# Nothing takes this long. It is there for one that hangs, which would hold up all others.
_LONGEST = 6 * 60 * 60
_LOOK_SECONDS = 0.5
_PIECE = 4 * 2**20

_TYPES = {
    "excel": (
        "xlsx",
        "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        "Excel",
    ),
    "pdf": ("pdf", "application/pdf", "PDF"),
}
FORMATS = tuple(_TYPES)

_BUSY = ("queued", "running")
_NOT_MADE = (
    "The file could not be made. The log of the worker container says why. It can be a lack of "
    "memory: choose a part of it."
)


def type_of(export: Export) -> str:
    return _TYPES[export.form][1]


def words_of(export: Export) -> str:
    """What is in it, for the activity log."""
    return f"{export.title} ({_TYPES[export.form][2]})"


# ---- for the web pages ----


def _there() -> ColumnElement[bool]:
    """For a query: those whose day is not over."""
    return or_(Export.finished_at.is_(None), Export.finished_at > func.now() - KEPT)


def ask(db: Session, user: User, choice: Choice, form: str, paper: str) -> int:
    """Have it made, or ExportError. The caller commits."""
    waiting = select(func.count()).where(Export.user_id == user.id, Export.state.in_(_BUSY))
    if db.scalar(waiting) >= MOST_WAITING:
        raise ExportError(
            f"{MOST_WAITING} of your exports are still being made. Wait for one, or remove one."
        )
    export = Export(
        user_id=user.id,
        made_by=user.username,
        form=form,
        paper=paper if paper in pdf.PAPERS else pdf.PAPERS[0],
        choice=asdict(choice),
        title=title_of(db, choice),
    )
    db.add(export)
    db.flush()
    return export.id


def wait(db: Session, export_id: int, seconds: float) -> Export | None:
    """The export, as soon as it is made or cannot be, or after so long. None: it is gone."""
    until = time.monotonic() + seconds
    while True:
        export = db.get(Export, export_id, populate_existing=True)
        # The connection is free for others meanwhile.
        db.commit()
        if export is None or export.state not in _BUSY or time.monotonic() >= until:
            return export
        time.sleep(0.2)


def of(db: Session, user: User) -> list[Export]:
    """Everything that someone asked for and can still get, newest first."""
    query = select(Export).where(Export.user_id == user.id, _there())
    return list(db.scalars(query.order_by(Export.id.desc())))


def one_of(db: Session, user: User, export_id: int) -> Export | None:
    return db.scalar(
        select(Export).where(Export.id == export_id, Export.user_id == user.id, _there())
    )


def data(sessions: Callable[[], Session], export_id: int) -> Iterator[bytes]:
    """The file, a piece at a time."""
    number = 0
    with sessions() as db:
        while piece := db.get(ExportPiece, (export_id, number)):
            yield piece.data
            db.expunge(piece)
            db.commit()
            number += 1


# ---- for the worker ----


def forget_old(db: Session) -> None:
    db.execute(delete(Export).where(~_there()))


def abandon_running(db: Session) -> None:
    """At the start of the worker nothing can be running."""
    words = "InfraLedger was stopped while this was made. Make it again."
    _end(db, Export.state == "running", words)


def _end(db: Session, which: ColumnElement[bool], words: str) -> None:
    new = {"state": "failed", "error": words, "finished_at": utcnow()}
    db.execute(update(Export).where(which).values(**new))


def claim(db: Session) -> int | None:
    """The next one that waits, which is running from now on. The caller commits."""
    export_id = db.scalar(
        select(Export.id).where(Export.state == "queued").order_by(Export.id).limit(1)
    )
    if export_id is not None:
        db.execute(update(Export).where(Export.id == export_id).values(state="running"))
    return export_id


class Exports:
    """Makes what people asked for, one at a time, on a thread of its own. One at a time,
    because each can take a whole processor core and much memory."""

    def __init__(self, engine: Engine, settings: Settings) -> None:
        self._engine = engine
        self._settings = settings

    def start(self) -> None:
        threading.Thread(target=self._work, daemon=True).start()

    def _work(self) -> None:
        while True:
            try:
                if not self.look():
                    time.sleep(_LOOK_SECONDS)
            except SQLAlchemyError:
                log.warning("the database did not answer; trying again")
                time.sleep(10)
            except Exception:
                log.exception("an export could not be started")
                time.sleep(10)

    def look(self) -> bool:
        """Make the next one. False when there is none."""
        with Session(self._engine) as db:
            export_id = claim(db)
            db.commit()
            if export_id is None:
                return False
            timezone = zone.applied(db, self._settings).timezone
        try:
            words = self._run(export_id, timezone)
        except OSError as exc:
            log.error("export %d could not be started: %s", export_id, exc)
            words = _NOT_MADE
        with Session(self._engine) as db:
            # Unless it was finished, which it says itself.
            _end(db, (Export.id == export_id) & (Export.state == "running"), words)
            db.commit()
        return True

    def _run(self, export_id: int, timezone: ZoneInfo) -> str:
        """Until it ends. Gives what is wrong if it did not finish."""
        process = subprocess.Popen(
            [sys.executable, "-m", "app.exports.make", str(export_id), timezone.key],
            cwd=Path(__file__).parents[2],
            stdin=subprocess.DEVNULL,
            # So that what it started is stopped with it.
            start_new_session=True,
        )
        until = time.monotonic() + _LONGEST
        try:
            while True:
                try:
                    code = process.wait(timeout=1)
                    if code:
                        log.error("the process of export %d ended early (%d)", export_id, code)
                    return _NOT_MADE
                except subprocess.TimeoutExpired:
                    pass
                if time.monotonic() > until:
                    return f"This took longer than {_LONGEST // 3600} hours, so it was stopped."
                with Session(self._engine) as db:
                    if db.scalar(select(Export.id).where(Export.id == export_id)) is None:
                        log.info("export %d was removed while it was made", export_id)
                        return ""
        finally:
            if process.poll() is None:
                os.killpg(process.pid, signal.SIGKILL)
                process.wait()


# ---- the process that makes one ----


def make(engine: Engine, export_id: int, timezone: ZoneInfo) -> None:
    """Make the file and keep it, or note why there is none."""
    with Session(engine) as db:
        export = db.get(Export, export_id)
        if export is None:
            return
        form, paper, made_by = export.form, export.paper, export.made_by
        choice = Choice(**export.choice)
    try:
        with tempfile.TemporaryFile() as file:
            with Session(engine) as db:
                # All of it as it was at one moment, also when a sync writes in between.
                db.connection(execution_options={"isolation_level": "REPEATABLE READ"})
                found = read(db, choice, made_by=made_by, zone=timezone)
                lines = excel.pieces(found) if form == "excel" else pdf.pieces(found, paper)
                _write(form, lines, file)
                title, day = found.title, found.made_at.astimezone(timezone).date()
            _keep(engine, export_id, title, f"{_slug(title)}-{day}.{_TYPES[form][0]}", file)
    except ExportError as exc:
        with Session(engine) as db:
            _end(db, Export.id == export_id, str(exc))
            db.commit()


def _keep(engine: Engine, export_id: int, title: str, name: str, file: IO[bytes]) -> None:
    size = file.seek(0, os.SEEK_END)
    file.seek(0)
    with Session(engine) as db:
        # Held until all is in, so that it cannot be removed in between.
        if db.get(Export, export_id, with_for_update=True) is None:
            return
        for number, data in enumerate(iter(lambda: file.read(_PIECE), b"")):
            db.execute(insert(ExportPiece).values(export_id=export_id, number=number, data=data))
        new = {"state": "done", "title": title, "name": f"infraledger-{name}", "size": size}
        db.execute(update(Export).where(Export.id == export_id).values(**new, finished_at=utcnow()))
        db.commit()


def _slug(title: str) -> str:
    """Letters that every system can have in the name of a file."""
    plain = unicodedata.normalize("NFKD", title).encode("ascii", "ignore").decode().lower()
    return re.sub(r"[^a-z0-9]+", "-", plain).strip("-")[:60].strip("-") or "export"


def _write(form: str, lines: Iterator[bytes], file: IO[bytes]) -> None:
    """Run write.py. Of the settings of this container it gets none."""
    env = {"HOME": "/tmp", "XDG_CACHE_HOME": "/tmp", "LANG": "C.UTF-8"}
    env |= {key: os.environ[key] for key in ("PATH", "TMPDIR") if key in os.environ}
    with tempfile.TemporaryFile() as said:
        process = subprocess.Popen(
            [sys.executable, "-m", "app.exports.write", form],
            stdin=subprocess.PIPE,
            stdout=file,
            stderr=said,
            cwd=Path(__file__).parents[2],
            env=env,
        )
        try:
            with process.stdin as given:
                given.writelines(lines)
        except BrokenPipeError:
            pass  # it ended early, and says why
        except BaseException:
            process.kill()
            raise
        finally:
            code = process.wait()
        if code == 0 and file.seek(0, os.SEEK_END):
            return
        said.seek(0)
        # The last line names the error. It has no contents of the export in it for a lack of
        # memory, the one that is likely.
        last = said.read().decode(errors="replace").strip().splitlines()[-1:] or ["no message"]
    log.error("%s export failed (%s): %.300s", form, code, last[0])
    raise ExportError(_NOT_MADE)


def main() -> None:
    configure_logging(log_level(os.environ))
    engine = make_engine(database_url(os.environ))
    make(engine, int(sys.argv[1]), ZoneInfo(sys.argv[2]))


if __name__ == "__main__":
    main()
