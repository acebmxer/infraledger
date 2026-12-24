"""From a choice to a file."""

from __future__ import annotations

import json
import logging
import os
import re
import subprocess
import sys
import threading
import unicodedata
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from sqlalchemy.orm import Session, sessionmaker

from app.config import Settings
from app.exports import excel, pdf
from app.exports.collect import Choice, ExportError, read
from app.security import today

log = logging.getLogger("infraledger.exports")

_SECONDS = 180
_WAIT_SECONDS = 20
# One at a time: a long one takes a whole processor core and much memory.
_one_at_a_time = threading.Lock()


@dataclass(frozen=True)
class File:
    name: str
    type: str
    data: bytes
    # What is in it, for the activity log.
    about: str


_TYPES = {
    "excel": (
        "xlsx",
        "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        "Excel",
        excel.MOST_ROWS,
    ),
    "pdf": ("pdf", "application/pdf", "PDF", pdf.MOST_LINES),
}
FORMATS = tuple(_TYPES)


def make(
    sessions: sessionmaker[Session],
    settings: Settings,
    choice: Choice,
    form: str,
    *,
    made_by: str,
    people: bool,
    paper: str = "A4",
) -> File:
    """The file, or ExportError. ``form``: one of FORMATS."""
    ending, kind, words, most = _TYPES[form]
    if not _one_at_a_time.acquire(timeout=_WAIT_SECONDS):
        raise ExportError("Another export is being made. Try again in a minute.")
    try:
        with sessions() as db:
            # All of it as it was at one moment, also when a sync writes in between.
            db.connection(execution_options={"isolation_level": "REPEATABLE READ"})
            found = read(
                db, choice, made_by=made_by, people=people, zone=settings.timezone, most=most
            )
            given = excel.sheets(found) if form == "excel" else pdf.html(found, paper)
        data = _write(form, given)
    finally:
        _one_at_a_time.release()
    name = f"infraledger-{_slug(found.title)}-{today(settings).isoformat()}.{ending}"
    return File(name, kind, data, f"{found.title} ({words})")


def _slug(title: str) -> str:
    """Letters that every system can have in the name of a file."""
    plain = unicodedata.normalize("NFKD", title).encode("ascii", "ignore").decode().lower()
    return re.sub(r"[^a-z0-9]+", "-", plain).strip("-")[:60].strip("-") or "export"


def _write(form: str, given: Any) -> bytes:
    """Run write.py. Of the settings of this container it gets none."""
    env = {"HOME": "/tmp", "XDG_CACHE_HOME": "/tmp", "LANG": "C.UTF-8"}
    env |= {key: os.environ[key] for key in ("PATH", "TMPDIR") if key in os.environ}
    try:
        done = subprocess.run(
            [sys.executable, "-m", "app.exports.write", form],
            input=json.dumps(given).encode(),
            capture_output=True,
            cwd=Path(__file__).parents[2],
            env=env,
            timeout=_SECONDS,
        )
    except subprocess.TimeoutExpired as exc:
        raise ExportError("This took too long. Choose a part of it.") from exc
    if done.returncode != 0 or not done.stdout:
        # The last line names the error. It has no contents of the export in it for a
        # lack of memory, the one that is likely.
        last = done.stderr.decode(errors="replace").strip().splitlines()[-1:] or ["no message"]
        log.error("%s export failed (%s): %.300s", form, done.returncode, last[0])
        raise ExportError(
            "The file could not be made. The log of the web container says why. With a large "
            "export it is often a lack of memory: choose a part of it."
        )
    return done.stdout
