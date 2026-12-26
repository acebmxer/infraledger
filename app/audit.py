"""The activity log: sign-ins, exports, and changes to users, stored logins, sources and
the check for updates."""

from __future__ import annotations

import datetime as dt
import logging

from sqlalchemy import delete, func, select
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.orm import Session

from app.models import AuditEvent, Preferences

# Not shorter, so that nobody can choose a day and be rid of what they just did.
MIN_DAYS = 30
MAX_DAYS = 3650
# So many lines at a time: a log that grew for long must not hold up the worker.
_AT_ONCE = 50_000

log = logging.getLogger("infraledger.activity")


class KeepError(ValueError):
    """Not a number of days that can be chosen; the message can be shown."""


def record(db: Session, event: str, *, username: str, ip: str, detail: str = "") -> None:
    """Add one entry, and the same line to the container log. The caller commits.

    ``username`` may be whatever someone typed on the sign-in page: it is cut
    short, and quoted in the log so it cannot fake another line. Never pass a
    password or any other secret.
    """
    username = username[:64]
    db.add(AuditEvent(event=event, username=username, ip=ip, detail=detail))
    log.info("%s user=%r ip=%s %r", event, username, ip, detail)


# ---- how long it is kept ----


def days_from(typed: str) -> int | None:
    """What was typed as the number of days. Nothing: for ever."""
    typed = typed.strip()
    if not typed:
        return None
    if not (typed.isascii() and typed.isdigit() and len(typed) <= 4) or not (
        MIN_DAYS <= int(typed) <= MAX_DAYS
    ):
        raise KeepError(f"The number of days must be from {MIN_DAYS} to {MAX_DAYS}, or empty.")
    return int(typed)


def kept_days(db: Session) -> int | None:
    return db.scalar(select(Preferences.activity_days).where(Preferences.id == 1))


def in_words(days: int | None) -> str:
    return f"{days} days" if days else "for ever"


def keep(db: Session, days: int | None) -> None:
    """Delete lines that are older from now on. The caller commits."""
    new = {"activity_days": days}
    row = insert(Preferences).values(id=1, **new)
    db.execute(row.on_conflict_do_update(index_elements=[Preferences.id], set_=new))


def forget_old(db: Session) -> None:
    """Delete the lines that are older than was chosen, if that was. Run by the worker."""
    days = kept_days(db)
    if days is None:
        return
    before = func.now() - dt.timedelta(days=days)
    old = select(AuditEvent.id).where(AuditEvent.at < before).order_by(AuditEvent.at)
    gone = db.execute(delete(AuditEvent).where(AuditEvent.id.in_(old.limit(_AT_ONCE)))).rowcount
    if gone:
        log.info("deleted %d lines that were older than %d days", gone, days)
