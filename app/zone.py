"""The time zone that dates and times are shown in.

INFRALEDGER_TIMEZONE gives the first one. What an admin chooses in the web pages is kept in the
database and goes before it.
"""

from __future__ import annotations

import logging
from dataclasses import replace
from functools import lru_cache
from zoneinfo import ZoneInfo, available_timezones

from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.orm import Session

from app.config import Settings
from app.models import Preferences

log = logging.getLogger("infraledger.zone")


class ZoneError(ValueError):
    """Not a time zone from the list; the message can be shown."""


@lru_cache(maxsize=1)
def names() -> tuple[str, ...]:
    """UTC, then the zones that are named after a place."""
    # The rest are old short names, such as "GB" and "EST", and files that are no zone.
    return ("UTC", *sorted(name for name in available_timezones() if "/" in name))


def groups(current: str) -> dict[str, list[tuple[str, str]]]:
    """What a page offers: per part of the world, each zone and how it is written. ``current``
    is there even when it is a name that the list leaves out."""
    found: dict[str, list[tuple[str, str]]] = {}
    for name in names() if current in names() else (current, *names()):
        part, _, place = name.partition("/")
        words = (place or part).replace("_", " ")
        found.setdefault(part if place else "General", []).append((name, words))
    return found


def chosen(db: Session) -> str | None:
    """What was chosen in the web pages, if anything was."""
    row = db.get(Preferences, 1)
    return row.timezone if row else None


def applied(db: Session, settings: Settings) -> Settings:
    """The settings with the zone that was chosen in the web pages, if one was."""
    name = chosen(db)
    if name is None or name == settings.timezone.key:
        return settings
    try:
        return replace(settings, timezone=ZoneInfo(name))
    except (KeyError, ValueError, OSError):
        log.warning("the chosen time zone %r is not known here; using %s", name, settings.timezone)
        return settings


def check(name: str, current: str) -> None:
    if name != current and name not in names():
        raise ZoneError("Choose a time zone from the list.")


def keep(db: Session, name: str) -> None:
    """Use this one from now on, once checked. The caller commits, and then gives the app its
    settings again."""
    row = insert(Preferences).values(id=1, timezone=name)
    db.execute(row.on_conflict_do_update(index_elements=[Preferences.id], set_={"timezone": name}))
