"""What happened to a computer between two readings, apart from what is recorded of it one by
one: software that was installed, updated or removed, a restart, and another kernel.

Only what a source told before is compared with what it tells now. No log is read, so of
several restarts between two readings only the last one is seen.
"""

from __future__ import annotations

import datetime as dt
from typing import Any
from zoneinfo import ZoneInfo

from app.collectors.base import Observed

# The tables that say which software there is: the name is in the first column.
SOFTWARE = ("Packages", "Updates")
# Up to this many are named in the line itself.
FEW = 3
_MOST = 500
# A clock that is put right moves the moment of the start a little.
_SAME_START = dt.timedelta(minutes=2)

# action, subject, old value, new value: as in a Change
Happened = tuple[str, str, str, str]


def remembered(before: dict[str, Any], item: Observed) -> dict[str, Any]:
    """What the next reading is compared with, for Observed ``item``. What it could not tell
    stays as it was ``before``."""
    kept = {key: before[key] for key in ("boot", "noted") if before.get(key)}
    if item.started:
        kept["boot"] = {"id": item.boot_id, "at": item.started.isoformat()}
    if item.noted:
        kept["noted"] = kept.get("noted", {}) | item.noted
    return kept


def kept_tables(before: dict[str, Any], item: Observed) -> list[dict[str, Any]]:
    """The lists that it could not tell this time."""
    told = {table.title for table in item.tables}
    missing = item.keep_tables - told
    return [table for table in before.get("tables", ()) if table["title"] in missing]


def between(before: dict[str, Any], now: dict[str, Any], zone: ZoneInfo) -> list[Happened]:
    """``before`` and ``now`` are what SourceRecord.raw holds after each reading."""
    found = [*_restart(before.get("boot"), now.get("boot"), zone)]
    noted = now.get("noted", {})
    for label, old in before.get("noted", {}).items():
        if old and noted.get(label, old) != old:
            found.append(("changed", label, old, noted[label]))
    tables = [{table["title"]: table for table in raw.get("tables", ())} for raw in (before, now)]
    for title in SOFTWARE:
        old, new = (listed.get(title) for listed in tables)
        if old and new and old["columns"] == new["columns"]:
            lines, words = _software(_versions(old), _versions(new))
            if lines:
                rest = [f"and {len(lines) - _MOST:,} more"] if len(lines) > _MOST else []
                found.append(("software", title, "", "\n".join([words, *lines[:_MOST], *rest])))
    return found


def _restart(before: dict | None, now: dict | None, zone: ZoneInfo) -> list[Happened]:
    if not before or not now:
        return []
    then, at = (dt.datetime.fromisoformat(one["at"]) for one in (before, now))
    if before["id"] and now["id"]:
        again = before["id"] != now["id"]
    else:
        again = at - then > _SAME_START
    old, new = (one.astimezone(zone).strftime("%Y-%m-%d %H:%M %Z") for one in (then, at))
    return [("restarted", "", old, new)] if again else []


def _versions(table: dict[str, Any]) -> dict[str, str]:
    """By name. Of some, such as the kernel, several versions are installed."""
    versions: dict[str, set[str]] = {}
    place = table["columns"].index("Version") if "Version" in table["columns"] else None
    for row in table["rows"]:
        versions.setdefault(row[0], set()).add(row[place] if place is not None else "")
    return {name: ", ".join(sorted(filter(None, some))) for name, some in versions.items()}


def _software(before: dict[str, str], now: dict[str, str]) -> tuple[list[str], str]:
    """A line for each that changed, and the numbers of them in words."""
    updated = [
        f"{name} {before[name] or 'without a version'} → {now[name] or 'without a version'}"
        for name in sorted(before.keys() & now.keys(), key=str.casefold)
        if before[name] != now[name]
    ]
    added, removed = (
        [f"{name} {one[name]}".strip() + word for name in sorted(names, key=str.casefold)]
        for names, one, word in (
            (now.keys() - before.keys(), now, " added"),
            (before.keys() - now.keys(), before, " removed"),
        )
    )
    counts = ((updated, "updated"), (added, "added"), (removed, "removed"))
    words = ", ".join(f"{len(lines):,} {word}" for lines, word in counts if lines)
    return [*updated, *added, *removed], words


def names(told: str) -> list[str]:
    """The lines below the numbers, of the new value of a change of software."""
    return told.splitlines()[1:]


def in_words(subject: str, told: str) -> str:
    """The same as one line: the numbers, or the names when there are only a few."""
    lines = names(told)
    return f"{subject}: " + ("; ".join(lines) if len(lines) <= FEW else told.partition("\n")[0])
