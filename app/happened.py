"""What happened to a computer between two readings, apart from what is recorded of it one by
one: software that was installed, updated or removed, a restart, another kernel, and being
switched on or off. And what changed of a template or a backup job.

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
# Of a virtual machine or host, in the words of its source.
POWER = "Power"
_ON = ("Running",)
_OFF = ("Halted", "Stopped", "Off")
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
        # In the order of now: the database keeps none.
        old = kept.get("noted", {})
        left = {label: value for label, value in old.items() if label not in item.noted}
        kept["noted"] = item.noted | left
    if by := before.get("noted_by", {}) | item.noted_by:
        kept["noted_by"] = by
    return kept


def kept_facts(before: dict[str, Any], item: Observed) -> list[list[str]]:
    """The facts that it could not tell this time."""
    told = {label for label, value in item.facts if value}
    return [one for one in before.get("facts", ()) if one[0] in item.keep_facts - told]


def kept_tables(before: dict[str, Any], item: Observed) -> list[dict[str, Any]]:
    """The lists that it could not tell this time."""
    told = {table.title for table in item.tables}
    missing = item.keep_tables - told
    return [table for table in before.get("tables", ()) if table["title"] in missing]


def between(before: dict[str, Any], now: dict[str, Any], zone: ZoneInfo) -> list[Happened]:
    """``before`` and ``now`` are what SourceRecord.raw holds after each reading."""
    found = [*_restart(before.get("boot"), now.get("boot"), zone), *noted(before, now)]
    tables = [{table["title"]: table for table in raw.get("tables", ())} for raw in (before, now)]
    for title in SOFTWARE:
        old, new = (listed.get(title) for listed in tables)
        if old and new and old["columns"] == new["columns"]:
            lines, words = _software(_versions(old), _versions(new))
            if lines:
                rest = [f"and {len(lines) - _MOST:,} more"] if len(lines) > _MOST else []
                found.append(("software", title, "", "\n".join([words, *lines[:_MOST], *rest])))
    return found


def noted(before: dict[str, Any], now: dict[str, Any]) -> list[Happened]:
    """What is another of Observed.noted. What was not told before is not news."""
    then, after = before.get("noted", {}), now.get("noted", {})
    return [
        ("changed", label, old, after[label])
        for label, old in then.items()
        if old and after.get(label, old) != old
    ]


def altered(before: dict[str, Any], now: dict[str, Any]) -> list[tuple[str, str, str]]:
    """The same of a template or backup job, of which it is also news that there was nothing:
    (label, old, new). Both are empty when no words tell the difference."""
    then, after = before.get("noted", {}), now.get("noted", {})
    old_by, new_by = before.get("noted_by", {}), now.get("noted_by", {})
    found = []
    for label in then.keys() & after.keys():
        old, new = then[label], after[label]
        if label in old_by and label in new_by:
            same = old_by[label] == new_by[label]
        else:
            same = old == new
        if not same:
            found.append((label, old, new) if old != new else (label, "", ""))
    order = list(after)
    return sorted(found, key=lambda one: order.index(one[0]))


def switched(old: str, new: str) -> str:
    """A change of POWER as a sentence."""
    if old in _OFF and new in _ON:
        return "Switched on"
    if old in _ON and new in _OFF:
        return "Switched off"
    return f"{POWER}: {old} → {new}"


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
