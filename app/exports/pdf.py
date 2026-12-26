"""An export as a report to read or print: app/templates/report.html, filled in."""

from __future__ import annotations

import re
from collections.abc import Iterable
from typing import Any

from app import sources
from app.dependencies import change_words, templates
from app.exports.collect import Contents, ExportError, Group
from app.fields import COMPONENT_KINDS, KINDS, LISTED_HEADS, LISTED_PARTS, SETUP_PARTS
from app.models import Asset, RackPanel

MOST_LINES = 10_000
PAPERS = ("A4", "Letter")

# What the list of each kind shows. A kind of a directory has its own columns.
_COLUMNS = {
    "device": ("device_type", "manufacturer", "model", "serial_number", "ip_address"),
    "vm": ("os", "cpus", "memory", "ip_address"),
    "network": ("vlan", "subnet", "gateway"),
    "storage": ("storage_type", "capacity", "address"),
    "rack": ("height", "location", "manufacturer", "model"),
}
# A longer list that a source reports, such as every package, is only in the Excel file.
_LONG_TABLE = 50
# More than this does not fit beside another value.
_WIDE = 44
# Nor does one word longer than a UUID, such as a path: it would be cut in two.
_LONG_WORD = 36
_PER_LINE = 90

# In a table, a word of up to this many letters is never cut in two, and a date never at
# all. Longer ones, such as a registry path, have to be.
_WHOLE_WORD = 26
_DATE = re.compile(r"\d{4}-\d\d-\d\d( \d\d:\d\d)?")
# About how many letters fit beside each other, and what the space around a column takes.
_ACROSS = 110
_AROUND = 2


def html(found: Contents, paper: str) -> str:
    """The report as one page of HTML, or ExportError when it would be too long."""
    single = found.choice.about[0] == "asset"
    sections = [
        {
            "title": group.kind.plural,
            "number": len(group.assets) + len(group.also),
            "list": None if single else _list(found, group),
            "assets": [_asset(found, one) for one in _by_name(group)],
        }
        for group in found.groups
    ]
    others = _others(found)
    changes = [
        [
            found.when(change.at),
            change.actor + (" (sync)" if change.actor_kind == "source" else ""),
            change.asset_name,
            change_words(change),
        ]
        for change in found.changes or ()
    ]
    lines = _lines([sections, others, changes])
    if lines > MOST_LINES:
        raise ExportError(
            f"This would be a PDF of about {lines:,} lines, and {MOST_LINES:,} is the most. "
            "Choose a part of it, leave out the details, or make an Excel file."
        )
    return templates.env.get_template("report.html").render(
        paper=paper if paper in PAPERS else PAPERS[0],
        title=found.title,
        about=found.about(),
        sources=[
            [
                source.name,
                sources.kind_words(source),
                found.when(source.last_success_at) if source.last_success_at else "Never",
                problems,
            ]
            for source, problems in found.sources
        ],
        single=single,
        wraps=_wraps,
        sections=sections,
        others=others,
        changes=None if found.changes is None else changes,
    )


def _lines(given: Any) -> int:
    """About how many lines it all takes."""
    if isinstance(given, str):
        return len(given) // _PER_LINE
    if isinstance(given, dict):
        return 1 + sum(_lines(one) for one in given.values())
    if isinstance(given, list | tuple):
        flat = all(one is None or isinstance(one, str) for one in given)
        return int(flat) + sum(_lines(one) for one in given)
    return 0


def _by_name(group: Group) -> list[Asset]:
    return sorted(group.assets, key=lambda one: (one.name.lower(), one.id))


def _list(found: Contents, group: Group) -> dict[str, Any]:
    keys = group.kind.columns or _COLUMNS[group.key]
    fields = [field for field in group.kind.fields if field.key in keys]
    rows = []
    for asset in group.rows:
        row = [asset.name, *(found.value(asset, one.key, one.label) for one in fields)]
        row.append(str(asset.periods[-1].installed_on))
        if found.everything_ever:
            row.append("Retired" if asset.status == "retired" else "In service")
        rows.append(row)
    columns = ["Name", *(field.label for field in fields), group.kind.dates[0]]
    return _table("", columns + (["State"] if found.everything_ever else []), rows)


def _table(title: str, columns: Iterable[str], rows: list[list[str]]) -> dict[str, Any]:
    """Without the columns that nothing has a value for."""
    columns = list(columns)
    used = [i for i in range(len(columns)) if any(row[i] for row in rows)]
    return {
        "title": title,
        "columns": [columns[i] for i in used],
        "rows": [[row[i] or "" for i in used] for row in rows],
    }


def _wraps(rows: list[list[str]]) -> list[list[str]]:
    """For each cell of a table, how its text may wrap: a class of report.html.

    With so many columns that whole words would not fit on the page, anything may be cut.
    """
    result = []
    widest: dict[int, int] = {}
    for row in rows:
        classes = []
        for i, value in enumerate(row):
            text = value or ""
            size = max(map(len, text.split()), default=0)
            if _DATE.fullmatch(text):
                # Its time may go below it.
                classes.append("date")
            elif size <= _WHOLE_WORD:
                classes.append("whole")
            else:
                size = 0
                classes.append("")
            widest[i] = max(widest.get(i, 0), size)
        result.append(classes)
    if sum(size + _AROUND for size in widest.values()) > _ACROSS:
        return [[""] * len(row) for row in rows]
    return result


def _short(value: str) -> bool:
    """Whether another value fits beside it."""
    longest = max(map(len, value.split()), default=0)
    return len(value) <= _WIDE and longest <= _LONG_WORD and "\n" not in value


def _pairs(facts: Iterable[tuple[str, str]]) -> list[list[tuple[str, str]]]:
    """Label and value, two beside each other where both are short."""
    rows: list[list[tuple[str, str]]] = []
    for label, value in facts:
        if not value:
            continue
        last = rows[-1] if rows else []
        if len(last) == 1 and _short(value) and _short(last[0][1]):
            last.append((label, value))
        else:
            rows.append([(label, value)])
    return rows


def _asset(found: Contents, asset: Asset) -> dict[str, Any] | None:
    if not found.choice.details:
        return None
    kind = KINDS[asset.kind]
    made, gone = kind.dates
    facts = [(field.label, asset.shown.get(field.key, "")) for field in kind.fields[1:]]
    for period in asset.periods:
        assumed = " (assumed)" if period.installed_assumed else ""
        facts.append((made, f"{period.installed_on}{assumed}"))
        if period.removed_on:
            facts.append((gone, str(period.removed_on)))
    facts += [
        ("Rack", f"{one.rack.name}, {one.units}")
        for one in found.places
        if one.asset_id == asset.id
    ]
    linked: dict[str, list[str]] = {}
    for _, words, other in found.links[asset.id]:
        name = other.name + (" (retired)" if other.status == "retired" else "")
        linked.setdefault(words, []).append(name)

    tables, too_long = _parts(found, asset)
    contents = [
        [one.units.capitalize(), one.label, one.about]
        if isinstance(one, RackPanel)
        else [one.units.capitalize(), one.asset.name, one.asset.shown.get("model", "")]
        for one in found.racked
        if one.rack_id == asset.id
    ]
    if contents:
        tables.insert(
            0, _table("From the top down", ("Units", "Device or panel", "Model or ports"), contents)
        )
    reports = []
    for record in found.records.get(asset.id, ()):
        left_out = []
        listed = []
        for table in record.raw.get("tables", ()):
            size = len(table["rows"])
            if size > _LONG_TABLE:
                left_out.append(f"{table['title']} ({size:,})")
            elif size:
                listed.append(_table(table["title"], table["columns"], table["rows"]))
        seen = "no longer there, last seen" if record.gone_at else "last seen"
        reports.append(
            {
                "title": f"Reported by {record.source.name}, {seen} "
                f"{found.when(record.last_seen_at)}",
                "facts": _pairs(record.raw["facts"]),
                "tables": listed,
                "left_out": ", ".join(left_out),
            }
        )
    return {
        "name": asset.name,
        "retired": asset.status == "retired",
        "facts": _pairs(facts),
        "links": [(words, ", ".join(names)) for words, names in linked.items()],
        "tables": tables,
        "left_out": ", ".join(too_long),
        "reports": reports,
    }


def _parts(found: Contents, asset: Asset) -> tuple[list[dict[str, Any]], list[str]]:
    """Its parts, and the names of the lists that are too long for here."""
    parts = found.parts(asset)
    tables: list[dict[str, Any]] = []
    left_out: list[str] = []
    hardware = [
        [
            COMPONENT_KINDS.get(part.kind, part.kind),
            part.name,
            part.model,
            part.serial_number,
            part.details,
            str(part.added_on),
            str(part.removed_on or ""),
        ]
        for part in parts
        if part.kind not in LISTED_PARTS
    ]
    if hardware:
        columns = ("Part", "Name", "Model", "Serial number", "Details", "Added", "Removed")
        tables.append(_table("Parts", columns, hardware))
    for kind, (title, *columns) in LISTED_HEADS.items():
        rows = [
            [part.name, part.model, part.details, str(part.added_on), str(part.removed_on or "")]
            for part in parts
            if part.kind == kind
        ]
        if len(rows) > _LONG_TABLE and kind in SETUP_PARTS:
            left_out.append(f"{title} ({len(rows):,})")
        elif rows:
            rows.sort(key=lambda row: (row[1].lower(), row[0].lower()))
            tables.append(_table(title, [*columns, "First seen", "Gone since"], rows))
    return tables, left_out


def _others(found: Contents) -> list[dict[str, Any]]:
    result = []
    if found.jobs:
        rows = []
        for job in found.jobs:
            facts = dict(job.raw["facts"])
            told = [facts.get(label) for label in ("Mode", "Virtual machines", "Schedule")]
            rows.append([job.raw["name"], *told, job.source.name])
        columns = ("Name", "Mode", "Virtual machines", "Schedule", "Reported by")
        result.append(_table("Backup jobs", columns, rows))
    if found.found:
        rows = [
            [
                one.address or one.card,
                one.name,
                " ".join(filter(None, (one.maker, one.model))),
                one.ports or "Only ping",
                one.fitting,
                found.when(one.record.last_seen_at),
                one.owner[1] if one.owner else "Not recorded yet",
            ]
            for one in found.found
        ]
        columns = (
            "Address",
            "Name",
            "Maker and model",
            "What answers, or how connected",
            "Can be read by",
            "Last seen",
            "Recorded as",
        )
        result.append(_table("Found in networks", columns, rows))
    return result
