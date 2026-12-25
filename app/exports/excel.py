"""An export as sheets: one per kind of asset, and one for each thing that belongs to them."""

from __future__ import annotations

import re
from collections.abc import Iterable
from typing import Any

from app import sources
from app.exports.collect import Contents, ExportError, Group
from app.fields import COMPONENT_KINDS, KINDS, LISTED_HEADS, LISTED_PARTS, SIDES, Field
from app.models import Asset, Component, RackPanel

MOST_ROWS = 250_000

_NOT_IN_SHEET_NAMES = re.compile(r"[\[\]:*?/\\]")
_STATUS = {"active": "In service", "retired": "Retired"}

# A cell is text, a number, None, or {"date": ...} or {"time": ...} in ISO form.
Row = list[Any]


def _date(day: object) -> dict[str, str] | None:
    return {"date": str(day)} if day else None


def _yes(given: bool) -> str:
    return "Yes" if given else ""


def _cell(field: Field, value: str) -> Any:
    if not value:
        return None
    if field.type in ("number", "units", "vlan"):
        return int(value)
    return _date(value) if field.type == "date" else value


def _sheet(title: str, columns: Iterable[str], rows: list[Row]) -> dict[str, Any]:
    """Without the columns that nothing has a value for."""
    columns = list(columns)
    used = [i for i in range(len(columns)) if any(row[i] not in (None, "") for row in rows)]
    return {
        "title": title,
        "columns": [columns[i] for i in used],
        "rows": [[row[i] for i in used] for row in rows],
    }


def _sheet_name(title: str, used: set[str]) -> str:
    """At most 31 characters, and not one that is there already."""
    name = _NOT_IN_SHEET_NAMES.sub(" ", title).strip(" '")[:31].strip() or "Sheet"
    number = 1
    while name.lower() in used:
        number += 1
        name = f"{name[:27].rstrip()} {number}"
    used.add(name.lower())
    return name


def sheets(found: Contents) -> list[dict[str, Any]]:
    """What write.py makes the file of. The first one says what the export is."""
    result = [_kind_sheet(found, group) for group in found.groups]
    if found.choice.details:
        result += _detail_sheets(found)
    if found.jobs:
        rows = []
        for job in found.jobs:
            facts = dict(job.raw["facts"])
            told = [facts.get(label) for label in ("Mode", "Virtual machines", "Schedule")]
            rows.append([job.raw["name"], *told, job.source.name])
        columns = ("Name", "Mode", "Virtual machines", "Schedule", "Reported by")
        result.append(_sheet("Backup jobs", columns, rows))
    if found.found:
        rows = [
            [
                one.address,
                one.card,
                one.name,
                one.maker,
                one.model,
                one.ports or "Only ping",
                one.fitting,
                _time(found, one.record.last_seen_at),
                one.owner[1] if one.owner else "Not recorded yet",
                one.record.source.name,
            ]
            for one in found.found
        ]
        columns = (
            "Address",
            "MAC address",
            "Name",
            "Maker",
            "Model",
            "What answers, or how it is connected",
            "Can be read by",
            "Last seen",
            "Recorded as",
            "Found by",
        )
        result.append(_sheet("Found in networks", columns, rows))
    if found.changes is not None:
        result.append(_change_sheet(found))
    number = sum(len(sheet["rows"]) for sheet in result)
    if number > MOST_ROWS:
        raise ExportError(
            f"This would be {number:,} rows, which is too much for one file. Choose a part of "
            "it, or leave out the details."
        )
    used = {"about"}
    for sheet in result:
        sheet["title"] = _sheet_name(sheet["title"], used)
    return [_about(found, result), *result]


def _time(found: Contents, moment: Any) -> dict[str, str] | None:
    """In the time zone of the pages: Excel has none of its own."""
    if moment is None:
        return None
    local = moment.astimezone(found.zone).replace(tzinfo=None, microsecond=0)
    return {"time": local.isoformat()}


def _about(found: Contents, result: list[dict[str, Any]]) -> dict[str, Any]:
    rows: list[Row] = [list(row) for row in found.about()]
    rows += [[], ["Sheet", "Rows"]]
    heads = [len(rows)]
    rows += [[sheet["title"], len(sheet["rows"])] for sheet in result]
    if found.sources:
        rows += [[], ["Source", "Kind", "Last read completely", "Needs attention"]]
        heads.append(len(rows))
        for source, problems in found.sources:
            read = _time(found, source.last_success_at) or "Never"
            rows.append([source.name, sources.kind_words(source), read, problems])
    return {"title": "About", "columns": None, "rows": rows, "heads": heads}


def _kind_sheet(found: Contents, group: Group) -> dict[str, Any]:
    made, gone = group.kind.dates
    fields = group.kind.fields
    columns = [field.label for field in fields]
    columns += ["State", made, f"{made}: assumed", gone, "Reported by", "Last seen", "ID"]
    rows = []
    for asset in group.rows:
        period = asset.periods[-1]
        records = [one for one in found.records.get(asset.id, ()) if one.gone_at is None]
        seen = max((one.last_seen_at for one in records), default=None)
        rows.append(
            [
                *(_cell(field, found.value(asset, field.key, field.label)) for field in fields),
                _STATUS[asset.status],
                _date(period.installed_on),
                _yes(period.installed_assumed),
                _date(period.removed_on),
                ", ".join(dict.fromkeys(one.source.name for one in records)),
                _time(found, seen),
                asset.id,
            ]
        )
    return _sheet(group.kind.plural, columns, rows)


def _detail_sheets(found: Contents) -> list[dict[str, Any]]:
    whole = [asset for group in found.groups for asset in group.assets]
    result = []

    earlier = [
        [*_whose(asset), _date(period.installed_on), _date(period.removed_on), asset.id]
        for asset in whole
        for period in asset.periods[:-1]
    ]
    if earlier:
        columns = ("Name", "Kind", "Installed", "Removed", "ID")
        result.append(_sheet("In service before", columns, earlier))

    parts = [(asset, part) for asset in whole for part in found.parts(asset)]
    result += _part_sheets(parts)

    links, seen = [], set()
    chosen = {asset.id for asset in whole}
    for asset in whole:
        for link, words, other in found.links[asset.id]:
            # Between two that are both in here once, in the direction it was made.
            if link.id in seen or (other.id in chosen and link.from_id != asset.id):
                continue
            seen.add(link.id)
            links.append(
                [
                    *_whose(asset),
                    words,
                    other.name,
                    KINDS[other.kind].label,
                    "Retired" if other.status == "retired" else "",
                    asset.id,
                    other.id,
                ]
            )
    if links:
        columns = ("Name", "Kind", "Link", "Other", "Kind of other", "Other is", "ID", "Other ID")
        result.append(_sheet("Links", columns, links))

    if found.racked:
        rows = [
            [
                one.rack.name,
                one.unit,
                one.height,
                SIDES[one.side],
                *((one.label, "Panel") if isinstance(one, RackPanel) else _whose(one.asset)),
                one.ports if isinstance(one, RackPanel) else None,
                one.rack_id,
                None if isinstance(one, RackPanel) else one.asset_id,
            ]
            for one in found.racked
        ]
        columns = (
            "Rack",
            "Lowest unit",
            "Units",
            "Side",
            "Name",
            "Kind",
            "Ports",
            "Rack ID",
            "ID",
        )
        result.append(_sheet("In the racks", columns, rows))

    facts: list[Row] = []
    # Per title: every column that one of the sources has in it, and the rows by column.
    tables: dict[str, tuple[list[str], list[tuple[Asset, str, dict[str, str]]]]] = {}
    for asset in whole:
        for record in found.records.get(asset.id, ()):
            where = [*_whose(asset), record.source.name]
            facts += [[*where, label, value, asset.id] for label, value in record.raw["facts"]]
            for table in record.raw.get("tables", ()):
                heads, rows = tables.setdefault(table["title"], ([], []))
                heads += [head for head in table["columns"] if head not in heads]
                for row in table["rows"]:
                    cells = dict(zip(table["columns"], row, strict=True))
                    rows.append((asset, record.source.name, cells))
    if facts:
        columns = ("Name", "Kind", "Reported by", "What", "Value", "ID")
        result.append(_sheet("Reported details", columns, facts))
    for title, (heads, listed) in tables.items():
        if listed:
            rows = [
                [*_whose(asset), source, *(cells.get(head) for head in heads), asset.id]
                for asset, source, cells in listed
            ]
            columns = ("Of", "Kind", "Reported by", *heads, "ID")
            result.append(_sheet(title, columns, rows))
    return result


def _whose(asset: Asset) -> list[str]:
    return [asset.name, KINDS[asset.kind].label]


def _part_sheets(parts: list[tuple[Asset, Component]]) -> list[dict[str, Any]]:
    result = []
    hardware = [
        [
            *_whose(asset),
            COMPONENT_KINDS.get(part.kind, part.kind),
            part.name,
            part.model,
            part.serial_number,
            part.details,
            _date(part.added_on),
            _yes(part.added_assumed),
            _date(part.removed_on),
            asset.id,
        ]
        for asset, part in parts
        if part.kind not in LISTED_PARTS
    ]
    if hardware:
        columns = ("Of", "Kind", "Part", "Name", "Model", "Serial number", "Details")
        columns += ("Added", "Added: assumed", "Removed", "ID")
        result.append(_sheet("Parts", columns, hardware))
    for kind, (title, *columns) in LISTED_HEADS.items():
        rows = [
            [
                asset.name,
                part.name,
                part.model,
                part.details,
                _date(part.added_on),
                _date(part.removed_on),
                asset.id,
            ]
            for asset, part in parts
            if part.kind == kind
        ]
        if rows:
            columns = ("Of", *columns, "First seen", "Gone since", "ID")
            result.append(_sheet(title, columns, rows))
    return result


def _change_sheet(found: Contents) -> dict[str, Any]:
    rows = [
        [
            _time(found, change.at),
            change.actor,
            "Sync" if change.actor_kind == "source" else "Person",
            change.asset_name,
            KINDS[change.asset_kind].label,
            change.action[:1].upper() + change.action[1:],
            change.subject,
            change.old_value,
            change.new_value,
            change.asset_id,
        ]
        for change in found.changes or ()
    ]
    columns = ("When", "Who", "Person or sync", "Asset", "Kind", "What happened", "About")
    return _sheet("Changes", (*columns, "Old value", "New value", "ID"), rows)
