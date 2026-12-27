"""An export as sheets: one per kind of asset, and one for each thing that belongs to them.

The assets are gone through once. Each adds its rows to the sheets they belong in, which are
kept compressed until all are complete, so a long list takes little memory.
"""

from __future__ import annotations

import gzip
import itertools
import json
import re
import tempfile
from collections.abc import Iterable, Iterator, Sequence
from typing import IO, Any

from app import netmap, sources
from app.exports.collect import Contents, Group, One
from app.fields import COMPONENT_KINDS, KINDS, LISTED_HEADS, LISTED_PARTS, SIDES, Field
from app.models import Asset, RackPanel

# One sheet of Excel has room for these and its heads. A longer list goes on in the next.
MOST_ROWS = 1_048_575
# The width of a column follows from so many rows.
_MEASURED = 2_000

_NOT_IN_SHEET_NAMES = re.compile(r"[\[\]:*?/\\]")
_STATUS = {"active": "In service", "retired": "Retired"}

# A cell is text, a number, None, or {"date": ...} or {"time": ...} in ISO form.
Row = list[Any]


class _Sheet:
    """One list, for which rows come in any number."""

    def __init__(self, title: str, columns: Sequence[str], last: int | None = None) -> None:
        """``last``: the column that goes behind those that are added."""
        self.title = title
        self.columns = list(columns)
        self._own = len(columns)
        self._last = last
        self.number = 0
        self.size = 0
        self._used = [False] * len(columns)
        self._widths = [len(words) + 4 for words in columns]
        self._file: IO[bytes] | None = None
        self._rows: gzip.GzipFile | None = None

    def add_columns(self, columns: Iterable[str]) -> list[int]:
        """Those that are not added yet, and the place of each."""
        for words in columns:
            if words not in self.columns[self._own :]:
                self.columns.append(words)
                self._used.append(False)
                self._widths.append(len(words) + 4)
        return [self.columns.index(words, self._own) for words in columns]

    def add(self, row: Row) -> None:
        """It may be shorter than there are columns."""
        for i, value in enumerate(row):
            if value not in (None, ""):
                self._used[i] = True
                if self.number < _MEASURED:
                    self._widths[i] = max(self._widths[i], _width(value))
        if self._rows is None:
            self._file = tempfile.TemporaryFile()
            self._rows = gzip.GzipFile(fileobj=self._file, mode="wb", compresslevel=1)
        line = _line(row)
        self._rows.write(line)
        self.number += 1
        self.size += len(line)

    def sent(self, titles: Sequence[str]) -> Iterator[bytes]:
        """For write.py: what each sheet is, and its rows. ``titles``: as many as it takes.
        Without the columns that nothing has a value for."""
        order = [i for i, used in enumerate(self._used) if used or not self.number]
        order.sort(key=lambda i: i == self._last)
        left = self.number
        rows = self._again()
        for title in titles:
            now = min(left, MOST_ROWS)
            left -= now
            yield _line(
                {
                    "title": title,
                    "columns": [self.columns[i] for i in order],
                    "widths": [self._widths[i] for i in order],
                    "order": order,
                    "rows": now,
                    "size": self.size,
                }
            )
            yield from itertools.islice(rows, now)

    def _again(self) -> Iterator[bytes]:
        if self._rows is None or self._file is None:
            return
        self._rows.close()
        self._file.seek(0)
        with self._file, gzip.GzipFile(fileobj=self._file, mode="rb") as rows:
            yield from rows


def _line(given: Any) -> bytes:
    return json.dumps(given).encode() + b"\n"


def _width(value: Any) -> int:
    """Wide enough for this; longer text wraps."""
    if isinstance(value, dict):
        return 17
    return max(map(len, str(value).splitlines()), default=0) + 2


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


def _sheet_name(title: str, used: set[str]) -> str:
    """At most 31 characters, and not one that is there already."""
    name = _NOT_IN_SHEET_NAMES.sub(" ", title).strip(" '")[:31].strip() or "Sheet"
    number, whole = 1, name
    while name.lower() in used:
        number += 1
        name = f"{whole[: 30 - len(str(number))].rstrip()} {number}"
    used.add(name.lower())
    return name


def pieces(found: Contents) -> Iterator[bytes]:
    """What write.py makes the file of: per sheet one line that says what it is, and then its
    rows. The first one says what the export is."""
    sheets = _Sheets(found)
    used = {"about"}
    named = [
        (sheet, [_sheet_name(sheet.title, used) for _ in range(0, max(sheet.number, 1), MOST_ROWS)])
        for sheet in sheets.all()
    ]
    yield from _about(found, named)
    for sheet, titles in named:
        yield from sheet.sent(titles)


def _time(found: Contents, moment: Any) -> dict[str, str] | None:
    """In the time zone of the pages: Excel has none of its own."""
    if moment is None:
        return None
    local = moment.astimezone(found.zone).replace(tzinfo=None, microsecond=0)
    return {"time": local.isoformat()}


def _about(found: Contents, named: list[tuple[_Sheet, list[str]]]) -> Iterator[bytes]:
    rows: list[Row] = [list(row) for row in found.about()]
    rows += [[], ["Sheet", "Rows"]]
    heads = [len(rows)]
    for sheet, titles in named:
        for i, title in enumerate(titles):
            rows.append([title, min(sheet.number - i * MOST_ROWS, MOST_ROWS)])
    if found.sources:
        rows += [[], ["Source", "Kind", "Last read completely", "Needs attention"]]
        heads.append(len(rows))
        for source, problems in found.sources:
            read = _time(found, source.last_success_at) or "Never"
            rows.append([source.name, sources.kind_words(source), read, problems])
    widths = [
        max((_width(row[i]) for row in rows if len(row) > i), default=0)
        for i in range(max(map(len, rows)))
    ]
    yield _line({"title": "About", "widths": widths, "heads": heads, "rows": len(rows), "size": 0})
    yield from map(_line, rows)


def _whose(asset: Asset) -> list[str]:
    return [asset.name, KINDS[asset.kind].label]


class _Sheets:
    """Every sheet but the first, filled."""

    def __init__(self, found: Contents) -> None:
        self.found = found
        self.kinds: list[_Sheet] = []
        columns = ("Name", "Kind", "Installed", "Removed", "ID")
        self.before = _Sheet("In service before", columns)
        columns = ("Of", "Kind", "Part", "Name", "Model", "Serial number", "Details")
        self.hardware = _Sheet("Parts", (*columns, "Added", "Added: assumed", "Removed", "ID"))
        self.parts = {
            kind: _Sheet(title, ("Of", *columns, "First seen", "Gone since", "ID"))
            for kind, (title, *columns) in LISTED_HEADS.items()
        }
        columns = ("Name", "Kind", "Link", "Other", "Kind of other", "Other is", "ID", "Other ID")
        self.links = _Sheet("Links", columns)
        columns = ("Name", "Kind", "Reported by", "What", "Value", "ID")
        self.facts = _Sheet("Reported details", columns)
        # Per title of a list that sources report. Each may have columns that others lack.
        self.tables: dict[str, _Sheet] = {}
        self._told: set[int] = set()
        self._whole = {asset_id for group in found.groups for asset_id in group.assets}
        for group in found.groups:
            self._kind(group)

    def all(self) -> list[_Sheet]:
        """Those with anything in them, and the changes if those were asked for."""
        found = [*self.kinds, self.before, self.hardware, *self.parts.values(), self.links]
        found += [self._racks(), self._cables(), self.facts, *self.tables.values()]
        found += [self._templates(), self._jobs(), self._answered()]
        result = [sheet for sheet in found if sheet.number]
        return result if self.found.changes is None else [*result, self._changes()]

    def _kind(self, group: Group) -> None:
        made, gone = group.kind.dates
        columns = [field.label for field in group.kind.fields]
        columns += ["State", made, f"{made}: assumed", gone, "Reported by", "Last seen", "ID"]
        sheet = _Sheet(group.kind.plural, columns)
        self.kinds.append(sheet)
        # A machine that is only listed here for its account is told of under its own kind.
        own = set(group.assets)
        for one in self.found.each(group.listed):
            sheet.add(self._fields(group, one))
            if one.asset.id in own:
                self._details(one)

    def _fields(self, group: Group, one: One) -> Row:
        asset, found = one.asset, self.found
        period = asset.periods[-1]
        records = [record for record in one.records if record.gone_at is None]
        seen = max((record.last_seen_at for record in records), default=None)
        return [
            *(
                _cell(field, found.value(asset, field.key, field.label))
                for field in group.kind.fields
            ),
            _STATUS[asset.status],
            _date(period.installed_on),
            _yes(period.installed_assumed),
            _date(period.removed_on),
            ", ".join(dict.fromkeys(record.source.name for record in records)),
            _time(found, seen),
            asset.id,
        ]

    def _details(self, one: One) -> None:
        asset = one.asset
        for period in asset.periods[:-1]:
            days = _date(period.installed_on), _date(period.removed_on)
            self.before.add([*_whose(asset), *days, asset.id])
        self._parts(asset)
        for link, words, other in one.links:
            # Between two that are both in here once, in the direction it was made.
            if link.id in self._told or (other.id in self._whole and link.from_id != asset.id):
                continue
            self._told.add(link.id)
            state = "Retired" if other.status == "retired" else ""
            about = [other.name, KINDS[other.kind].label, state, asset.id, other.id]
            self.links.add([*_whose(asset), words, *about])
        for record in one.records:
            where = [*_whose(asset), record.source.name]
            for label, value in record.raw["facts"]:
                self.facts.add([*where, label, value, asset.id])
            for table in record.raw.get("tables", ()):
                self._table(asset, where, table)

    def _table(self, asset: Asset, where: Row, table: dict[str, Any]) -> None:
        if not table["rows"]:
            return
        own = ("Of", "Kind", "Reported by", "ID")
        sheet = self.tables.setdefault(table["title"], _Sheet(table["title"], own, last=3))
        places = sheet.add_columns(table["columns"])
        for row in table["rows"]:
            cells = [*where, asset.id, *[None] * (len(sheet.columns) - len(own))]
            for i, value in zip(places, row, strict=True):
                cells[i] = value
            sheet.add(cells)

    def _parts(self, asset: Asset) -> None:
        for part in self.found.parts(asset):
            days = _date(part.added_on), _date(part.removed_on)
            if part.kind in LISTED_PARTS:
                self.parts[part.kind].add(
                    [asset.name, part.name, part.model, part.details, *days, asset.id]
                )
                continue
            self.hardware.add(
                [
                    *_whose(asset),
                    COMPONENT_KINDS.get(part.kind, part.kind),
                    part.name,
                    part.model,
                    part.serial_number,
                    part.details,
                    days[0],
                    _yes(part.added_assumed),
                    days[1],
                    asset.id,
                ]
            )

    def _racks(self) -> _Sheet:
        columns = ("Rack", "Lowest unit", "Units", "Side", "Name", "Kind", "Ports", "Rack ID", "ID")
        sheet = _Sheet("In the racks", columns)
        for one in self.found.racked:
            where = [one.rack.name, one.unit, one.height, SIDES[one.side]]
            if isinstance(one, RackPanel):
                sheet.add([*where, one.label, "Panel", one.ports, one.rack_id, None])
            else:
                sheet.add([*where, *_whose(one.asset), None, one.rack_id, one.asset_id])
        return sheet

    def _cables(self) -> _Sheet:
        columns = ("Device", "Port", "Connected to", "Port there", "Known by", "Note")
        sheet = _Sheet("Cabling", (*columns, "ID", "ID there"))
        for line in self.found.cables:
            ends = [line.a.name, line.a_port, line.b.name, line.b_port]
            how = [netmap.HOW[line.how], line.note]
            sheet.add([*ends, *how, line.a.asset_id, line.b.asset_id])
        return sheet

    def _templates(self) -> _Sheet:
        columns = ("Name", "Where", "Description", "Comes with the system", "Reported by")
        sheet = _Sheet("Templates", columns)
        for one in self.found.templates:
            facts = dict(one.raw["facts"])
            told = [facts.get("Where"), facts.get("Description"), _yes(sources.built_in(one))]
            sheet.add([one.raw["name"], *told, one.source.name])
        return sheet

    def _jobs(self) -> _Sheet:
        columns = ("Name", "Mode", "Virtual machines", "Schedule", "Reported by")
        sheet = _Sheet("Backup jobs", columns)
        for job in self.found.jobs:
            facts = dict(job.raw["facts"])
            told = [facts.get(label) for label in ("Mode", "Virtual machines", "Schedule")]
            sheet.add([job.raw["name"], *told, job.source.name])
        return sheet

    def _answered(self) -> _Sheet:
        columns = (
            "Address",
            "IPv6 addresses",
            "MAC address",
            "Name",
            "Maker",
            "Model",
            "What answers, or how it is connected",
            "Can be read by",
            "Accepts a stored login over",
            "Last seen",
            "Recorded as",
            "Found by",
        )
        sheet = _Sheet("Found in networks", columns)
        for one in self.found.found:
            sheet.add(
                [
                    one.address,
                    one.sixes,
                    one.card,
                    one.name,
                    one.maker,
                    one.model,
                    one.ports or "Only ping",
                    one.fitting,
                    one.lets_in,
                    _time(self.found, one.record.last_seen_at),
                    one.owner[1] if one.owner else "Not recorded yet",
                    one.record.source.name,
                ]
            )
        return sheet

    def _changes(self) -> _Sheet:
        columns = (
            "When",
            "Who",
            "Person or sync",
            "Asset or source",
            "Kind",
            "What happened",
            "About",
        )
        sheet = _Sheet("Changes", (*columns, "Old value", "New value", "ID"))
        for change in self.found.each_change():
            sheet.add(
                [
                    _time(self.found, change.at),
                    change.actor,
                    "Sync" if change.actor_kind == "source" else "Person",
                    change.asset_name,
                    KINDS[change.asset_kind].label if change.asset_kind else "Source",
                    change.action[:1].upper() + change.action[1:],
                    change.subject,
                    change.old_value,
                    change.new_value,
                    change.asset_id,
                ]
            )
        return sheet
