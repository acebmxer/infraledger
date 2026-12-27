"""An export as a report to read or print: app/templates/report.html, filled in.

It has what is worth keeping on paper. With ``Choice.rest`` it has everything, as an Excel
file has. A long one is handed on in parts, because laying it out takes much memory.
"""

from __future__ import annotations

import json
import re
from collections import defaultdict
from collections.abc import Iterable, Iterator
from dataclasses import dataclass
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import joinedload

from app import netmap, sources
from app.dependencies import change_words, templates
from app.exports.collect import Contents, Group, One
from app.fields import COMPONENT_KINDS, KINDS, LISTED_HEADS, LISTED_PARTS
from app.models import Asset, RackPanel, Relationship, SourceRecord

PAPERS = ("A4", "Letter")

# What the list of each kind shows. A kind of a directory has its own columns.
_COLUMNS = {
    "device": ("device_type", "manufacturer", "model", "serial_number", "ip_address"),
    "vm": ("os", "cpus", "memory", "disk", "ip_address"),
    "container": ("computer", "project", "image", "open_ports"),
    "network": ("vlan", "subnet", "gateway"),
    "storage": ("storage_type", "capacity", "address"),
    "rack": ("height", "location", "manufacturer", "model"),
}

# ---- what a report has ----

# Each of these has a part of its own in it. Of the other kinds the list tells enough.
_TOLD = ("device", "rack", "ad_domain")
# Except for what people wrote about one.
_WRITTEN = ("description", "purpose", "owner", "location", "notes")
_RULES = ("firewall", "ssh")
_MAIN_PARTS = ("cpu", "memory", "disk", "psu", "other", *_RULES)
# The list says what each of these is on or in: how a link to that is called.
_WHERE = {"vm": "Runs on", "storage": "Part of"}
# These are only in it when they were asked for by name.
_DIRECTORY_REST = ("ad_ou", "ad_gpo", "dns_zone", "ad_site")
_GROUP = "ad_group"
# The groups that give rights over a domain, by the end of their security ID: of the domain
# itself, and of the ones that every domain has.
_ADMIN_NUMBERS = ("512", "518", "519", "520", "526", "527")
_ADMIN_BUILTIN = tuple(f"S-1-5-32-{number}" for number in (544, 548, 549, 550, 551))
# What they are called in an English domain, for a group whose ID was not read yet.
_ADMIN_NAMES = (
    "account operators",
    "administrators",
    "backup operators",
    "domain admins",
    "enterprise admins",
    "enterprise key admins",
    "group policy creator owners",
    "key admins",
    "print operators",
    "schema admins",
    "server operators",
)
_LEFT_OUT = (
    "Software, services, the status of ports, addresses seen on them, temperatures and other "
    "details that sources report{}. An Excel file has those, and so has a PDF made with "
    "“Everything else too”."
)

# ---- how it is laid out ----

# More than this does not fit beside another value.
_WIDE = 44
# Nor does one word longer than a UUID, such as a path: it would be cut in two.
_LONG_WORD = 36
_PER_LINE = 90
# So many lines are laid out at a time. It takes about 80 MB of memory per thousand.
PART_LINES = 3_000
# A longer list is several tables below each other, so that a part can end between them.
_TABLE_ROWS = 500

# In a table, a word of up to this many letters is never cut in two, and a date never at
# all. Longer ones, such as a registry path, have to be.
_WHOLE_WORD = 26
_DATE = re.compile(r"\d{4}-\d\d-\d\d( \d\d:\d\d)?")
# About how many letters fit beside each other, and what the space around a column takes.
_ACROSS = 110
_AROUND = 2


@dataclass(frozen=True)
class Piece:
    """What stays together, with the name of what report.html makes of it."""

    macro: str
    given: Any
    # Whether a part of the report can begin with it.
    first: bool = False


def pieces(found: Contents, paper: str) -> Iterator[bytes]:
    """What write.py makes the file of: pages of HTML. The first is the front of the report,
    and all of it when it is short."""
    report = _Report(found)
    front = {
        "title": found.title,
        "about": report.about(),
        "sources": _table(
            "",
            ("Name", "Kind", "Last read completely", "Needs attention"),
            [
                [
                    source.name,
                    sources.kind_words(source),
                    found.when(source.last_success_at) if source.last_success_at else "Never",
                    problems,
                ]
                for source, problems in found.sources
            ],
        ),
        "contents": [] if report.single else report.contents,
    }
    shell = templates.env.get_template("report.html")

    def page(joined: bool, some: list[Piece], front: Any = None) -> bytes:
        text = shell.render(
            paper=paper if paper in PAPERS else PAPERS[0],
            title=found.title,
            joined=joined,
            front=front,
            pieces=some,
            wraps=_wraps,
        )
        return json.dumps(text).encode() + b"\n"

    parts = _in_parts(report.pieces())
    first, second = next(parts, []), next(parts, None)
    if second is None:
        yield page(False, first, front)
        return
    yield page(True, [], front)
    yield page(True, first)
    yield page(True, second)
    for part in parts:
        yield page(True, part)


def _in_parts(given: Iterable[Piece]) -> Iterator[list[Piece]]:
    part: list[Piece] = []
    size = 0
    for piece in given:
        if piece.first and size >= PART_LINES:
            yield part
            part, size = [], 0
        part.append(piece)
        size += _lines(piece.given)
    if part:
        yield part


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


def _grids(table: dict[str, Any]) -> Iterator[Piece]:
    """A table, or several of a long one."""
    rows = table["rows"]
    for start in range(0, len(rows), _TABLE_ROWS):
        some = table | {"rows": rows[start : start + _TABLE_ROWS]}
        yield Piece("grid", some if not start else some | {"title": ""}, first=start > 0)


class _Report:
    """What is in it, one piece after the other."""

    def __init__(self, found: Contents) -> None:
        self.found = found
        word, which = found.choice.about
        self.single = word == "asset"
        self.rest = found.choice.rest
        # Of these there is no more to tell than what the choice was made for.
        kind = found.groups[0].key if self.single and found.groups else which
        self.asked = kind if word in ("asset", "kind") else ""
        self.left_out: list[Group] = []
        self.sections: list[tuple[str, int, Iterator[Piece]]] = []
        for group in found.groups:
            if not self._whole(group.key) and group.key in (*_DIRECTORY_REST, _GROUP):
                if group.key == _GROUP:
                    self._administrators(group)
                self.left_out.append(group)
                continue
            self.sections.append((group.kind.plural, len(group.listed), self._group(group)))
        self._others()

    def _whole(self, kind: str) -> bool:
        """Whether all of an asset is in it."""
        return self.rest or (self.asked == kind and KINDS[kind].directory)

    @property
    def contents(self) -> list[dict[str, Any]]:
        return [
            {"id": f"section-{number}", "title": title, "number": size}
            for number, (title, size, _) in enumerate(self.sections, 1)
        ]

    def about(self) -> list[tuple[str, str]]:
        rows = self.found.about()
        if self.rest or self.found.choice.what == "changes" or self._whole_kind():
            return rows
        more = []
        for group in self.left_out:
            number = len(group.listed)
            words = group.kind.label if number == 1 else group.kind.plural
            # But not that of DNS.
            words = words if words[1:2].isupper() else words[:1].lower() + words[1:]
            more.append(f"{number:,} {words}")
        if self.found.found and not self.answered:
            more.append(f"{len(self.found.found):,} found in networks")
        if usual := sum(map(sources.built_in, self.found.templates)):
            what = "template that comes" if usual == 1 else "templates that come"
            more.append(f"{usual:,} {what} with the system")
        words = f", and: {', '.join(more)}" if more else ""
        return [*rows, ("Left out", _LEFT_OUT.format(words))]

    def _whole_kind(self) -> bool:
        return bool(self.asked) and self._whole(self.asked)

    def pieces(self) -> Iterator[Piece]:
        for entry, (_, _, pieces) in zip(self.contents, self.sections, strict=True):
            about = entry | {"title": "Details"} if self.single else entry
            yield Piece("section", about | {"single": self.single}, first=True)
            yield from pieces

    # -- assets --

    def _group(self, group: Group) -> Iterator[Piece]:
        if not self.single:
            yield from self._list(group)
        if self._whole(group.key) or group.key in _TOLD:
            for one in self.found.each(group.assets, raw=self.rest or self._whole(group.key)):
                yield from self._asset(one, self._whole(group.key))
            return
        # With a firewall of its own, or something that people wrote about it.
        for one in self.found.each(group.assets, raw=False):
            made = list(self._asset(one, False))
            if self.single or len(made) > 1 or made[0].given["facts"]:
                yield from made

    def _list(self, group: Group) -> Iterator[Piece]:
        found = self.found
        keys = group.kind.columns or _COLUMNS[group.key]
        fields = [field for field in group.kind.fields if field.key in keys]
        where = _WHERE.get(group.key)
        columns = ["Name", *(field.label for field in fields), *([where] if where else [])]
        columns.append(group.kind.dates[0])
        if found.everything_ever:
            columns.append("State")
        rows = []
        for one in found.each(group.listed, whole=False, raw=False):
            asset = one.asset
            row = [asset.name, *(found.value(asset, one.key, one.label) for one in fields)]
            if where:
                row.append(", ".join(o.name for _, words, o in one.links if words == where))
            row.append(str(asset.periods[-1].installed_on))
            if found.everything_ever:
                row.append("Retired" if asset.status == "retired" else "In service")
            rows.append(row)
        yield from _grids(_table("", columns, rows))

    def _asset(self, one: One, whole: bool) -> Iterator[Piece]:
        asset, found = one.asset, self.found
        kind = KINDS[asset.kind]
        told = whole or asset.kind in _TOLD or self.single
        facts = [
            (field.label, asset.shown.get(field.key, ""))
            for field in kind.fields[1:]
            if told or field.key in _WRITTEN
        ]
        if told:
            made, gone = kind.dates
            for period in asset.periods:
                assumed = " (assumed)" if period.installed_assumed else ""
                facts.append((made, f"{period.installed_on}{assumed}"))
                if period.removed_on:
                    facts.append((gone, str(period.removed_on)))
        facts += [
            ("Rack", f"{place.rack.name}, {place.units}")
            for place in found.places
            if place.asset_id == asset.id
        ]
        about = {"name": asset.name, "retired": asset.status == "retired", "facts": _pairs(facts)}
        yield Piece("asset", about | {"single": self.single}, first=True)

        contents = [
            [item.units.capitalize(), item.label, item.about]
            if isinstance(item, RackPanel)
            else [item.units.capitalize(), item.asset.name, item.asset.shown.get("model", "")]
            for item in found.racked
            if item.rack_id == asset.id
        ]
        if contents:
            columns = ("Units", "Device or panel", "Model or ports")
            yield from _grids(_table("From the top down", columns, contents))
        kinds = _MAIN_PARTS if told else _RULES
        for table in self._parts(asset, None if whole or asset.kind == "ad_domain" else kinds):
            yield from _grids(table)
        if told and (linked := self._links(one, whole)):
            yield Piece("links", linked)
        if whole:
            for record in one.records:
                yield from self._reported(record)

    def _links(self, one: One, whole: bool) -> list[tuple[str, str]]:
        if not whole and KINDS[one.asset.kind].directory:
            return []
        linked: dict[str, list[str]] = {}
        for link, words, other in one.links:
            # In a report the cables have a list of their own.
            if whole or link.kind != "connected_to":
                name = other.name + (" (retired)" if other.status == "retired" else "")
                linked.setdefault(words, []).append(name)
        return [(words, ", ".join(names)) for words, names in linked.items()]

    def _reported(self, record: SourceRecord) -> Iterator[Piece]:
        seen = "no longer there, last seen" if record.gone_at else "last seen"
        when = self.found.when(record.last_seen_at)
        facts = _pairs(record.raw["facts"])
        tables = [table for table in record.raw.get("tables", ()) if table["rows"]]
        title = f"Reported by {record.source.name}, {seen} {when}"
        yield Piece("report", {"title": title, "facts": facts, "last": not (facts or tables)})
        for table in tables:
            yield from _grids(_table(table["title"], table["columns"], table["rows"]))

    def _parts(self, asset: Asset, kinds: tuple[str, ...] | None) -> list[dict[str, Any]]:
        """Those of these kinds, or all."""
        parts = [part for part in self.found.parts(asset) if kinds is None or part.kind in kinds]
        tables: list[dict[str, Any]] = []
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
                [
                    part.name,
                    part.model,
                    part.details,
                    str(part.added_on),
                    str(part.removed_on or ""),
                ]
                for part in parts
                if part.kind == kind
            ]
            if rows:
                rows.sort(key=lambda row: (row[1].lower(), row[0].lower()))
                tables.append(_table(title, [*columns, "First seen", "Gone since"], rows))
        return tables

    # -- who may do everything in the domain --

    def _administrators(self, group: Group) -> None:
        """Who is in the groups of administrators, also by way of another group."""
        db, found = self.found.db, self.found
        admins: dict[int, str] = {}
        outside: dict[int, str] = {}
        records = select(SourceRecord).where(SourceRecord.asset_id.in_(group.listed))
        told: dict[int, dict[str, str]] = {}
        for record in db.scalars(records.where(SourceRecord.gone_at.is_(None))):
            told[record.asset_id] = dict(record.raw["facts"])
        for asset in db.scalars(select(Asset).where(Asset.id.in_(group.listed))):
            facts = told.get(asset.id, {})
            if _of_administrators(asset.name, facts.get("Security ID", "")):
                admins[asset.id] = asset.name
                outside[asset.id] = facts.get("Members from outside", "")
        if not admins:
            return
        members: dict[int, list[Asset]] = defaultdict(list)
        links = select(Relationship).where(Relationship.kind == "member_of")
        for link in db.scalars(links.options(joinedload(Relationship.from_asset))):
            if link.from_asset.status == "active" or found.everything_ever:
                members[link.to_id].append(link.from_asset)
        rows = []
        for admin_id, name in sorted(admins.items(), key=lambda item: item[1].lower()):
            listed = [
                [name, member.name, KINDS[member.kind].label, member.shown.get("account", ""), via]
                for member, via in _within(admin_id, members)
            ]
            if outside[admin_id]:
                listed.append([name, outside[admin_id], "From outside the domain", "", ""])
            rows += listed or [[name, "Nobody", "", "", ""]]
        db.expunge_all()
        columns = ("Group", "Member", "Kind", "Account", "By way of")
        table = _table("", columns, rows)
        self.sections.append(("Groups of administrators", len(admins), _grids(table)))

    # -- the rest --

    def _others(self) -> None:
        found = self.found

        def add(title: str, columns: Iterable[str], rows: list[list[str]]) -> None:
            if rows:
                self.sections.append((title, len(rows), _grids(_table("", columns, rows))))

        add(
            "Cabling",
            ("Device", "Port", "Connected to", "Port there", "Known by", "Note"),
            [
                [
                    line.a.name,
                    line.a_port,
                    line.b.name,
                    line.b_port,
                    netmap.HOW[line.how],
                    line.note,
                ]
                for line in found.cables
            ],
        )
        jobs = []
        for job in found.jobs:
            facts = dict(job.raw["facts"])
            told = [facts.get(label) for label in ("Mode", "Virtual machines", "Schedule")]
            jobs.append([job.raw["name"], *told, job.source.name])
        columns = ("Name", "Mode", "Virtual machines", "Schedule", "Reported by")
        add("Backup jobs", columns, jobs)
        rows = []
        for one in found.templates:
            facts = dict(one.raw["facts"])
            # A report has those that someone made. The others are the same everywhere.
            if self.rest or not sources.built_in(one):
                told = [facts.get("Where"), facts.get("Description")]
                rows.append([one.raw["name"], *told, one.source.name])
        add("Templates", ("Name", "Where", "Description", "Reported by"), rows)
        # Someone who asks for a network discovery has nothing else to see.
        self.answered = self.rest or not self.sections
        if self.answered:
            self._answered(add)
        if found.changes is not None:
            self.sections.append(("Changes", found.changes, self._changes()))

    def _answered(self, add: Any) -> None:
        rows = [
            [
                one.address or one.card,
                one.name,
                " ".join(filter(None, (one.maker, one.model))),
                one.ports or "Only ping",
                one.fitting,
                self.found.when(one.record.last_seen_at),
                one.owner[1] if one.owner else "Not recorded yet",
            ]
            for one in self.found.found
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
        add("Found in networks", columns, rows)

    def _changes(self) -> Iterator[Piece]:
        rows: list[list[str]] = []
        columns = ("When", "Who", "Asset or source", "What")
        first = False
        for change in self.found.each_change():
            words = change_words(change)
            if self.rest and change.action == "software":
                words = change.new_value
            who = change.actor + (" (sync)" if change.actor_kind == "source" else "")
            rows.append([self.found.when(change.at), who, change.asset_name, words])
            if len(rows) == _TABLE_ROWS:
                yield Piece("grid", {"title": "", "columns": columns, "rows": rows}, first)
                rows, first = [], True
        if rows:
            yield Piece("grid", {"title": "", "columns": columns, "rows": rows}, first)
        elif not first:
            yield Piece("words", "None in this time.")


def _of_administrators(name: str, security_id: str) -> bool:
    if not security_id:
        return name.lower() in _ADMIN_NAMES
    own = security_id.startswith("S-1-5-21-") and security_id.endswith(
        tuple(f"-{number}" for number in _ADMIN_NUMBERS)
    )
    return own or security_id in _ADMIN_BUILTIN


def _within(group: int, members: dict[int, list[Asset]]) -> list[tuple[Asset, str]]:
    """Everyone in a group, each once and by the shortest way, with the groups between."""
    result = []
    seen = {group}
    level = [(group, "")]
    while level:
        deeper = []
        for one, via in level:
            for member in sorted(members.get(one, ()), key=lambda asset: asset.name.lower()):
                if member.id not in seen:
                    seen.add(member.id)
                    result.append((member, via))
                    deeper.append((member.id, f"{via} → {member.name}" if via else member.name))
        level = deeper
    return result
