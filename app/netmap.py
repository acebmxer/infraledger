"""The network map: which device is connected to which, and how that is known.

- reported: a device names its neighbour (LLDP or CDP). Both ends may name the same cable,
  which is then one line.
- typed: a person linked the two.
- suggested: a switch saw the network card of exactly one known device on a port. There may
  be something in between that nobody knows of, so this is never more than a hint.
"""

from __future__ import annotations

import re
from collections import defaultdict
from collections.abc import Iterable, Iterator
from dataclasses import dataclass

from sqlalchemy import or_, select
from sqlalchemy.orm import Session

from app.fields import MACHINE_KINDS
from app.models import Asset, Identifier, Relationship, Source, SourceRecord

HOW = {
    "reported": "Reported",
    "typed": "Linked by hand",
    "suggested": "Suggested",
}
_SEEN = "MAC addresses seen"
_SLOT_0 = re.compile(r"^0/(?=\d+$)")
_PORT = re.compile(r"([a-z][a-z _-]*)?(\d[\d/.:]*)")


@dataclass(frozen=True)
class Node:
    key: str
    name: str
    # What it is, in words; empty for a neighbour that is not recorded.
    type: str
    asset_id: int | None = None


@dataclass
class Line:
    """One cable. Without the name of a port where nobody told it."""

    a: Node
    b: Node
    how: str
    a_port: str = ""
    b_port: str = ""
    # Who told it, or what else there is to say.
    note: str = ""


@dataclass
class Map:
    nodes: list[Node]
    lines: list[Line]
    # Devices in service that nothing is known to be connected to.
    loose: list[Asset]


@dataclass(frozen=True)
class _Claim:
    """What one device says about one of its cables."""

    port: str
    to: str
    source: str
    quiet: bool = False


def same_port(one: str, other: str) -> bool:
    """Whether two names mean the same port: "Te1/0/1" is "TenGigabitEthernet1/0/1", and
    "Port 11" is "11", as is "0/11" on a switch that counts its slots as well."""
    one, other = (_SLOT_0.sub("", name.strip().lower()) for name in (one, other))
    if not one or not other:
        return False
    first, second = _PORT.fullmatch(one), _PORT.fullmatch(other)
    if one == other or not (first and second):
        return one == other
    short, long = sorted(((match[1] or "").strip(" _-") for match in (first, second)), key=len)
    return first[2] == second[2] and long.startswith(short)


def _pair(
    ours: list[_Claim], theirs: list[_Claim]
) -> Iterator[tuple[_Claim | None, _Claim | None]]:
    """The cables between two devices, from what each says of them."""
    ours, theirs = list(ours), list(theirs)
    for needed in (2, 1):
        for mine in list(ours):
            for other in theirs:
                fits = same_port(mine.port, other.to) + same_port(mine.to, other.port)
                if fits >= needed:
                    ours.remove(mine)
                    theirs.remove(other)
                    yield mine, other
                    break
    if len(ours) == len(theirs) == 1:
        yield ours[0], theirs[0]
    elif len(ours) >= len(theirs):
        # Too little to tell which is which, so the cables that one end names are all.
        yield from ((mine, None) for mine in ours)
    else:
        yield from ((None, other) for other in theirs)


def _add_claim(claims: list[_Claim], new: _Claim) -> None:
    """Of one cable each source may tell. The first one that names its port is kept."""
    for place, one in enumerate(claims):
        if one.source == new.source:
            if (one.port, one.to) == (new.port, new.to):
                return
            continue
        if same_port(one.port, new.port) or same_port(one.to, new.to):
            if not (one.port and one.to) and new.port and new.to:
                claims[place] = new
            return
    claims.append(new)


def _with_ports(claims: list[_Claim]) -> list[_Claim]:
    """Without those that name no port, when another one does."""
    return [one for one in claims if one.port] or claims


class _Builder:
    def __init__(self, db: Session) -> None:
        self.db = db
        self.assets = {
            asset.id: asset
            for asset in db.scalars(
                select(Asset).where(Asset.kind.in_(MACHINE_KINDS), Asset.status == "active")
            )
        }
        self.joined = dict(
            db.execute(
                select(Asset.id, Asset.joined_to_id).where(Asset.joined_to_id.is_not(None))
            ).all()
        )
        self.records = [
            (record, name)
            for record, name in db.execute(
                select(SourceRecord, Source.name)
                .join(Source, Source.id == SourceRecord.source_id)
                .where(SourceRecord.asset_id.is_not(None), SourceRecord.gone_at.is_(None))
                .where(
                    or_(
                        SourceRecord.raw.has_key("neighbours"),
                        SourceRecord.raw["cables"].astext != "{}",
                        SourceRecord.raw["tables"].contains([{"title": _SEEN}]),
                    )
                )
                .order_by(SourceRecord.id)
            )
            if record.asset_id in self.assets
        ]
        self.nodes: dict[str, Node] = {}
        self.lines: list[Line] = []

    def _final(self, asset_id: int) -> int:
        while asset_id in self.joined:
            asset_id = self.joined[asset_id]
        return asset_id

    def _known(self, asset_id: int) -> Node:
        asset = self.assets[asset_id]
        kind = "Virtual machine" if asset.kind == "vm" else asset.shown.get("device_type", "")
        node = Node(f"a{asset_id}", asset.name, kind or "Device", asset_id)
        return self.nodes.setdefault(node.key, node)

    def build(self) -> Map:
        busy = self._reported()
        suggested = self._suggested(busy)
        self._typed(suggested)
        self._add_suggested(suggested)
        there = {node.asset_id for node in self.nodes.values()}
        loose = [
            asset
            for asset in self.assets.values()
            if asset.kind == "device" and asset.id not in there
        ]
        order = {how: place for place, how in enumerate(HOW)}
        self.lines.sort(
            key=lambda one: (one.a.name.lower(), order[one.how], _natural(one.a_port), one.b.key)
        )
        return Map(
            sorted(self.nodes.values(), key=lambda node: (node.name.lower(), node.key)),
            self.lines,
            sorted(loose, key=lambda asset: (asset.name.lower(), asset.id)),
        )

    # -- what devices say themselves --

    def _reported(self) -> set[tuple[int, str]]:
        """Adds the lines. Returns the ports that they are on."""
        claims: dict[tuple[int, int], list[_Claim]] = defaultdict(list)
        busy: set[tuple[int, str]] = set()
        strangers: dict[tuple[int, str], list[_Claim]] = defaultdict(list)
        since = self._recorded_since()
        for record, source in self.records:
            me = record.asset_id
            told = set()
            for one in record.raw.get("neighbours", ()):
                port, name, to = one["port"], one["name"], one["to"]
                told.add(port)
                busy.add((me, port))
                other = one["asset"] or since.get(one["key"])
                other = self._final(other) if other else None
                if other == me:
                    continue
                if other in self.assets:
                    _add_claim(claims[me, other], _Claim(port, to, source))
                    continue
                key = f"n{one['key'] or f'{me}:{port}:{name}'}"
                self.nodes.setdefault(key, Node(key, name, ""))
                _add_claim(strangers[me, key], _Claim(port, to, source))
            for port, asset_id in record.raw.get("cables", {}).items():
                # The other end is switched off, and was here when it was last on.
                other = self._final(asset_id)
                if port not in told and other in self.assets and other != me:
                    busy.add((me, port))
                    _add_claim(claims[me, other], _Claim(port, "", source, quiet=True))
        for (me, key), told in strangers.items():
            for one in _with_ports(told):
                note = f"Told by {one.source}"
                ends = self._known(me), self.nodes[key]
                self.lines.append(Line(*ends, "reported", one.port, one.to, note))
        for low, high in sorted({tuple(sorted(pair)) for pair in claims}):
            ours, theirs = (_with_ports(claims.get(p, [])) for p in ((low, high), (high, low)))
            for mine, other in _pair(ours, theirs):
                told = [one for one in (mine, other) if one]
                note = "Told by " + " and ".join(dict.fromkeys(one.source for one in told))
                if all(one.quiet for one in told):
                    note += " earlier. There is no signal now"
                self.lines.append(
                    Line(
                        self._known(low),
                        self._known(high),
                        "reported",
                        mine.port if mine else other.to,
                        other.port if other else mine.to,
                        note,
                    )
                )
        return busy

    def _recorded_since(self) -> dict[str, int]:
        """Key of a neighbour: the one asset known by it, for those that were not recorded
        yet when the device that names them was last read."""
        keys = {
            one["key"]
            for record, _ in self.records
            for one in record.raw.get("neighbours", ())
            if one["key"] and not one["asset"]
        }
        owners: dict[str, set[int]] = defaultdict(set)
        for kind, value, asset_id in self.db.execute(
            select(Identifier.kind, Identifier.value, SourceRecord.asset_id)
            .join(SourceRecord, SourceRecord.id == Identifier.source_record_id)
            .where(Identifier.value.in_({key.partition(":")[2] for key in keys}))
            .where(SourceRecord.gone_at.is_(None))
        ):
            kind = "mac" if kind == "board" else kind
            if f"{kind}:{value}" in keys and asset_id in self.assets:
                owners[f"{kind}:{value}"].add(asset_id)
        return {key: next(iter(ids)) for key, ids in owners.items() if len(ids) == 1}

    # -- what a person linked --

    def _typed(self, suggested: dict[tuple[int, int], Line]) -> None:
        there = self._pairs()
        for link in self.db.scalars(
            select(Relationship)
            .where(Relationship.kind == "connected_to", Relationship.source_id.is_(None))
            .order_by(Relationship.id)
        ):
            pair = tuple(sorted((link.from_id, link.to_id)))
            if pair in there or any(one not in self.assets for one in pair):
                continue
            there.add(pair)
            hint = suggested.pop(pair, None)
            a_port, b_port = (hint.a_port, hint.b_port) if hint else ("", "")
            self.lines.append(Line(*map(self._known, pair), "typed", a_port, b_port, ""))

    def _pairs(self) -> set[tuple[int, int]]:
        return {
            tuple(sorted((line.a.asset_id, line.b.asset_id)))
            for line in self.lines
            if line.a.asset_id and line.b.asset_id
        }

    # -- what switches have seen --

    def _owners(self) -> dict[str, int]:
        """MAC address: the one device that has it. That of a virtual machine leads to the
        host it runs on."""
        runs_on = {
            link.from_id: link.to_id
            for link in self.db.scalars(select(Relationship).where(Relationship.kind == "runs_on"))
        }
        owners: dict[str, set[int]] = defaultdict(set)
        rows = self.db.execute(
            select(Identifier.value, SourceRecord.asset_id)
            .join(SourceRecord, SourceRecord.id == Identifier.source_record_id)
            .where(Identifier.kind.in_(("mac", "board")), SourceRecord.gone_at.is_(None))
        )
        typed = (
            (value, asset.id)
            for asset in self.assets.values()
            for value in asset.shown.get("mac_address", "").split(", ")
            if value
        )
        for value, asset_id in (*rows, *typed):
            if asset_id in self.assets:
                owners[value].add(asset_id)
        found = {}
        for value, ids in owners.items():
            if len(ids) != 1:
                continue
            asset_id = next(iter(ids))
            if self.assets[asset_id].kind == "vm":
                asset_id = runs_on.get(asset_id)
            if asset_id in self.assets and self.assets[asset_id].kind == "device":
                found[value] = asset_id
        return found

    def _suggested(self, busy: set[tuple[int, str]]) -> dict[tuple[int, int], Line]:
        owners = self._owners()
        # Switch, port: the devices behind it.
        behind: dict[int, dict[str, set[int]]] = defaultdict(lambda: defaultdict(set))
        for record, _ in self.records:
            me = record.asset_id
            for table in record.raw.get("tables", ()):
                if table["title"] != _SEEN:
                    continue
                for row in table["rows"]:
                    cells = dict(zip(table["columns"], row, strict=True))
                    owner = owners.get(cells.get("MAC address", ""))
                    if owner and owner != me and cells.get("Port"):
                        behind[me][cells["Port"]].add(owner)
        reach = _Groups(self._pairs())
        found: dict[tuple[int, int], Line] = {}
        for me, ports in sorted(behind.items()):
            for port, devices in sorted(ports.items(), key=lambda item: _natural(item[0])):
                other = self._next(me, devices, behind)
                # Devices that cables lead to already are behind those.
                if other is None or (me, port) in busy or reach.together(me, other):
                    continue
                pair = (min(me, other), max(me, other))
                line = found.get(pair)
                if line is None:
                    a, b = (self._node(one) for one in pair)
                    line = found[pair] = Line(a, b, "suggested")
                if me == pair[0]:
                    line.a_port = line.a_port or port
                else:
                    line.b_port = line.b_port or port
        for line in found.values():
            seen = [
                f"{other.name} was seen behind {port} of {one.name}"
                for one, port, other in (
                    (line.a, line.a_port, line.b),
                    (line.b, line.b_port, line.a),
                )
                if port
            ]
            line.note = ", and ".join(seen)
        return found

    def _node(self, asset_id: int) -> Node:
        """As _known, but not on the map yet."""
        key = f"a{asset_id}"
        before = self.nodes.get(key)
        node = self._known(asset_id)
        if before is None:
            del self.nodes[key]
        return node

    @staticmethod
    def _next(me: int, devices: set[int], behind: dict[int, dict[str, set[int]]]) -> int | None:
        """Of what is behind a port, the one that the port leads to: the only one, or the
        only switch that sees the rest elsewhere than on its way back."""
        if len(devices) == 1:
            return next(iter(devices))
        fits = []
        for one in devices:
            ports = behind[one].values() if one in behind else ()
            back = set().union(*(seen for seen in ports if me in seen))
            away = set().union(*(seen for seen in ports if me not in seen))
            if back and devices - {one} <= away - back:
                fits.append(one)
        return fits[0] if len(fits) == 1 else None

    def _add_suggested(self, suggested: dict[tuple[int, int], Line]) -> None:
        reach = _Groups(self._pairs())
        for pair, line in suggested.items():
            if reach.together(*pair):
                continue
            for node in (line.a, line.b):
                self.nodes.setdefault(node.key, node)
            self.lines.append(line)


class _Groups:
    """What is connected with each other, in however many steps."""

    def __init__(self, pairs: Iterable[tuple[int, int]]) -> None:
        self.up: dict[int, int] = {}
        for one, other in pairs:
            self.up[self._top(one)] = self._top(other)

    def _top(self, one: int) -> int:
        while self.up.get(one, one) != one:
            one = self.up[one]
        return one

    def together(self, one: int, other: int) -> bool:
        return self._top(one) == self._top(other)


def _natural(words: str) -> list[tuple[int, str]]:
    """Port 2 before port 10."""
    return [(int(one), "") if one.isdigit() else (-1, one) for one in re.split(r"(\d+)", words)]


def build(db: Session) -> Map:
    return _Builder(db).build()


def drawing(found: Map) -> dict[str, list[dict[str, str]]]:
    """What app/static/map.js draws."""
    return {
        "nodes": [
            {
                "id": node.key,
                "name": node.name,
                "type": node.type or "Not recorded",
                "url": f"/assets/{node.asset_id}" if node.asset_id else "",
            }
            for node in found.nodes
        ],
        "lines": [
            {
                "from": line.a.key,
                "to": line.b.key,
                "from_port": line.a_port,
                "to_port": line.b_port,
                "how": line.how,
            }
            for line in found.lines
        ],
    }
