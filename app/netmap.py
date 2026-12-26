"""The network map: which device is connected to which, and how that is known.

- reported: a device names its neighbour (LLDP or CDP). Both ends may name the same cable,
  which is then one line.
- typed: a person linked the two.
- suggested: a switch saw the network card of exactly one known device on a port. There may
  be something in between that nobody knows of, so this is never more than a hint.
"""

from __future__ import annotations

import json
import re
from collections import Counter, defaultdict, deque
from collections.abc import Hashable, Iterable, Iterator, Sequence
from dataclasses import dataclass

from sqlalchemy import delete, or_, select
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.orm import Session

from app import assets as ledger
from app.fields import MACHINE_KINDS, RACK
from app.models import (
    Asset,
    Identifier,
    MapView,
    RackPlace,
    Relationship,
    Source,
    SourceRecord,
    User,
)

HOW = {
    "reported": "Reported",
    "typed": "Linked by hand",
    "suggested": "Suggested",
}
# How the drawing can be arranged.
LAYOUTS = {"cables": "By cables", "tree": "Tree", "rack-tree": "Tree by rack"}
# What others are connected to. A tree starts from the first of these that there is.
_TOP = ("Router", "Firewall", "Switch")
# No place on the drawing is further from its middle.
_FAR = 1_000_000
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


def _keys(neighbour: dict) -> list[str]:
    """What a neighbour is known by. A record from before "keys" has only the first."""
    return neighbour.get("keys") or [one for one in [neighbour["key"]] if one]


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
        # Switch, port: the devices behind it, and which of their network cards.
        self.behind: dict[int, dict[str, set[int]]] = defaultdict(lambda: defaultdict(set))
        self.cards: dict[int, dict[str, set[str]]] = defaultdict(lambda: defaultdict(set))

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
        self._sort_lines()
        return Map(
            sorted(self.nodes.values(), key=lambda node: (node.name.lower(), node.key)),
            self.lines,
            sorted(loose, key=lambda asset: (asset.name.lower(), asset.id)),
        )

    def _sort_lines(self) -> None:
        """The ports of a switch or router together, in their order. So that end is first: the
        router, then the switch, then the one with the most cables."""
        cables = Counter(node.key for line in self.lines for node in (line.a, line.b))

        def first(node: Node) -> tuple:
            return _from_top(node), -cables[node.key], node.name.lower(), node.key

        for line in self.lines:
            if first(line.b) < first(line.a):
                line.a, line.b = line.b, line.a
                line.a_port, line.b_port = line.b_port, line.a_port
        self.lines.sort(
            key=lambda one: (
                one.a.name.lower(),
                one.a.key,
                not one.a_port,
                _natural(one.a_port),
                one.b.name.lower(),
                one.b.key,
            )
        )

    # -- what devices say themselves --

    def _reported(self) -> set[tuple[int, str]]:
        """Adds the lines. Returns the ports that they are on."""
        claims: dict[tuple[int, int], list[_Claim]] = defaultdict(list)
        busy: set[tuple[int, str]] = set()
        strangers: dict[tuple[int, str], list[_Claim]] = defaultdict(list)
        same = self._same_neighbours()
        for record, source in self.records:
            me = record.asset_id
            told = set()
            for one in record.raw.get("neighbours", ()):
                port, name, to = one["port"], one["name"], one["to"]
                told.add(port)
                busy.add((me, port))
                first, other = same.get(next(iter(_keys(one)), ""), ("", None))
                other = self._final(one["asset"]) if one["asset"] else other
                if other == me:
                    continue
                if other in self.assets:
                    _add_claim(claims[me, other], _Claim(port, to, source))
                    continue
                key = f"n{first or f'{me}:{port}:{name}'}"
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

    def _same_neighbours(self) -> dict[str, tuple[str, int | None]]:
        """Each key of a neighbour: the first of all that the same neighbour has, and the asset
        that it is. One source may read only the address of its port, and another only that
        of its card."""
        lines = [one for record, _ in self.records for one in record.raw.get("neighbours", ())]
        since = self._recorded_since()
        groups = _Groups((keys[0], key) for one in lines if (keys := _keys(one)) for key in keys)
        members: dict[str, set[str]] = defaultdict(set)
        assets: dict[str, set[int]] = defaultdict(set)
        for one in lines:
            for key in _keys(one):
                members[groups.top(key)].add(key)
                if found := one["asset"] or since.get(key):
                    assets[groups.top(key)].add(self._final(found))
        return {
            key: (min(keys), next(iter(assets[top])) if len(assets[top]) == 1 else None)
            for top, keys in members.items()
            for key in keys
        }

    def _recorded_since(self) -> dict[str, int]:
        """Key of a neighbour: the one asset known by it, for those that were not recorded
        yet when the device that names them was last read."""
        keys = {
            key
            for record, _ in self.records
            for one in record.raw.get("neighbours", ())
            if not one["asset"]
            for key in _keys(one)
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
        owners, behind = self._owners(), self.behind
        for record, _ in self.records:
            me = record.asset_id
            for table in record.raw.get("tables", ()):
                if table["title"] != _SEEN:
                    continue
                for row in table["rows"]:
                    cells = dict(zip(table["columns"], row, strict=True))
                    card = cells.get("MAC address", "")
                    owner = owners.get(card)
                    if owner and owner != me and cells.get("Port"):
                        behind[me][cells["Port"]].add(owner)
                        self.cards[me][cells["Port"]].add(card)
        pairs = self._pairs()
        reach = _Groups(pairs)
        found: dict[tuple[int, int], Line] = {}
        for me, ports in sorted(behind.items()):
            for port, devices in sorted(ports.items(), key=lambda item: _natural(item[0])):
                other = self._next(me, devices, behind)
                if other is None or (me, port) in busy:
                    continue
                # Devices that cables lead to already are behind those, as a rule.
                if reach.together(me, other) and not self._own_cable(pairs, me, port, other):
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

    def _own_cable(self, pairs: set[tuple[int, int]], me: int, port: str, other: int) -> bool:
        """Whether a port has a cable of its own to a device that other cables lead to as well,
        such as a server with a cable to each of two switches. It has when the device is alone
        there, and every switch that would be next on the way to it is behind another port."""
        if self.behind[me][port] != {other} or tuple(sorted((me, other))) in pairs:
            return False
        without_me = _Groups(pair for pair in pairs if me not in pair)
        for pair in pairs:
            if me not in pair:
                continue
            via = pair[0] if pair[1] == me else pair[1]
            if not without_me.together(via, other):
                continue
            ports = {name for name, devices in self.behind[me].items() if via in devices}
            if not ports or port in ports or self._leads_away(via, self.cards[me][port], me):
                return False
        return True

    def _leads_away(self, switch: int, cards: set[str], me: int) -> bool:
        """Whether a switch has one of these cards behind a port that does not lead to me."""
        to_me = [
            port
            for line in self.lines
            for one, port, other in ((line.a, line.a_port, line.b), (line.b, line.b_port, line.a))
            if one.asset_id == switch and other.asset_id == me
        ]
        return any(
            seen & cards
            and me not in self.behind[switch][port]
            and not any(same_port(port, one) for one in to_me)
            for port, seen in self.cards[switch].items()
        )

    def _add_suggested(self, suggested: dict[tuple[int, int], Line]) -> None:
        pairs = self._pairs()
        reach = _Groups(pairs)
        for pair, line in suggested.items():
            if reach.together(*pair) and not any(
                port and self._own_cable(pairs, me, port, other)
                for me, port, other in (
                    (pair[0], line.a_port, pair[1]),
                    (pair[1], line.b_port, pair[0]),
                )
            ):
                continue
            for node in (line.a, line.b):
                self.nodes.setdefault(node.key, node)
            self.lines.append(line)


class _Groups:
    """What is connected with each other, in however many steps."""

    def __init__(self, pairs: Iterable[tuple[Hashable, Hashable]]) -> None:
        self.up: dict[Hashable, Hashable] = {}
        for one, other in pairs:
            self.up[self.top(one)] = self.top(other)

    def top(self, one: Hashable) -> Hashable:
        while self.up.get(one, one) != one:
            one = self.up[one]
        return one

    def together(self, one: Hashable, other: Hashable) -> bool:
        return self.top(one) == self.top(other)


def _from_top(node: Node) -> int:
    return _TOP.index(node.type) if node.type in _TOP else len(_TOP)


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


# ---- the trees ----


@dataclass(frozen=True)
class Spot:
    """Where a node is in a tree."""

    # The node that it hangs from. Empty at the top.
    under: str
    # How far down, from 0.
    row: int


def tree(
    found: Map, racks: Sequence[Sequence[RackPlace]], *, by_rack: bool = False
) -> dict[str, Spot]:
    """Every node of the map, each after the one that it hangs from. ``racks`` has what is in
    each rack, from the top down.

    A router is at the top, and everything hangs from what leads there in the fewest steps.
    Beside each other, devices stand in the order of the rack.

    ``by_rack``: the devices of a rack are below each other as they are there, and each hangs
    from one above it that it has a cable to. The others hang from the nearest of these."""
    keys = {node.key for node in found.nodes}
    inside = [[key for one in rack if (key := f"a{one.asset_id}") in keys] for rack in racks]
    place = {key: number for number, key in enumerate(key for rack in inside for key in rack)}
    last = len(place)
    cables: dict[str, list[tuple]] = defaultdict(list)
    for line in found.lines:
        for me, port, other in ((line.a, line.a_port, line.b), (line.b, line.b_port, line.a)):
            order = (place.get(other.key, last), _natural(port), other.name.lower(), other.key)
            cables[me.key].append(order)

    def first(node: Node) -> tuple:
        return (
            _from_top(node),
            place.get(node.key, last),
            -len(cables[node.key]),
            node.name.lower(),
            node.key,
        )

    spots: dict[str, Spot] = {}

    def spread(keys: Iterable[str]) -> None:
        """Hangs all that these lead to, the nearest first."""
        waiting = deque(keys)
        while waiting:
            key = waiting.popleft()
            for *_, other in sorted(cables[key]):
                if other not in spots:
                    spots[other] = Spot(key, spots[key].row + 1)
                    waiting.append(other)

    if by_rack:
        for rack in inside:
            row = -1
            for key in rack:
                # The highest one that is there already.
                under = next((one for *_, one in sorted(cables[key]) if one in spots), "")
                row = max(row, spots[under].row if under else -1) + 1
                spots[key] = Spot(under, row)
        spread(list(spots))
    for node in sorted(found.nodes, key=first):
        if node.key not in spots:
            spots[node.key] = Spot("", 0)
            spread([node.key])
    return spots


# ---- how a person wants to see it ----


def places(db: Session, user: User, layout: str, found: Map) -> dict[str, list[int]]:
    """Where this person put what is on the map now."""
    view = db.get(MapView, (user.id, layout))
    if view is None:
        return {}
    there = {node.key for node in found.nodes}
    kept = {key: at for key, at in view.places.items() if key in there}
    for key, at in view.places.items():
        # Joined with another since, which takes over its place.
        if key not in there and key.startswith("a") and (asset := db.get(Asset, int(key[1:]))):
            now = f"a{ledger.final(db, asset).id}"
            if now in there:
                kept.setdefault(now, at)
    return kept


def keep_places(db: Session, user: User, layout: str, given: str) -> bool:
    """Remember where this person put things: {key: [x, y]} as JSON. False if it is not
    that. What is not on the map any more is left out."""
    try:
        wanted = json.loads(given)
    except (ValueError, RecursionError):
        return False
    if layout not in LAYOUTS or not isinstance(wanted, dict):
        return False
    for at in wanted.values():
        if not isinstance(at, list) or len(at) != 2:
            return False
        if any(type(one) is not int or abs(one) > _FAR for one in at):
            return False
    there = {node.key for node in build(db).nodes}
    wanted = {key: at for key, at in wanted.items() if key in there}
    if wanted:
        new = insert(MapView).values(user_id=user.id, layout=layout, places=wanted)
        # Added to what is there in one step, so two windows do not undo each other.
        db.execute(
            new.on_conflict_do_update(
                index_elements=[MapView.user_id, MapView.layout],
                set_={"places": MapView.places.op("||")(new.excluded.places)},
            )
        )
    return True


def forget_places(db: Session, user: User, layout: str) -> None:
    db.execute(delete(MapView).where(MapView.user_id == user.id, MapView.layout == layout))


def view(db: Session, user: User, found: Map) -> dict:
    """What app/static/map.js draws, the way this person wants to see it."""
    layout = user.map_layout if user.map_layout in LAYOUTS else "cables"
    drawn = drawing(found) | {"layout": layout, "places": places(db, user, layout, found)}
    if layout != "cables":
        racks = db.scalars(ledger.listed(RACK, "active", people=False)).all()
        inside = ledger.places_in(db, [rack.id for rack in racks])
        by_rack = layout == "rack-tree"
        spots = tree(found, [inside[rack.id] for rack in racks], by_rack=by_rack)
        drawn["tree"] = [[key, spot.under, spot.row] for key, spot in spots.items()]
        if by_rack:
            drawn["racked"] = {
                f"a{one.asset_id}": f"{rack.name}, {one.units}"
                for rack in racks
                for one in inside[rack.id]
            }
    return drawn
