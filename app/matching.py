"""Which assets are the same thing, seen by more than one source or also added by hand.

Joined without asking, strongest first:

- the same ID of the thing itself (a pool's own IDs, the ID in a mainboard);
- the same maker and serial number;
- the same network cards, as long as nothing else speaks against it.

Something found on more than two assets, as with cloned machines, is never enough. The
same name or IP address only makes a suggestion for a person, and what a person said is
not the same stays apart. Every join can be undone.
"""

from __future__ import annotations

import logging
import re
from collections import defaultdict
from collections.abc import Iterable
from dataclasses import dataclass, field
from itertools import combinations

from sqlalchemy import Select, func, or_, select
from sqlalchemy.orm import Session, aliased, joinedload

from app import assets as ledger
from app.assets import Actor, AssetError
from app.collectors.values import serial_key, tells_apart
from app.config import Settings
from app.fields import MACHINE_ACCOUNT, MACHINE_KINDS, PRIVATE_KINDS
from app.models import Asset, AssetPair, Identifier, Source, SourceRecord
from app.security import today

log = logging.getLogger("infraledger.matching")

# In the history, for what no person decided.
ITSELF = Actor("InfraLedger", "source")
_STRONG = ("uuid", "smbios", "serial", "ad", "container")
_WORDS = {
    "uuid": "Same ID",
    "smbios": "Same hardware ID",
    "serial": "Same maker and serial number",
    "ad": "Same ID in Active Directory",
    "container": "Same container",
}
# Devices and virtual machines have identities of their own; the rest only names.
_BOXES = MACHINE_KINDS
# Names that installers give, and so many things share.
_COMMON_NAMES = {"localhost", "debian", "ubuntu", "fedora", "truenas", "freenas", "raspberrypi"}
_COMMON_NAMES |= {"linux", "server", "switch", "router", "printer", "nas", "archlinux", "ubnt"}
# Each join can make the next one possible. More rounds than this is a mistake.
_MOST_ROUNDS = 20
_MOST_SUGGESTIONS = 500


@dataclass
class _Known:
    id: int
    kind: str
    status: str
    name: str
    ids: dict[str, set[str]] = field(default_factory=lambda: defaultdict(set))
    # Every source that ever described it, and those that listed it last time.
    sources: set[int] = field(default_factory=set)
    seen_by: set[int] = field(default_factory=set)
    addresses: set[str] = field(default_factory=set)


def _load(db: Session) -> dict[int, _Known]:
    known: dict[int, _Known] = {}
    rows = db.execute(
        select(Asset.id, Asset.kind, Asset.status, Asset.name, Asset.shown).where(
            Asset.status != "joined"
        )
    )
    for asset_id, kind, status, name, shown in rows:
        one = known[asset_id] = _Known(asset_id, kind, status, name)
        if kind not in _BOXES:
            continue
        serial = serial_key(shown.get("manufacturer", ""), shown.get("serial_number", ""))
        if serial:
            one.ids["serial"].add(serial)
        for address in filter(None, shown.get("mac_address", "").split(", ")):
            one.ids["mac"].add(address)
        if kind == "vm" and shown.get("uuid"):
            one.ids["uuid"].add(shown["uuid"].lower())
        one.addresses = set(filter(None, shown.get("ip_address", "").split(", ")))
    records = {}
    # Records of what is gone. The account a machine once had is no part of it any more, also
    # while it is only missing: a computer that was installed again has another one.
    left: set[int] = set()
    for record in db.scalars(select(SourceRecord).where(SourceRecord.asset_id.is_not(None))):
        one = known.get(record.asset_id)
        if one is None:
            continue
        records[record.id] = one
        one.sources.add(record.source_id)
        if ledger.seen(record):
            one.seen_by.add(record.source_id)
        elif record.gone_at is not None or one.kind in _BOXES:
            left.add(record.id)
    for record_id, kind, value in db.execute(
        select(Identifier.source_record_id, Identifier.kind, Identifier.value)
    ):
        if record_id not in records:
            continue
        if kind == "ip":
            records[record_id].addresses.add(value)
        elif kind != "ad" or record_id not in left:
            records[record_id].ids[kind].add(value)
    for one in known.values():
        one.ids["mac"] = {value for value in one.ids["mac"] if tells_apart(value, one.kind)}
    return known


def _roots(db: Session) -> dict[int, int]:
    """Every asset that was joined, and where it ended up."""
    links = dict(
        db.execute(
            select(Asset.id, Asset.joined_to_id).where(Asset.joined_to_id.is_not(None))
        ).all()
    )
    found = {}
    for asset_id in links:
        end = asset_id
        while end in links:
            end = links[end]
        found[asset_id] = end
    return found


def _rejected(db: Session) -> set[tuple[int, int]]:
    """What people said are two things, also for what those have been joined to since."""
    roots = _roots(db)
    found = set()
    for low, high in db.execute(
        select(AssetPair.first_id, AssetPair.second_id).where(AssetPair.state == "rejected")
    ):
        first, second = sorted((roots.get(low, low), roots.get(high, high)))
        found.add((first, second))
    return found


def _contradict(a: _Known, b: _Known) -> bool:
    """Both have an ID of one sort, and not the same: whatever they share, they are two."""
    return any(a.ids[kind] and b.ids[kind] and not a.ids[kind] & b.ids[kind] for kind in _STRONG)


def _plan(db: Session) -> tuple[list[tuple[int, int, str]], dict[tuple[int, int], list[str]]]:
    """(what to join, with why; what to suggest, with why)."""
    known = _load(db)
    rejected = _rejected(db)
    removed = set(db.scalars(select(Source.id).where(Source.removed_at.is_not(None))))
    certain: dict[tuple[int, int], str] = {}
    maybe: dict[tuple[int, int], list[str]] = defaultdict(list)

    def possible(a: _Known, b: _Known) -> bool:
        # A source that lists both knows them apart.
        return (
            a.kind == b.kind
            and not a.seen_by & b.seen_by
            and "active" in (a.status, b.status)
            and (a.id, b.id) not in rejected
        )

    def suggest(a: _Known, b: _Known, why: str) -> None:
        if a.kind in PRIVATE_KINDS:
            return
        if "retired" not in (a.status, b.status):
            maybe[a.id, b.id].append(why)

    def grouped(pick) -> Iterable[tuple[str, list[_Known]]]:
        found: dict[tuple[str, str], list[_Known]] = defaultdict(list)
        for one in sorted(known.values(), key=lambda one: one.id):
            for value in pick(one):
                found[one.kind, value].append(one)
        return [(value, group) for (_, value), group in found.items() if len(group) > 1]

    def machines_and_accounts(pick) -> Iterable[tuple[_Known, _Known]]:
        """Pairs of a machine and an account that share something few others have."""
        found: dict[str, list[_Known]] = defaultdict(list)
        for one in sorted(known.values(), key=lambda one: one.id):
            if one.kind in (*_BOXES, MACHINE_ACCOUNT):
                for value in pick(one):
                    found[value].append(one)
        for group in found.values():
            for a, b in combinations(group if len(group) <= 3 else (), 2):
                accounts = MACHINE_ACCOUNT in (a.kind, b.kind) and a.kind != b.kind
                rejected_before = (a.id, b.id) in rejected or a.seen_by & b.seen_by
                if accounts and not rejected_before and not _contradict(a, b):
                    yield a, b

    for kind in _STRONG:
        for _, group in grouped(lambda one, kind=kind: one.ids[kind]):
            for a, b in combinations(group[:10], 2):
                if not possible(a, b):
                    continue
                # A retired one only when no source still sees it: then it is back. One that
                # was removed sees nothing any more.
                back = all(one.status == "active" or not one.seen_by - removed for one in (a, b))
                alone = len(group) == 2 and not a.sources & b.sources and back
                if alone and not _contradict(a, b):
                    certain.setdefault((a.id, b.id), _WORDS[kind])
                else:
                    suggest(a, b, _WORDS[kind])

    shared: dict[tuple[int, int], set[str]] = defaultdict(set)
    for value, group in grouped(lambda one: one.ids["mac"] if one.status == "active" else ()):
        if len(group) == 2 and possible(*group):
            shared[group[0].id, group[1].id].add(value)
    for (low, high), cards in shared.items():
        a, b = known[low], known[high]
        fewest = min(len(a.ids["mac"]), len(b.ids["mac"]))
        # One card out of many may have been moved from one to the other.
        if 2 * len(cards) >= fewest and not _contradict(a, b) and not a.sources & b.sources:
            certain.setdefault((low, high), "Same network card")
        else:
            suggest(a, b, "Same network card")

    def names(one: _Known) -> Iterable[str]:
        whole = one.name.strip().lower()
        short = whole.split(".")[0] if one.kind in _BOXES else whole
        common = short in _COMMON_NAMES or re.fullmatch(r"[\d.:]+", whole)
        return () if one.status != "active" or common or len(short) < 2 else (short,)

    def hosts(one: _Known) -> Iterable[str]:
        # A directory cuts off a long name, and has the whole one beside it.
        return {*names(one), *one.ids["host"]} - _COMMON_NAMES if one.status == "active" else ()

    for why, pick in (
        ("Same name", names),
        ("Same IP address", lambda one: one.addresses if one.status == "active" else ()),
    ):
        for _, group in grouped(pick):
            if len(group) > 3:
                continue
            for a, b in combinations(group, 2):
                by_hand = not (a.sources and b.sources)
                if (a.kind in _BOXES or by_hand) and possible(a, b) and not _contradict(a, b):
                    suggest(a, b, why)
    # Two sources that read the same domain: the machine has this very account already.
    for a, b in machines_and_accounts(lambda one: one.ids["ad"] if one.status == "active" else ()):
        if not a.sources & b.sources:
            certain.setdefault((a.id, b.id), _WORDS["ad"])
    for why, pick in (
        ("Same name", hosts),
        ("Same IP address", lambda one: one.addresses if one.status == "active" else ()),
    ):
        for a, b in machines_and_accounts(pick):
            suggest(a, b, why)
    joins = [(low, high, why) for (low, high), why in certain.items()]
    return joins, {pair: whys for pair, whys in maybe.items() if pair not in certain}


def run(db: Session, settings: Settings) -> int:
    """Join what is certain, and renew the list of what may be. Returns how many were
    joined. The caller commits, and starts with nothing locked."""
    ledger.hold_syncs(db)
    done = 0
    day = today(settings)
    failed: set[tuple[int, int]] = set()
    for _ in range(_MOST_ROUNDS):
        joins, maybe = _plan(db)
        joins = [row for row in joins if row[:2] not in failed]
        # Each asset once per round: the next round sees what became of it.
        used: set[int] = set()
        now = []
        for low, high, why in joins:
            if not used & {low, high}:
                used |= {low, high}
                now.append((low, high, why))
        if not now:
            break
        for asset_id in sorted(used):
            ledger.lock(db, asset_id)
        for low, high, why in now:
            try:
                with db.begin_nested():
                    first, second = db.get_one(Asset, low), db.get_one(Asset, high)
                    ledger.join(db, first, second, ITSELF, reason=why, today=day)
                done += 1
            except AssetError as exc:
                log.warning("assets %d and %d were not joined: %s", low, high, exc)
                failed.add((low, high))
        db.flush()
    _write_down(db, maybe)
    return done


def _write_down(db: Session, maybe: dict[tuple[int, int], list[str]]) -> None:
    pairs = {(row.first_id, row.second_id): row for row in db.scalars(select(AssetPair))}
    wanted = {pair: ", ".join(dict.fromkeys(whys)) for pair, whys in sorted(maybe.items())}
    for pair, row in pairs.items():
        if row.state == "open" and pair not in wanted:
            db.delete(row)
    for number, (pair, why) in enumerate(wanted.items()):
        if pair in pairs:
            if pairs[pair].state == "open" and pairs[pair].reason != why:
                pairs[pair].reason = why
        elif number < _MOST_SUGGESTIONS:
            db.add(AssetPair(first_id=pair[0], second_id=pair[1], reason=why))
    db.flush()


def _open() -> Select:
    """What waits for a person. One side may have been retired since the last look."""
    first, second = aliased(Asset), aliased(Asset)
    return (
        select(AssetPair)
        .join(first, first.id == AssetPair.first_id)
        .join(second, second.id == AssetPair.second_id)
        .where(AssetPair.state == "open", first.status == "active", second.status == "active")
    )


def open_pairs(db: Session, asset_id: int | None = None) -> list[AssetPair]:
    query = _open().order_by(AssetPair.id)
    if asset_id is not None:
        query = query.where(or_(AssetPair.first_id == asset_id, AssetPair.second_id == asset_id))
    return list(
        db.scalars(query.options(joinedload(AssetPair.first), joinedload(AssetPair.second)))
    )


def count_open(db: Session) -> int:
    return db.scalar(select(func.count()).select_from(_open().subquery()))


def reporters(db: Session, asset_ids: Iterable[int]) -> dict[int, list[str]]:
    """The names of the sources that describe each asset."""
    found: dict[int, list[str]] = defaultdict(list)
    rows = db.execute(
        select(SourceRecord.asset_id, Source.name)
        .join(Source, Source.id == SourceRecord.source_id)
        .where(SourceRecord.asset_id.in_(set(asset_ids)))
        .distinct()
        .order_by(Source.name)
    )
    for asset_id, name in rows:
        found[asset_id].append(name)
    return found
