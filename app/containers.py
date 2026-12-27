"""Containers by the computer or cluster that they run on, for their list and for its page."""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Iterable
from typing import NamedTuple

from sqlalchemy import select
from sqlalchemy.orm import Session, joinedload

from app.assets import seen
from app.fields import CONTAINER
from app.models import Asset, Relationship, SourceRecord

# The fact that says how one was at the last reading, by what runs it.
_STATES = ("State", "Ready", "Schedule")


class Group(NamedTuple):
    # What they run on, where that is recorded itself. A manager only gives its name.
    computer: Asset | None
    name: str
    rows: list[Asset]


def _in_order(one: Asset) -> tuple[bool, str, str, int]:
    project = one.shown.get("project", "").lower()
    return not project, project, one.name.lower(), one.id


def by_computer(db: Session, assets: Iterable[Asset]) -> list[Group]:
    """These containers for each computer, by its name, and there by project."""
    assets = [one for one in assets if one.kind == CONTAINER]
    links = select(Relationship).where(
        Relationship.kind == "runs_on", Relationship.from_id.in_([one.id for one in assets])
    )
    on: dict[int, Asset] = {}
    for link in db.scalars(
        links.options(joinedload(Relationship.to_asset)).order_by(Relationship.id)
    ):
        on.setdefault(link.from_id, link.to_asset)
    found: dict[object, Group] = {}
    for one in assets:
        computer = on.get(one.id)
        name = computer.name if computer else one.shown.get("computer", "")
        key = computer.id if computer else name.lower()
        found.setdefault(key, Group(computer, name, [])).rows.append(one)
    for group in found.values():
        group.rows.sort(key=_in_order)
    return sorted(found.values(), key=lambda group: (group.name.lower(), group.computer is None))


def on_computer(db: Session, computer: Asset) -> list[Asset]:
    """Those in service that run on it, by project."""
    rows = db.scalars(
        select(Asset)
        .join(Relationship, Relationship.from_id == Asset.id)
        .where(Relationship.kind == "runs_on", Relationship.to_id == computer.id)
        .where(Asset.kind == CONTAINER, Asset.status == "active")
        .distinct()
    )
    return sorted(rows, key=_in_order)


def states(db: Session, assets: Iterable[Asset]) -> dict[int, str]:
    """Whether each ran when it was last read, by the best source that still lists it."""
    found: dict[int, str] = {}
    ids = [one.id for one in assets if one.kind == CONTAINER]
    records = defaultdict(list)
    for record in db.scalars(
        select(SourceRecord)
        .where(SourceRecord.asset_id.in_(ids))
        .options(joinedload(SourceRecord.source))
    ):
        if seen(record):
            records[record.asset_id].append(record)
    for asset_id, rows in records.items():
        best = min(rows, key=lambda row: (row.source.rank, row.source_id))
        facts = dict(best.raw.get("facts", ()))
        told = next(((label, facts[label]) for label in _STATES if facts.get(label)), None)
        if told:
            label, value = told
            found[asset_id] = value if label == "State" else f"{label}: {value}"
    return found
