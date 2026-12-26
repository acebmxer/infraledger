"""What goes into an export: the choice someone made, and all that belongs to it."""

from __future__ import annotations

import datetime as dt
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any
from zoneinfo import ZoneInfo

from sqlalchemy import Select, func, or_, select
from sqlalchemy.orm import Session, defer, joinedload, selectinload

from app import assets as ledger
from app import sources
from app.fields import KINDS, MACHINE_ACCOUNT, MAX_TEXT, PRIVATE_KINDS, FieldError, Kind
from app.models import (
    Asset,
    AssetValue,
    Change,
    Component,
    RackPanel,
    RackPlace,
    Relationship,
    Source,
    SourceRecord,
)
from app.security import utcnow


class ExportError(ValueError):
    """There is no export of this; the message is shown to the person."""


@dataclass(frozen=True)
class Choice:
    """What someone asked for on the export page."""

    # all, changes, kind:<kind>, source:<id> or asset:<id>
    what: str = "all"
    status: str = "active"
    q: str = ""
    # The parts, links and reported details of each asset, or only the lists.
    details: bool = True
    history: bool = False
    since: str = ""
    since_time: str = ""
    until: str = ""
    until_time: str = ""
    # Only for "changes": a person or source, the name of an asset and a kind of change.
    who: str = ""
    asset: str = ""
    kind: str = ""

    @property
    def about(self) -> tuple[str, str]:
        """("kind", "device") for "kind:device", and ("all", "") for "all"."""
        word, _, which = self.what.partition(":")
        return word, which


@dataclass
class Group:
    """The assets of one kind."""

    key: str
    kind: Kind
    assets: list[Asset]
    # Machines that are listed here for their computer account, and told of elsewhere.
    also: list[Asset] = field(default_factory=list)

    @property
    def rows(self) -> list[Asset]:
        return sorted([*self.assets, *self.also], key=lambda one: (one.name.lower(), one.id))


@dataclass
class Contents:
    title: str
    choice: Choice
    made_at: dt.datetime
    made_by: str
    zone: ZoneInfo
    # Whether what only editors and admins see is in it.
    people: bool
    groups: list[Group] = field(default_factory=list)
    accounts: dict[int, dict[str, str]] = field(default_factory=dict)
    records: dict[int, list[SourceRecord]] = field(default_factory=dict)
    # Per asset, as on its page: (the link, its words read from there, the other asset).
    links: dict[int, list[tuple[Relationship, str, Asset]]] = field(default_factory=dict)
    # Of these devices, and in these racks.
    places: list[RackPlace] = field(default_factory=list)
    # In these racks.
    panels: list[RackPanel] = field(default_factory=list)
    jobs: list[SourceRecord] = field(default_factory=list)
    # (record, name, ports, who has it already), as on the page of a network discovery.
    found: list[tuple] = field(default_factory=list)
    changes: Sequence[Any] | None = None
    # (source, what needs attention)
    sources: list[tuple[Source, str]] = field(default_factory=list)

    @property
    def racked(self) -> list[RackPlace | RackPanel]:
        """All of both, per rack from the top down."""
        return sorted(
            [*self.places, *self.panels],
            key=lambda one: (one.rack_id, *ledger.from_the_top(one)),
        )

    @property
    def everything_ever(self) -> bool:
        """Whether what is gone belongs in it too."""
        return self.choice.status != "active"

    def when(self, moment: dt.datetime) -> str:
        return moment.astimezone(self.zone).strftime("%Y-%m-%d %H:%M")

    def value(self, asset: Asset, key: str, label: str) -> str:
        """A field, or what the directory says about the account of a machine."""
        return asset.shown.get(key) or self.accounts.get(asset.id, {}).get(label, "")

    def parts(self, asset: Asset) -> list[Component]:
        shown, _ = ledger.parts_to_show(asset, people=self.people)
        return [part for part in shown if self.everything_ever or part.removed_on is None]

    def about(self) -> list[tuple[str, str]]:
        """What this is, for the first page: (label, words)."""
        choice = self.choice
        word, _ = choice.about
        rows = [
            ("Contains", self.title),
            ("Made on", f"{self.when(self.made_at)} ({self.zone.key})"),
            ("Made by", self.made_by),
        ]
        if word in ("all", "kind", "source"):
            shows = {
                "active": "What is in service",
                "retired": "What is retired",
                "all": "What is in service and what is retired",
            }
            rows.append(("Shows", shows[choice.status]))
            if choice.q.strip():
                rows.append(("Only with", choice.q.strip()))
        if self.changes is not None:
            since, until = (
                f"{day.strip()} {time.strip()}".strip()
                for day, time in (
                    (choice.since, choice.since_time),
                    (choice.until, choice.until_time),
                )
            )
            span = " ".join(
                [f"from {since}" if since else "", f"to and including {until}" if until else ""]
            ).strip()
            rows.append(("Changes", span[:1].upper() + span[1:] if span else "All of them"))
            if choice.asset:
                rows.append(("Changes of", choice.asset))
            if choice.kind:
                rows.append(("Kind of change", ledger.CHANGE_KINDS[choice.kind]))
            if choice.who:
                rows.append(("Changes by", choice.who))
        if not self.people:
            rows.append(("Left out", "User accounts. Only editors and admins see those."))
        return rows


def read(
    db: Session, choice: Choice, *, made_by: str, people: bool, zone: ZoneInfo, most: int
) -> Contents:
    """Everything that was chosen, or ExportError. ``most``: how much is worth loading."""
    found = Contents("", choice, utcnow(), made_by, zone, people)
    word, which = choice.about
    if word == "changes":
        found.title = "Changes"
        found.changes = _changes(db, found, None, most)
        found.sources = _sources(db, None, zone)
        if not found.changes:
            raise ExportError("There are no changes like that.")
        return found

    source = None
    if word == "all":
        found.title = "Everything recorded"
        query = ledger.listed(status=choice.status, q=choice.q, people=people)
    elif word == "kind" and which in KINDS:
        found.title = KINDS[which].plural
        query = ledger.listed(which, choice.status, choice.q, people=people)
    elif word == "source" and (source := _by_id(db, Source, which)):
        found.title = f"Reported by {source.name}"
        query = ledger.listed(status=choice.status, q=choice.q, people=people)
        reported = select(SourceRecord.asset_id).where(
            SourceRecord.source_id == source.id, SourceRecord.asset_id.is_not(None)
        )
        query = query.where(Asset.id.in_(reported))
    elif word == "asset" and (asset := _by_id(db, Asset, which)):
        found.title = asset.name
        query = ledger.listed(people=people).where(Asset.id == asset.id)
    else:
        raise ExportError("That is not there any more. Choose again.")

    chosen = query.with_only_columns(Asset.id).order_by(None)
    number = db.scalar(select(func.count()).select_from(chosen.subquery()))
    if number > most:
        raise _too_much(number, "assets")
    _assets(db, found, query, chosen, source)
    if word in ("all", "source") and choice.status != "retired" and not choice.q.strip():
        _other_records(db, found, source)
    if choice.history:
        whole = word == "all" and choice.status == "all" and not choice.q.strip()
        found.changes = _changes(db, found, None if whole else chosen, most)
    if word == "all":
        found.sources = _sources(db, None, zone)
    else:
        ids = {record.source_id for records in found.records.values() for record in records}
        found.sources = _sources(db, ids | ({source.id} if source else set()), zone)
    if not (number or found.jobs or found.found):
        raise ExportError("Nothing matches, so there is nothing to export.")
    return found


def _by_id(db: Session, table: type, raw: str) -> Any:
    known = raw.isascii() and raw.isdigit() and len(raw) < 19
    return db.get(table, int(raw)) if known else None


def _too_much(number: int, what: str) -> ExportError:
    advice = "a range of dates" if what == "changes" else "a part of it"
    return ExportError(f"{number:,} {what} are too many for one file. Choose {advice}.")


def _assets(
    db: Session, found: Contents, query: Select, chosen: Select, source: Source | None
) -> None:
    choice = found.choice
    query = query.options(selectinload(Asset.periods))
    if choice.details:
        query = query.options(
            selectinload(Asset.components),
            selectinload(Asset.values).joinedload(AssetValue.source),
        )
    assets = db.scalars(query).all()

    records = select(SourceRecord).where(SourceRecord.asset_id.in_(chosen))
    records = records.options(joinedload(SourceRecord.source)).order_by(SourceRecord.id)
    if not choice.details:
        records = records.options(defer(SourceRecord.raw))
    for record in db.scalars(records):
        found.records.setdefault(record.asset_id, []).append(record)

    found.accounts = ledger.accounts_of(db, chosen)
    # From a directory, or in a list of computer accounts, a machine is its account.
    as_account = choice.what == f"kind:{MACHINE_ACCOUNT}" or (source and source.kind == "ad")
    groups = {key: Group(key, kind, []) for key, kind in KINDS.items()}
    for asset in assets:
        account = asset.id in found.accounts
        groups[MACHINE_ACCOUNT if account and as_account else asset.kind].assets.append(asset)
        if account and not as_account and choice.what == "all":
            groups[MACHINE_ACCOUNT].also.append(asset)
    found.groups = [group for group in groups.values() if group.assets or group.also]

    if choice.details:
        _links(db, found, assets, chosen)
        found.places = list(
            db.scalars(
                select(RackPlace)
                .where(or_(RackPlace.asset_id.in_(chosen), RackPlace.rack_id.in_(chosen)))
                .options(joinedload(RackPlace.asset), joinedload(RackPlace.rack))
                .order_by(RackPlace.asset_id)
            )
        )
        found.panels = list(
            db.scalars(
                select(RackPanel)
                .where(RackPanel.rack_id.in_(chosen))
                .options(joinedload(RackPanel.rack))
                .order_by(RackPanel.id)
            )
        )


def _links(db: Session, found: Contents, assets: Sequence[Asset], chosen: Select) -> None:
    rows: dict[int, list[Relationship]] = {}
    for link in db.scalars(
        select(Relationship)
        .where(or_(Relationship.from_id.in_(chosen), Relationship.to_id.in_(chosen)))
        .options(joinedload(Relationship.from_asset), joinedload(Relationship.to_asset))
    ):
        rows.setdefault(link.from_id, []).append(link)
        rows.setdefault(link.to_id, []).append(link)
    for asset in assets:
        found.links[asset.id] = [
            (link, words, other)
            for link, words, other in ledger.sorted_links(asset, rows.get(asset.id, ()))
            if (found.people or other.kind not in PRIVATE_KINDS)
            and (found.everything_ever or other.status == "active")
        ]


def _other_records(db: Session, found: Contents, source: Source | None) -> None:
    """What sources report that is no asset: backup jobs, and devices that answered."""
    query = select(SourceRecord).where(
        SourceRecord.asset_id.is_(None), SourceRecord.gone_at.is_(None)
    )
    query = query.options(joinedload(SourceRecord.source)).order_by(SourceRecord.id)
    if source:
        query = query.where(SourceRecord.source_id == source.id)
    rows = db.scalars(query).all()
    found.jobs = [row for row in rows if row.raw.get("kind") == "backup_job"]
    answered = [row for row in rows if row.raw.get("kind") == "found"]
    if answered:
        devices = sources.found_devices(db, answered)
        found.found = [*devices["new"], *devices["known"]]


def _sources(db: Session, ids: set[int] | None, zone: ZoneInfo) -> list[tuple[Source, str]]:
    query = select(Source).order_by(func.lower(Source.name))
    if ids is not None:
        query = query.where(Source.id.in_(ids))
    result = []
    for source in db.scalars(query):
        words = [words for _, words in sources.problems(db, source, zone)]
        result.append((source, " ".join(words if source.enabled else ["Turned off."])))
    return result


def _changes(db: Session, found: Contents, chosen: Select | None, most: int) -> Sequence[Any]:
    choice = found.choice
    try:
        query = ledger.history(
            choice.since,
            choice.until,
            choice.who,
            since_time=choice.since_time,
            until_time=choice.until_time,
            asset=choice.asset,
            kind=choice.kind,
            people=found.people,
            zone=found.zone,
        )
    except FieldError as exc:
        raise ExportError(str(exc)) from exc
    if chosen is not None:
        # The history of what was joined to an asset is its history too.
        query = query.where(Change.asset_id.in_(ledger.with_joined(chosen)))
    number = db.scalar(select(func.count()).select_from(query.order_by(None).subquery()))
    if number > most:
        raise _too_much(number, "changes")
    return db.execute(
        query.join(Asset, Asset.id == Change.asset_id).with_only_columns(
            Change.at,
            Change.actor,
            Change.actor_kind,
            Change.action,
            Change.subject,
            Change.old_value,
            Change.new_value,
            Change.asset_id,
            Asset.name.label("asset_name"),
            Asset.kind.label("asset_kind"),
        )
    ).all()


def given(form: Mapping[str, str]) -> Choice:
    """The choice in a submitted form. What was not one of the options becomes the usual."""
    status = form.get("status", "")
    changes = form.get("what") == "changes"
    kind = form.get("kind", "")
    times = ("since", "since_time", "until", "until_time")
    return Choice(
        what=form.get("what", "all"),
        status=_status(form.get("what", ""), status),
        q=form.get("q", "")[:200],
        # The page of one asset has all of it, so its export has too.
        details=form.get("details") == "yes" or form.get("what", "").startswith("asset:"),
        # Dates alone ask for it too.
        history=any(form.get(key, "").strip() for key in ("history", *times)),
        **{key: form.get(key, "") for key in times},
        who=form.get("who", "")[:100],
        asset=form.get("asset", "").strip()[:MAX_TEXT] if changes else "",
        kind=kind if changes and kind in ledger.CHANGE_KINDS else "",
    )


def _status(what: str, status: str) -> str:
    if what.startswith("asset:") or what == "changes":
        return "all"
    return status if status in ledger.STATUSES else "active"
