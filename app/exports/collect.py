"""What goes into an export: the choice someone made, and all that belongs to it."""

from __future__ import annotations

import datetime as dt
from collections.abc import Iterator, Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any
from zoneinfo import ZoneInfo

from sqlalchemy import ColumnElement, Select, exists, func, or_, select
from sqlalchemy.orm import Session, defer, joinedload, selectinload

from app import assets as ledger
from app import netmap, sources
from app.fields import KINDS, MACHINE_ACCOUNT, MAX_TEXT, FieldError, Kind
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

# So many assets are in memory at a time, with all that belongs to them.
_AT_ONCE = 100
_CHANGES_AT_ONCE = 2_000


class ExportError(ValueError):
    """There is no export of this; the message is shown to the person."""


@dataclass(frozen=True)
class Choice:
    """What someone asked for on the export page."""

    # all, changes, kind:<kind>, source:<id> or asset:<id>
    what: str = "all"
    status: str = "active"
    q: str = ""
    # Whether a PDF has everything, as an Excel file always has, or is a report.
    rest: bool = False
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
    """The assets of one kind, by name."""

    key: str
    kind: Kind
    assets: list[int]
    # The same, and machines that are listed here for their computer account and told of
    # elsewhere.
    listed: list[int]


@dataclass
class One:
    """An asset with what belongs to it."""

    asset: Asset
    # Without what the source told (raw), unless all of it was asked for.
    records: list[SourceRecord]
    # As on its page: (the link, its words read from there, the other asset).
    links: list[tuple[Relationship, str, Asset]]


@dataclass
class Contents:
    """What was chosen. The assets themselves are read a few at a time, by ``each``."""

    db: Session
    title: str
    choice: Choice
    made_at: dt.datetime
    made_by: str
    zone: ZoneInfo
    groups: list[Group] = field(default_factory=list)
    # What a directory says about the account of a machine.
    accounts: dict[int, dict[str, str]] = field(default_factory=dict)
    # Of these devices, and in these racks.
    places: list[RackPlace] = field(default_factory=list)
    # In these racks.
    panels: list[RackPanel] = field(default_factory=list)
    # The cables that one of these devices is at an end of.
    cables: list[netmap.Line] = field(default_factory=list)
    jobs: list[SourceRecord] = field(default_factory=list)
    # Those that someone made go first.
    templates: list[SourceRecord] = field(default_factory=list)
    # As on the page of a network discovery.
    found: list[sources.Found] = field(default_factory=list)
    # How many there are, or None when they were not asked for.
    changes: int | None = None
    # (source, what needs attention)
    sources: list[tuple[Source, str]] = field(default_factory=list)
    _history: Select | None = None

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
        shown, _ = ledger.parts_to_show(asset, people=True)
        return [part for part in shown if self.everything_ever or part.removed_on is None]

    def each(self, ids: Sequence[int], *, whole: bool = True, raw: bool = True) -> Iterator[One]:
        """These assets, in this order. Not ``whole``: only their fields, dates and links. Not
        ``raw``: without what the sources told. What was given before is forgotten."""
        for start in range(0, len(ids), _AT_ONCE):
            some = ids[start : start + _AT_ONCE]
            query = select(Asset).where(Asset.id.in_(some)).options(selectinload(Asset.periods))
            if whole:
                query = query.options(
                    selectinload(Asset.components).joinedload(Component.source),
                    selectinload(Asset.values).joinedload(AssetValue.source),
                )
            assets = {asset.id: asset for asset in self.db.scalars(query)}
            records: dict[int, list[SourceRecord]] = {}
            told = select(SourceRecord).where(SourceRecord.asset_id.in_(some))
            told = told.options(joinedload(SourceRecord.source)).order_by(SourceRecord.id)
            for record in self.db.scalars(told if raw else told.options(defer(SourceRecord.raw))):
                records.setdefault(record.asset_id, []).append(record)
            links = self._links(assets)
            for asset_id in some:
                yield One(assets[asset_id], records.get(asset_id, []), links[asset_id])
            self.db.expunge_all()

    def _links(self, assets: Mapping[int, Asset]) -> dict[int, list]:
        rows: dict[int, list[Relationship]] = {}
        for link in self.db.scalars(
            select(Relationship)
            .where(or_(Relationship.from_id.in_(assets), Relationship.to_id.in_(assets)))
            .options(joinedload(Relationship.from_asset), joinedload(Relationship.to_asset))
            .options(joinedload(Relationship.source))
        ):
            rows.setdefault(link.from_id, []).append(link)
            rows.setdefault(link.to_id, []).append(link)
        return {
            asset.id: [
                (link, words, other)
                for link, words, other in ledger.sorted_links(asset, rows.get(asset.id, ()))
                if self.everything_ever or other.status == "active"
            ]
            for asset in assets.values()
        }

    def each_change(self) -> Iterator[Any]:
        """The history that was asked for, newest first."""
        if self._history is not None:
            query = self._history.execution_options(yield_per=_CHANGES_AT_ONCE)
            yield from self.db.execute(query)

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
        return rows


def title_of(db: Session, choice: Choice) -> str:
    """What it is of, in words, or ExportError when there is no such thing."""
    word, which = choice.about
    if word == "changes":
        return "Changes"
    if word == "all":
        return "Everything recorded"
    if word == "kind" and which in KINDS:
        return KINDS[which].plural
    if word == "source" and (source := _by_id(db, Source, which)):
        return f"Reported by {source.name}"
    if word == "asset" and (asset := _by_id(db, Asset, which)):
        return asset.name
    raise ExportError("That is not there any more. Choose again.")


def read(db: Session, choice: Choice, *, made_by: str, zone: ZoneInfo) -> Contents:
    """What was chosen, or ExportError. It includes what only editors and admins see."""
    found = Contents(db, title_of(db, choice), choice, utcnow(), made_by, zone)
    word, which = choice.about
    if word == "changes":
        _changes(found, None)
        found.sources = _sources(db, None, zone)
        if not found.changes:
            raise ExportError("There are no changes like that.")
        return found

    source = _by_id(db, Source, which) if word == "source" else None
    if word == "asset":
        query = ledger.listed(people=True).where(Asset.id == int(which))
    else:
        kind = which if word == "kind" else ""
        query = ledger.listed(kind, choice.status, choice.q, people=True)
        if source:
            reported = select(SourceRecord.asset_id).where(
                SourceRecord.source_id == source.id, SourceRecord.asset_id.is_not(None)
            )
            query = query.where(Asset.id.in_(reported))

    chosen = query.with_only_columns(Asset.id).order_by(None)
    _assets(found, query, chosen, source)
    others = word in ("all", "source") and choice.status != "retired" and not choice.q.strip()
    if others:
        _other_records(found, source)
    if choice.history:
        whole = word == "all" and choice.status == "all" and not choice.q.strip()
        # With that of the templates and backup jobs, wherever those are in it.
        told = select(Source.id).where(Source.id == source.id if source else _still_there())
        _changes(found, None if whole else chosen, told if others else None)
    if word == "all":
        found.sources = _sources(db, None, zone)
    else:
        told = select(SourceRecord.source_id).where(SourceRecord.asset_id.in_(chosen))
        ids = set(db.scalars(told.distinct()))
        found.sources = _sources(db, ids | ({source.id} if source else set()), zone)
    if not (found.groups or found.jobs or found.templates or found.found):
        raise ExportError("Nothing matches, so there is nothing to export.")
    # What was read for this is not needed any more, and stays readable where it is kept.
    db.expunge_all()
    return found


def _by_id(db: Session, table: type, raw: str) -> Any:
    known = raw.isascii() and raw.isdigit() and len(raw) < 19
    return db.get(table, int(raw)) if known else None


def _assets(found: Contents, query: Select, chosen: Select, source: Source | None) -> None:
    db, choice = found.db, found.choice
    found.accounts = ledger.accounts_of(db, chosen)
    # From a directory, or in a list of computer accounts, a machine is its account.
    as_account = choice.what == f"kind:{MACHINE_ACCOUNT}" or (source and source.kind == "ad")
    groups = {key: Group(key, kind, [], []) for key, kind in KINDS.items()}
    ids = set()
    for asset_id, kind in db.execute(query.with_only_columns(Asset.id, Asset.kind)):
        ids.add(asset_id)
        account = asset_id in found.accounts
        group = groups[MACHINE_ACCOUNT if account and as_account else kind]
        group.assets.append(asset_id)
        group.listed.append(asset_id)
        if account and not as_account and choice.what == "all":
            groups[MACHINE_ACCOUNT].listed.append(asset_id)
    found.groups = [group for group in groups.values() if group.listed]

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
    found.cables = _cables(db, ids)


def _cables(db: Session, ids: set[int]) -> list[netmap.Line]:
    return [line for line in netmap.build(db).lines if ids & {line.a.asset_id, line.b.asset_id}]


def _still_there() -> ColumnElement[bool]:
    return Source.removed_at.is_(None)


def _other_records(found: Contents, source: Source | None) -> None:
    """What sources report that is no asset: templates, backup jobs, and devices that
    answered."""
    query = select(SourceRecord).where(
        SourceRecord.asset_id.is_(None), SourceRecord.gone_at.is_(None)
    )
    query = query.options(joinedload(SourceRecord.source)).order_by(SourceRecord.id)
    if source:
        query = query.where(SourceRecord.source_id == source.id)
    else:
        # Nobody can retire these, so of a removed source they are only on its own page.
        query = query.where(SourceRecord.source.has(_still_there()))
    rows = found.db.scalars(query).all()
    found.jobs = [row for row in rows if row.raw.get("kind") == "backup_job"]
    templates = sources.templates(rows)
    found.templates = [*templates["own"], *templates["built_in"]]
    answered = [row for row in rows if row.raw.get("kind") == "found"]
    if answered:
        devices = sources.found_devices(found.db, answered)
        found.found = [*devices["new"], *devices["known"]]


def _sources(db: Session, ids: set[int] | None, zone: ZoneInfo) -> list[tuple[Source, str]]:
    query = select(Source).order_by(func.lower(Source.name)).options(selectinload(Source.ways))
    if ids is not None:
        query = query.where(Source.id.in_(ids))
    else:
        # One that was removed counts as long as something is only known from it.
        told = SourceRecord.source_id == Source.id, SourceRecord.asset_id.is_not(None)
        query = query.where(or_(Source.removed_at.is_(None), exists().where(*told)))
    result = []
    for source in db.scalars(query):
        words = [words for _, words in sources.problems(db, source, zone)]
        if source.removed_at:
            day = source.removed_at.astimezone(zone).date().isoformat()
            words = [f"Removed on {day}. What it told is as it was last seen."]
        elif not source.enabled:
            words = ["Turned off."]
        result.append((source, " ".join(words)))
    return result


def _changes(found: Contents, chosen: Select | None, told: Select | None = None) -> None:
    """The history: all of it, or of the ``chosen`` assets and the ``told`` sources."""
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
            people=True,
            zone=found.zone,
        )
    except FieldError as exc:
        raise ExportError(str(exc)) from exc
    if chosen is not None:
        # The history of what was joined to an asset is its history too.
        about = [Change.asset_id.in_(ledger.with_joined(chosen))]
        about += [Change.source_id.in_(told)] if told is not None else []
        query = query.where(or_(*about))
    found.changes = found.db.scalar(
        select(func.count()).select_from(query.order_by(None).subquery())
    )
    query = query.outerjoin(Asset, Asset.id == Change.asset_id)
    query = query.outerjoin(Source, Source.id == Change.source_id)
    found._history = query.with_only_columns(
        Change.at,
        Change.actor,
        Change.actor_kind,
        Change.action,
        Change.subject,
        Change.old_value,
        Change.new_value,
        Change.asset_id,
        func.coalesce(Asset.name, Source.name).label("asset_name"),
        Asset.kind.label("asset_kind"),
    )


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
        rest=form.get("rest") == "yes",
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
