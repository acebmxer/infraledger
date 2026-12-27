"""Assets: every way one can change, and the history each change leaves.

All writes to an asset go through here, so none can miss its history entry.
Nothing here commits; the caller does, so a change and its history are saved
together or not at all.
"""

from __future__ import annotations

import datetime as dt
from collections import defaultdict
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from typing import Any
from zoneinfo import ZoneInfo

from sqlalchemy import (
    ColumnElement,
    Select,
    and_,
    delete,
    exists,
    func,
    or_,
    select,
    text,
    tuple_,
    update,
)
from sqlalchemy.orm import Session, aliased, defer, joinedload

from app import happened
from app.collectors.base import Part
from app.fields import (
    COMPONENT_KINDS,
    FACES,
    HAND_LINKS,
    KINDS,
    LINK_KINDS,
    LISTED_HEADS,
    LISTED_PARTS,
    MACHINE_ACCOUNT,
    MACHINE_KINDS,
    MAX_LONG,
    MAX_TEXT,
    MOST_PORTS,
    MOST_UNITS,
    ON_SOURCE,
    PANELS,
    PRIVATE_KINDS,
    PRIVATE_PARTS,
    PRIVATE_SUBJECTS,
    RACK,
    RACKED,
    SETUP_PARTS,
    SIDES,
    TOLD_ONCE,
    USUAL_UNITS,
    WITH_PARTS,
    FieldError,
    clean,
    parse_date,
    parse_time,
    parse_units,
)
from app.models import (
    Asset,
    AssetPair,
    AssetValue,
    Change,
    Component,
    Join,
    LifecyclePeriod,
    RackPanel,
    RackPlace,
    Relationship,
    Source,
    SourceRecord,
)
from app.security import utcnow


class AssetError(ValueError):
    """The change cannot be made; the message is shown to the person."""


class EditConflict(AssetError):
    """Someone else, or a sync, changed the asset after this person opened it."""


@dataclass(frozen=True)
class Actor:
    """Who makes a change: a user, or a source during one of its syncs."""

    name: str
    kind: str = "user"
    sync_run_id: int | None = None


def _record(
    db: Session,
    asset: Asset,
    actor: Actor,
    action: str,
    subject: str = "",
    old: str = "",
    new: str = "",
) -> None:
    db.add(
        Change(
            asset_id=asset.id,
            action=action,
            subject=subject,
            old_value=old,
            new_value=new,
            actor_kind=actor.kind,
            actor=actor.name,
            sync_run_id=actor.sync_run_id,
        )
    )
    asset.changed_at = utcnow()


# Any fixed number, other than the one in app/db.py.
_WRITE_LOCK = 4_917_236_052


def hold_syncs(db: Session) -> None:
    """Until the transaction ends, no sync writes and nothing else is joined: either could
    otherwise write to an asset that the other just joined to another one."""
    db.execute(text("SELECT pg_advisory_xact_lock(:key)"), {"key": _WRITE_LOCK})


def of_kind(kind: str) -> ColumnElement[bool]:
    """For a query of assets. A computer account that is one with its machine counts as
    both."""
    if kind != MACHINE_ACCOUNT:
        return Asset.kind == kind
    account = select(SourceRecord.id).where(
        SourceRecord.asset_id == Asset.id,
        SourceRecord.gone_at.is_(None),
        SourceRecord.raw["kind"].astext == MACHINE_ACCOUNT,
    )
    return or_(Asset.kind == kind, account.exists())


def names_people() -> ColumnElement[bool]:
    """For a query of the history: the entries of something else that name a person."""
    parts = (Change.subject.startswith(f"{LISTED_PARTS[kind]} ") for kind in PRIVATE_PARTS)
    return or_(Change.subject.in_(PRIVATE_SUBJECTS), *parts)


def without_people() -> ColumnElement[bool]:
    """For a query of the history: only what anyone who is signed in may see."""
    private = select(Asset.id).where(Asset.kind.in_(PRIVATE_KINDS))
    return or_(Change.source_id.is_not(None), Change.asset_id.not_in(private)) & ~names_people()


def accounts_of(db: Session, asset_ids: Iterable[int] | Select) -> dict[int, dict[str, str]]:
    """What a directory says about the account of each machine among these assets."""
    rows = db.scalars(
        select(SourceRecord)
        .join(Asset, Asset.id == SourceRecord.asset_id)
        .where(
            SourceRecord.asset_id.in_(asset_ids),
            Asset.kind != MACHINE_ACCOUNT,
            SourceRecord.gone_at.is_(None),
            SourceRecord.raw["kind"].astext == MACHINE_ACCOUNT,
        )
    )
    return {row.asset_id: dict(row.raw["facts"]) for row in rows}


# What a list can show.
STATUSES = {"active": "In service", "retired": "Retired", "all": "All"}


def contains(words: str, within: Any = Asset.search_text) -> ColumnElement[bool]:
    """For a query of assets: those with ``words`` anywhere, its own % and _ taken
    literally. ``within`` is in small letters."""
    for special in ("\\", "%", "_"):
        words = words.replace(special, "\\" + special)
    pattern = f"%{words.replace(chr(0), '').strip().lower()}%"
    return within.like(pattern, escape="\\")


def listed(kind: str = "", status: str = "all", q: str = "", *, people: bool) -> Select:
    """The assets of a list, by name. ``people``: with what only editors and admins see."""
    query = select(Asset).order_by(func.lower(Asset.name), Asset.id)
    query = query.where(Asset.status != "joined")
    if not people:
        query = query.where(Asset.kind.not_in(PRIVATE_KINDS))
    if kind:
        query = query.where(of_kind(kind))
    if status != "all":
        query = query.where(Asset.status == status)
    if q.strip():
        query = query.where(contains(q))
    return query


def by_source(db: Session, assets: Iterable[Asset]) -> list[tuple[Source | None, list[Asset]]]:
    """The assets apart for each source that reports them, by the name of the source. Last,
    under None, those that no source reports. What two sources report is under both, unless
    one of them was removed."""
    assets = list(assets)
    told: dict[int, dict[int, SourceRecord]] = defaultdict(dict)
    for record in db.scalars(
        select(SourceRecord)
        .where(SourceRecord.asset_id.in_([one.id for one in assets]))
        .options(joinedload(SourceRecord.source), defer(SourceRecord.raw))
        .order_by(
            SourceRecord.gone_at.is_(None), SourceRecord.missing_since.is_(None), SourceRecord.id
        )
    ):
        told[record.asset_id][record.source_id] = record
    found: dict[int, tuple[Source | None, list[Asset]]] = {}
    alone = []
    for one in assets:
        records = told[one.id].values()
        # A source that no longer lists it counts only when no other source does, and one that
        # was removed only when no other source is left.
        records = [record for record in records if seen(record)] or records
        records = [record for record in records if not record.source.removed_at] or records
        for record in records:
            found.setdefault(record.source_id, (record.source, []))[1].append(one)
        if not records:
            alone.append(one)
    groups = sorted(found.values(), key=lambda group: (group[0].name.lower(), group[0].id))
    return [*groups, (None, alone)] if alone else groups


# The kinds of change that a list can be limited to. Each change is of one kind.
CHANGE_KINDS = {
    "life": "Added, retired, restored or joined",
    "details": "Details",
    "hardware": "Hardware",
    "links": "Links",
    "software": "Software",
    "restarts": "Restarts and new versions of the system",
    "power": "Switched on or off",
    "snapshot": "Snapshots",
    "source": "Templates and backup jobs",
    "service": "Services",
    "job": "Scheduled jobs",
    "mount": "Disks at startup",
    "network": "Network settings",
    "security": "SSH, firewall and sudo settings",
    "account": "Local accounts",
    "directory": "Group policies, DNS records and trusts",
}
# Which kinds of part each of these is about.
_CHANGED_PARTS = {
    "hardware": tuple(COMPONENT_KINDS),
    "security": ("ssh", "firewall", "sudo"),
    "directory": ("setting", "record", "trust"),
} | {kind: (kind,) for kind in ("service", "job", "mount", "network", "account", "snapshot")}
# What a reading tells of the system itself, in Observed.noted.
_SYSTEM = ("Kernel", "Version")
# And of whether it is on. Proxmox only tells whether a node answers the others.
NODE = "Cluster status"
_POWER = (happened.POWER, NODE)


def change_kinds(*, people: bool) -> dict[str, str]:
    """Those that someone can choose. ``people``: with what only editors and admins see."""
    hidden = {
        key
        for key, parts in _CHANGED_PARTS.items()
        if not people and set(parts) <= {*PRIVATE_PARTS}
    }
    return {key: words for key, words in CHANGE_KINDS.items() if key not in hidden}


def _about_parts(kinds: Iterable[str]) -> ColumnElement[bool]:
    """For a query of the history: what is about a part of one of these kinds."""
    words = COMPONENT_KINDS | LISTED_PARTS
    found = or_(*(Change.subject.startswith(f"{words[kind]} ") for kind in kinds))
    # "Disk at startup" is not about a "Disk".
    longer = [
        other
        for kind in kinds
        for key, other in words.items()
        if key not in kinds and other.startswith(f"{words[kind]} ")
    ]
    return and_(found, *(~Change.subject.startswith(f"{other} ") for other in longer))


def _of_change_kind(kind: str) -> ColumnElement[bool]:
    """For a query of the history: only this one of CHANGE_KINDS."""
    links = Change.action.in_(("link added", "link removed"))
    if kind == "links":
        return links
    if kind == "software":
        return Change.action == "software"
    if kind == "life":
        return Change.action.in_(("created", "retired", "restored", "joined", "separated"))
    if kind == "source":
        return Change.source_id.is_not(None)
    if kind == "power":
        return and_(Change.action == "changed", Change.subject.in_(_POWER))
    system = and_(Change.action == "changed", Change.subject.in_(_SYSTEM))
    if kind == "restarts":
        return or_(Change.action == "restarted", system)
    if kind == "details":
        parts = _about_parts(COMPONENT_KINDS | LISTED_PARTS)
        others = Change.subject.not_in((*_SYSTEM, *_POWER))
        return and_(Change.action == "changed", Change.source_id.is_(None), others, ~parts)
    of_part = Change.action.in_(("changed", "part added", "part removed"))
    return and_(of_part, _about_parts(_CHANGED_PARTS[kind]))


def with_joined(chosen: Select) -> Select:
    """The numbers of these assets and of all that were joined to them, whose history is now
    theirs too. ``chosen`` gives numbers."""
    family = chosen.cte("family", recursive=True)
    family = family.union(select(Asset.id).join(family, Asset.joined_to_id == family.c.id))
    return select(family.c.id)


def _of_name(name: str, *, people: bool) -> ColumnElement[bool]:
    """For a query of the history: what is about the assets and sources with this name, or about
    those with it in their name when none is called just that."""
    shown = listed(people=people).with_only_columns(Asset.id).order_by(None)
    called = name.replace(chr(0), "").strip().lower()
    exact = [
        shown.where(func.lower(Asset.name) == called).correlate(None),
        select(Source.id).where(func.lower(Source.name) == called).correlate(None),
    ]
    alone = and_(*(~query.exists() for query in exact))
    assets, of_sources = (
        query.where(or_(table.id.in_(same), and_(alone, contains(name, func.lower(table.name)))))
        for query, table, same in zip(
            (shown, select(Source.id)), (Asset, Source), exact, strict=True
        )
    )
    return or_(Change.asset_id.in_(with_joined(assets)), Change.source_id.in_(of_sources))


def changed_names(db: Session, *, people: bool, most: int = 500) -> list[str]:
    """What a person can choose from: the names of the assets that changed last, and of the
    sources with a history of their own."""
    query = listed(people=people).order_by(None).order_by(Asset.changed_at.desc()).limit(most)
    found = set(db.scalars(query.with_only_columns(Asset.name)))
    found |= set(
        db.scalars(select(Source.name).where(exists().where(Change.source_id == Source.id)))
    )
    return sorted(found, key=str.casefold)


def history(
    since: str = "",
    until: str = "",
    who: str = "",
    *,
    since_time: str = "",
    until_time: str = "",
    asset: str = "",
    kind: str = "",
    people: bool,
    zone: ZoneInfo,
) -> Select:
    """The history, newest first, or FieldError. Without a time, both days count in full, and
    with one its whole minute. ``asset`` is a name, also of a source, and ``kind`` one of
    CHANGE_KINDS."""

    def moment(day: str, time: str, label: str, without: dt.time) -> dt.datetime | None:
        """The start of that minute."""
        at = parse_time(time, f"The time of {label}") if time.strip() else without
        if day.strip():
            return dt.datetime.combine(parse_date(day, label), at, zone)
        if time.strip():
            raise FieldError(f"{label} has a time but no date.")
        return None

    query = select(Change).order_by(Change.id.desc())
    if not people:
        query = query.where(without_people())
    if first := moment(since, since_time, "From", dt.time()):
        query = query.where(Change.at >= first)
    last = moment(until, until_time, "To", dt.time(23, 59))
    if last and last.date() < dt.date.max:
        # When the clock goes back, an hour is there twice: up to the second time.
        end = (last + dt.timedelta(minutes=1)).replace(fold=1 if until_time.strip() else 0)
        query = query.where(Change.at < end)
    if who:
        query = query.where(Change.actor == who)
    if asset.strip():
        query = query.where(_of_name(asset, people=people))
    if kind in CHANGE_KINDS:
        query = query.where(_of_change_kind(kind))
    return query


def lock(db: Session, asset_id: int) -> Asset | None:
    """Load an asset for changing; a second change to it waits for the first."""
    return db.get(Asset, asset_id, with_for_update=True, populate_existing=True)


# ---- values ----


def _order(value: AssetValue) -> tuple[int, int, int]:
    """A person's own value first, then the sources from the best rank down."""
    if value.source is None:
        return (0, 0, 0)
    return (1, value.source.rank, value.source.id)


def resolve(values: Iterable[AssetValue]) -> dict[str, str]:
    """The value to show per field: a person's own, else the best-ranked source's."""
    shown: dict[str, str] = {}
    for value in sorted(values, key=_order):
        shown.setdefault(value.field, value.value)
    return shown


def _refresh(asset: Asset) -> None:
    asset.shown = resolve(asset.values)
    asset.name = asset.shown["name"]
    asset.search_text = "\n".join(asset.shown.values()).lower()


def _cleaned(kind: str, given: Mapping[str, str]) -> dict[str, str]:
    problems: list[str] = []
    result: dict[str, str] = {}
    for field in KINDS[kind].fields:
        if field.key not in given:
            continue
        try:
            result[field.key] = clean(field, given[field.key])
        except FieldError as exc:
            problems.append(str(exc))
    if problems:
        raise AssetError(" ".join(problems))
    return result


def create(
    db: Session,
    kind: str,
    given: Mapping[str, str],
    actor: Actor,
    *,
    installed_on: str,
    today: dt.date,
) -> Asset:
    """A hand-made asset. Without an install date, today is taken and marked as assumed."""
    if kind not in KINDS or not KINDS[kind].by_hand:
        raise AssetError("Choose a kind from the list.")
    values = {key: value for key, value in _cleaned(kind, given).items() if value}
    if "name" not in values:
        raise AssetError("A name is needed.")
    installed = _past_date(installed_on, "Installed", today) if installed_on.strip() else None
    asset = Asset(kind=kind, name=values["name"], shown={}, search_text="")
    asset.values = [AssetValue(field=key, value=value) for key, value in values.items()]
    asset.periods = [
        LifecyclePeriod(installed_on=installed or today, installed_assumed=installed is None)
    ]
    _refresh(asset)
    db.add(asset)
    db.flush()
    _record(db, asset, actor, "created", new=asset.name)
    return asset


def edit(
    db: Session, asset: Asset, given: Mapping[str, str], actor: Actor, *, revision: str
) -> bool:
    """Apply a person's edit form. True if anything changed.

    Only fields that differ from what was shown become the person's own values, so
    saving a form does not freeze what a sync filled in. Emptying a field removes
    the person's value; a source's value then shows again.
    """
    if revision != str(asset.revision):
        raise EditConflict(
            "This was changed while you had it open. The new version is shown now; "
            "make your change again."
        )
    before = dict(asset.shown)
    own = {value.field: value for value in asset.values if value.source_id is None}
    for key, value in _cleaned(asset.kind, given).items():
        if value == before.get(key, ""):
            continue
        if value and key in own:
            own[key].value = value
        elif value:
            asset.values.append(AssetValue(field=key, value=value))
        elif key in own:
            asset.values.remove(own[key])
    if "name" not in resolve(asset.values):
        raise AssetError("A name is needed.")
    if asset.kind == RACK:
        _still_fits(db, asset)
    return _settle(db, asset, before, actor)


def _settle(db: Session, asset: Asset, before: Mapping[str, str], actor: Actor) -> bool:
    """Work out what is shown now, and record how it differs from ``before``."""
    after = resolve(asset.values)
    if after == before:
        return False
    _refresh(asset)
    asset.revision += 1
    for field in KINDS[asset.kind].fields:
        old, new = before.get(field.key, ""), after.get(field.key, "")
        told = field.told_by and before.get(field.told_by, "") != after.get(field.told_by, "")
        if old != new and not told and not (field.quiet and actor.kind == "source"):
            _record(db, asset, actor, "changed", field.label, old, new)
    return True


def drop_own(db: Session, asset: Asset, key: str, actor: Actor) -> None:
    """Remove a person's value where a source has one too, which then shows again."""
    values = [value for value in asset.values if value.field == key]
    own = next((value for value in values if value.source_id is None), None)
    if own is None or len(values) < 2:
        raise AssetError("There is no other value to show for that.")
    before = dict(asset.shown)
    asset.values.remove(own)
    _settle(db, asset, before, actor)


@dataclass(frozen=True)
class Origin:
    """Where a shown value came from, and what the best source says if a person's
    own value hides something else."""

    source: Source | None
    differs: AssetValue | None


def origins(asset: Asset) -> dict[str, Origin]:
    """Per field, for an asset at least one source describes."""
    result: dict[str, Origin] = {}
    for value in sorted(asset.values, key=_order):
        first = result.get(value.field)
        if first is None:
            result[value.field] = Origin(value.source, None)
        elif first.source is None and first.differs is None:
            if value.value != asset.shown[value.field]:
                result[value.field] = Origin(None, value)
    return result


# ---- dates ----


def _past_date(raw: str, label: str, today: dt.date) -> dt.date:
    try:
        value = parse_date(raw, label)
    except FieldError as exc:
        raise AssetError(str(exc)) from exc
    if value > today:
        raise AssetError(f"{label} cannot be in the future.")
    return value


def retire(db: Session, asset: Asset, actor: Actor, *, removed_on: str, today: dt.date) -> None:
    """Mark an asset as removed. It stays, with its history."""
    if asset.status == "retired":
        raise AssetError("This is already retired.")
    removed = _past_date(removed_on, "Removed", today)
    period = asset.periods[-1]
    if removed < period.installed_on:
        raise AssetError(
            f"Removed cannot be before the installed date, {period.installed_on.isoformat()}."
        )
    _take_out(db, asset, actor)
    period.removed_on = removed
    asset.status = "retired"
    asset.revision += 1
    _record(db, asset, actor, "retired", new=removed.isoformat())


def restore(db: Session, asset: Asset, actor: Actor, *, installed_on: str, today: dt.date) -> None:
    """Put a retired asset back in service, as a new period beside the old one."""
    if asset.status != "retired":
        raise AssetError("This is not retired.")
    installed = _past_date(installed_on, "Installed", today)
    last = asset.periods[-1].removed_on
    if last and installed < last:
        raise AssetError(f"Installed cannot be before it was removed, {last.isoformat()}.")
    asset.periods.append(LifecyclePeriod(installed_on=installed, installed_assumed=False))
    asset.status = "active"
    asset.revision += 1
    _record(db, asset, actor, "restored", new=installed.isoformat())


def correct_dates(
    db: Session,
    asset: Asset,
    period_id: int,
    actor: Actor,
    *,
    installed_on: str,
    removed_on: str,
    today: dt.date,
) -> None:
    """Correct one period. Ending or reopening it is done by retiring and restoring."""
    place = next((i for i, item in enumerate(asset.periods) if item.id == period_id), None)
    if place is None:
        raise AssetError("Those dates do not belong to this asset.")
    period = asset.periods[place]
    installed = _past_date(installed_on, "Installed", today)
    removed = _past_date(removed_on, "Removed", today) if period.removed_on else None
    if removed and removed < installed:
        raise AssetError("Removed cannot be before installed.")
    if place > 0 and installed < asset.periods[place - 1].removed_on:
        raise AssetError("Installed cannot be before the previous removal.")
    if removed and place + 1 < len(asset.periods):
        if removed > asset.periods[place + 1].installed_on:
            raise AssetError("Removed cannot be after it was put back.")
    if installed != period.installed_on or period.installed_assumed:
        old = period.installed_on.isoformat() + (" (assumed)" if period.installed_assumed else "")
        _record(db, asset, actor, "changed", "Installed", old, installed.isoformat())
        period.installed_on, period.installed_assumed = installed, False
    if removed != period.removed_on:
        old = period.removed_on.isoformat()
        _record(db, asset, actor, "changed", "Removed", old, removed.isoformat())
        period.removed_on = removed
    asset.revision += 1


# ---- parts ----

_PART_FIELDS = {"name": "Name", "model": "Model", "serial_number": "Serial number"}
_PART_FIELDS["details"] = "Details"


def component_words(part: Component) -> str:
    return f"{(COMPONENT_KINDS | LISTED_PARTS).get(part.kind, part.kind)} {part.name}"


def _part_values(given: Mapping[str, str]) -> dict[str, str]:
    values = {key: given.get(key, "").strip() for key in _PART_FIELDS}
    for key, value in values.items():
        if len(value) > MAX_TEXT:
            raise AssetError(f"{_PART_FIELDS[key]} is longer than {MAX_TEXT} characters.")
    if not values["name"]:
        raise AssetError("A part needs a name.")
    return values


def add_component(
    db: Session, asset: Asset, given: Mapping[str, str], actor: Actor, *, today: dt.date
) -> Component:
    if asset.kind not in WITH_PARTS:
        raise AssetError("Only a physical device or a virtual machine has parts.")
    if given.get("kind") not in COMPONENT_KINDS:
        raise AssetError("Choose the kind of part from the list.")
    raw_date = given.get("added_on", "")
    added = _past_date(raw_date, "Added", today) if raw_date.strip() else None
    part = Component(
        kind=given["kind"],
        added_on=added or today,
        added_assumed=added is None,
        **_part_values(given),
    )
    asset.components.append(part)
    db.flush()
    about = ", ".join(value for value in (part.model, part.serial_number, part.details) if value)
    _record(db, asset, actor, "part added", component_words(part), new=about)
    return part


def edit_component(
    db: Session, part: Component, given: Mapping[str, str], actor: Actor, *, today: dt.date
) -> None:
    """Correct what is recorded about a part. A swapped part is a removal and an addition.
    Of a part that a sync keeps up to date, only the dates: the next one would undo the rest."""
    if not part.synced:
        values = _part_values(given)
    else:
        values = {key: getattr(part, key) for key in _PART_FIELDS}
    added = _past_date(given.get("added_on", ""), "Added", today)
    removed = None
    if part.removed_on:
        removed = _past_date(given.get("removed_on", ""), "Removed", today)
        if removed < added:
            raise AssetError("Removed cannot be before added.")
    words = component_words(part)
    for key, value in values.items():
        old = getattr(part, key)
        if old != value:
            subject = f"{words}: {_PART_FIELDS[key].lower()}"
            _record(db, part.asset, actor, "changed", subject, old, value)
            setattr(part, key, value)
    if added != part.added_on:
        old = part.added_on.isoformat() + (" (assumed)" if part.added_assumed else "")
        _record(db, part.asset, actor, "changed", f"{words}: added", old, added.isoformat())
        part.added_on, part.added_assumed = added, False
    if removed != part.removed_on:
        old = part.removed_on.isoformat()
        _record(db, part.asset, actor, "changed", f"{words}: removed", old, removed.isoformat())
        part.removed_on = removed


def remove_component(
    db: Session, part: Component, actor: Actor, *, removed_on: str, today: dt.date
) -> None:
    if part.synced:
        raise AssetError("A sync found this part, so only a sync removes it.")
    if part.removed_on:
        raise AssetError("This part is already marked as removed.")
    removed = _past_date(removed_on, "Removed", today)
    if removed < part.added_on:
        raise AssetError(f"Removed cannot be before it was added, {part.added_on.isoformat()}.")
    part.removed_on = removed
    _record(db, part.asset, actor, "part removed", component_words(part), new=removed.isoformat())


# ---- racks ----


def rack_height(rack: Asset) -> int:
    # An older version allowed any number.
    return min(int(resolve(rack.values).get("height") or USUAL_UNITS), MOST_UNITS)


def place_of(db: Session, asset: Asset) -> RackPlace | None:
    return db.get(RackPlace, asset.id, populate_existing=True)


def from_the_top(item: RackPlace | RackPanel) -> tuple[int, bool]:
    return -item.unit, item.side == "back"


def places_in(db: Session, rack_ids: Iterable[int]) -> dict[int, list[RackPlace]]:
    """The devices in each of these racks, from the top down."""
    found: dict[int, list[RackPlace]] = {rack_id: [] for rack_id in rack_ids}
    query = (
        select(RackPlace)
        .where(RackPlace.rack_id.in_(found))
        .options(joinedload(RackPlace.asset))
        .order_by(RackPlace.asset_id)
    )
    for place in db.scalars(query.execution_options(populate_existing=True)):
        found[place.rack_id].append(place)
    for places in found.values():
        places.sort(key=from_the_top)
    return found


def contents_of(db: Session, rack_ids: Iterable[int]) -> dict[int, list[RackPlace | RackPanel]]:
    """The devices and panels in each of these racks, from the top down."""
    found: dict[int, list[RackPlace | RackPanel]] = {**places_in(db, rack_ids)}
    query = select(RackPanel).where(RackPanel.rack_id.in_(found)).order_by(RackPanel.id)
    for panel in db.scalars(query.execution_options(populate_existing=True)):
        found[panel.rack_id].append(panel)
    for items in found.values():
        items.sort(key=from_the_top)
    return found


@dataclass(frozen=True)
class Unit:
    """One unit of a rack as it is drawn from one side. What is in it is drawn from its
    highest unit down."""

    number: int
    place: RackPlace | None = None
    panel: RackPanel | None = None
    # Whether what is in it starts here.
    starts: bool = False

    @property
    def item(self) -> RackPlace | RackPanel | None:
        return self.place or self.panel


def draw(rack: Asset, items: Iterable[RackPlace | RackPanel], side: str) -> list[Unit]:
    """One side of a rack, from the top down."""
    seen: dict[int, RackPlace | RackPanel] = {}
    for item in items:
        if item.on(side):
            seen |= dict.fromkeys(range(item.unit, item.top + 1), item)
    drawn = []
    for unit in range(rack_height(rack), 0, -1):
        item = seen.get(unit)
        if item is None:
            drawn.append(Unit(unit))
        else:
            what = "panel" if isinstance(item, RackPanel) else "place"
            drawn.append(Unit(unit, starts=item.top == unit, **{what: item}))
    return drawn


def _still_fits(db: Session, rack: Asset) -> None:
    height = rack_height(rack)
    for item in contents_of(db, [rack.id])[rack.id]:
        if item.top > height:
            raise AssetError(
                f"{item.called} is in {item.units}, so the rack cannot be {height} high."
            )


def _why_not(
    db: Session,
    rack: Asset,
    unit: int,
    height: int,
    side: str,
    but: RackPlace | RackPanel | None = None,
) -> str:
    """Why nothing can be in these units, or nothing. ``but`` is what is to be moved there."""
    top, most = unit + height - 1, rack_height(rack)
    if top > most:
        return f"{rack.name} has {most} units, and this would need unit {top}."
    for item in contents_of(db, [rack.id])[rack.id]:
        if item is not but and item.on(side) and item.unit <= top and unit <= item.top:
            return f"{item.called} is in {item.units} of {rack.name} already."
    return ""


def _put_in(
    db: Session, asset: Asset, rack: Asset, unit: int, height: int, side: str, actor: Actor
) -> RackPlace:
    """Write down a place that is known to be free."""
    before = place_of(db, asset)
    place = RackPlace(asset_id=asset.id, rack_id=rack.id, unit=unit, height=height, side=side)
    if before is not None:
        old = f"{before.rack.name}, {before.units}"
        _record(db, before.rack, actor, "changed", before.units.capitalize(), asset.name)
        db.delete(before)
        db.flush()
    else:
        old = ""
    db.add(place)
    db.flush()
    _record(db, asset, actor, "changed", "Rack", old, f"{rack.name}, {place.units}")
    _record(db, rack, actor, "changed", place.units.capitalize(), "", asset.name)
    return place


def _take_out(db: Session, asset: Asset, actor: Actor) -> RackPlace | None:
    place = place_of(db, asset)
    if place is None:
        return None
    _record(db, asset, actor, "changed", "Rack", f"{place.rack.name}, {place.units}")
    _record(db, place.rack, actor, "changed", place.units.capitalize(), asset.name)
    db.delete(place)
    db.flush()
    return place


def _units_from(given: Mapping[str, str]) -> tuple[int, int]:
    """The lowest unit and the height that a form says."""
    try:
        unit = parse_units(given.get("unit", ""), "Lowest unit")
        return unit, parse_units(given.get("height", ""), "Height in units")
    except FieldError as exc:
        raise AssetError(str(exc)) from exc


def place(db: Session, asset: Asset, rack: Asset, given: Mapping[str, str], actor: Actor) -> None:
    """Put a device in a rack, or move it. The caller has locked both."""
    if asset.kind != RACKED or rack.kind != RACK:
        raise AssetError("Only a physical device has a place in a rack.")
    if "retired" in (asset.status, rack.status):
        raise AssetError("One of these is retired. Put it back in service first.")
    unit, height = _units_from(given)
    side = given.get("side", "front")
    if side not in SIDES:
        raise AssetError("Choose the side of the rack from the list.")
    now = place_of(db, asset)
    if now and (now.rack_id, now.unit, now.height, now.side) == (rack.id, unit, height, side):
        return
    why = _why_not(db, rack, unit, height, side, now)
    if why:
        raise AssetError(why)
    _put_in(db, asset, rack, unit, height, side, actor)


def take_out(db: Session, asset: Asset, actor: Actor) -> None:
    if _take_out(db, asset, actor) is None:
        raise AssetError("This is not in a rack.")


def set_panel(
    db: Session, rack: Asset, panel: RackPanel | None, given: Mapping[str, str], actor: Actor
) -> None:
    """Put a panel in a rack, or change one that is there. The caller has locked the rack."""
    if rack.kind != RACK:
        raise AssetError("Only a rack has panels.")
    if rack.status == "retired":
        raise AssetError("This rack is retired. Put it back in service first.")
    kind, side = given.get("kind", ""), given.get("side", "")
    if kind not in PANELS:
        raise AssetError("Choose the kind of panel from the list.")
    if side not in FACES:
        raise AssetError("Choose the front or the back.")
    unit, height = _units_from(given)
    try:
        # What was typed before another kind was chosen does not count.
        ports = (
            parse_units(given.get("ports", ""), "Ports", MOST_PORTS) if kind == "patch" else None
        )
    except FieldError as exc:
        raise AssetError(str(exc)) from exc
    why = _why_not(db, rack, unit, height, side, panel)
    if why:
        raise AssetError(why)
    was = (panel.units.capitalize(), panel.words) if panel else None
    if panel is None:
        panel = RackPanel(rack_id=rack.id)
        db.add(panel)
    panel.kind, panel.ports = kind, ports
    panel.unit, panel.height, panel.side = unit, height, side
    db.flush()
    now = (panel.units.capitalize(), panel.words)
    if was == now:
        return
    if was and was[0] == now[0]:
        _record(db, rack, actor, "changed", now[0], was[1], now[1])
        return
    if was:
        _record(db, rack, actor, "changed", was[0], was[1])
    _record(db, rack, actor, "changed", now[0], "", now[1])


def remove_panel(db: Session, rack: Asset, panel: RackPanel, actor: Actor) -> None:
    _record(db, rack, actor, "changed", panel.units.capitalize(), panel.words)
    db.delete(panel)
    db.flush()


def _move_panel(db: Session, panel: RackPanel, old: Asset, new: Asset, actor: Actor) -> None:
    _record(db, old, actor, "changed", panel.units.capitalize(), panel.words)
    panel.rack_id = new.id
    db.flush()
    _record(db, new, actor, "changed", panel.units.capitalize(), "", panel.words)


def _panels_in(db: Session, rack: Asset) -> list[RackPanel]:
    return [item for item in contents_of(db, [rack.id])[rack.id] if isinstance(item, RackPanel)]


def _join_places(db: Session, kept: Asset, absorbed: Asset, actor: Actor) -> dict:
    """Two that are one thing have one place, and the contents of two racks are in one.
    Returns what ``_separate_places`` needs."""
    moved: dict = {"place": None, "racked": [], "panels": []}
    was = _take_out(db, absorbed, actor)
    if was is not None:
        # The place is its own again when they are taken apart.
        moved["place"] = [was.rack_id, was.unit, was.height, was.side]
        if place_of(db, kept) is None:
            _put_in(db, kept, was.rack, was.unit, was.height, was.side, actor)
    if kept.kind == RACK:
        for item in places_in(db, [absorbed.id])[absorbed.id]:
            asset, unit, height, side = item.asset, item.unit, item.height, item.side
            if _why_not(db, kept, unit, height, side):
                _take_out(db, asset, actor)
            else:
                _put_in(db, asset, kept, unit, height, side, actor)
                moved["racked"].append(asset.id)
        for panel in _panels_in(db, absorbed):
            # One without room stays behind, and is there again when they are taken apart:
            # it is nowhere else, unlike a device.
            if not _why_not(db, kept, panel.unit, panel.height, panel.side):
                _move_panel(db, panel, absorbed, kept, actor)
                moved["panels"].append(panel.id)
    return moved


def _separate_places(
    db: Session, root: Asset, absorbed: Asset, moved: Mapping, actor: Actor
) -> None:
    if moved.get("place"):
        # Written down by an older version, it has no side.
        rack_id, unit, height, side = [*moved["place"], "front"][:4]
        now = place_of(db, root)
        if now and (now.rack_id, now.unit, now.height, now.side) == (rack_id, unit, height, side):
            _take_out(db, root, actor)
        rack = final(db, db.get_one(Asset, rack_id))
        if rack.status == "active" and not _why_not(db, rack, unit, height, side):
            _put_in(db, absorbed, rack, unit, height, side, actor)
    for item in places_in(db, [root.id])[root.id]:
        asset, unit, height, side = item.asset, item.unit, item.height, item.side
        if asset.id in moved.get("racked", ()):
            if not _why_not(db, absorbed, unit, height, side):
                _put_in(db, asset, absorbed, unit, height, side, actor)
    for panel in _panels_in(db, root):
        if panel.id in moved.get("panels", ()):
            if not _why_not(db, absorbed, panel.unit, panel.height, panel.side):
                _move_panel(db, panel, root, absorbed, actor)


# ---- links ----


def links_of(db: Session, asset: Asset) -> list[tuple[Relationship, str, Asset]]:
    """(link, words read from this asset, the other asset), sorted for display."""
    rows = db.scalars(
        select(Relationship).where(
            or_(Relationship.from_id == asset.id, Relationship.to_id == asset.id)
        )
    )
    return sorted_links(asset, rows)


def sorted_links(
    asset: Asset, rows: Iterable[Relationship]
) -> list[tuple[Relationship, str, Asset]]:
    """As links_of, for links of the asset that are loaded already."""
    found = []
    seen = set()
    # Once each, though two switches both report the cable between them. One that a
    # person made comes first: that one can be removed. Then those that are kept up to date.
    for row in sorted(rows, key=lambda row: (row.source_id is not None, not row.synced, row.id)):
        forward = row.from_id == asset.id
        words = LINK_KINDS[row.kind][0 if forward else 1]
        other = row.to_asset if forward else row.from_asset
        if other.status == "joined" or (words, other.id) in seen:
            continue
        seen.add((words, other.id))
        found.append((row, words, other))
    return sorted(found, key=lambda item: (item[1], item[2].name.lower(), item[0].id))


def add_link(db: Session, asset: Asset, other: Asset, kind: str, actor: Actor) -> None:
    if kind not in HAND_LINKS:
        raise AssetError("Choose the kind of link from the list.")
    if other.id == asset.id:
        raise AssetError("An asset cannot be linked to itself.")
    forward, backward = LINK_KINDS[kind]
    for row, _, linked in links_of(db, asset):
        if row.kind == kind and row.source_id is None and linked.id == other.id:
            raise AssetError(f"This is already linked to {other.name} in that way.")
    db.add(Relationship(from_id=asset.id, to_id=other.id, kind=kind))
    _record(db, asset, actor, "link added", forward, new=other.name)
    _record(db, other, actor, "link added", backward, new=asset.name)


def remove_link(db: Session, link: Relationship, actor: Actor) -> None:
    if link.synced:
        raise AssetError("A sync found this link, so only a sync removes it.")
    forward, backward = LINK_KINDS[link.kind]
    _record(db, link.from_asset, actor, "link removed", forward, old=link.to_asset.name)
    _record(db, link.to_asset, actor, "link removed", backward, old=link.from_asset.name)
    db.delete(link)


# ---- what a sync reports (called by app/sync.py) ----


def reported(kind: str, given: Mapping[str, str]) -> dict[str, str]:
    """A source's values in the form they are stored in. What does not fit a field is
    left out: nobody is there to correct it, and it must not stop the sync."""
    result: dict[str, str] = {}
    for field in KINDS[kind].fields:
        raw = given.get(field.key, "")
        if field.type in ("addresses", "macs"):
            good: list[str] = []
            for piece in raw.split(","):
                try:
                    one = clean(field, piece)
                except FieldError:
                    continue
                if one and one not in good and len(", ".join([*good, one])) <= MAX_TEXT:
                    good.append(one)
            value = ", ".join(good)
        else:
            try:
                value = clean(field, raw.strip()[: MAX_LONG if field.type == "long" else MAX_TEXT])
            except FieldError:
                continue
        if value:
            result[field.key] = value
    return result


def sync_create(
    db: Session,
    kind: str,
    source: Source,
    values: Mapping[str, str],
    actor: Actor,
    *,
    installed: dt.date | None,
    today: dt.date,
) -> Asset:
    """An asset a sync found. Without a date from the source, the day it was first seen
    is taken and marked as assumed."""
    asset = Asset(kind=kind, name=values["name"], shown={}, search_text="")
    asset.values = [AssetValue(field=k, value=v, source=source) for k, v in values.items()]
    known = installed is not None and installed <= today
    asset.periods = [
        LifecyclePeriod(installed_on=installed if known else today, installed_assumed=not known)
    ]
    asset.components = []
    _refresh(asset)
    db.add(asset)
    db.flush()
    _record(db, asset, actor, "created", new=asset.name)
    return asset


def sync_values(
    db: Session,
    asset: Asset,
    source: Source,
    values: Mapping[str, str],
    actor: Actor,
    *,
    keep: Iterable[str] = (),
) -> bool:
    """Replace what this source says. Fields in ``keep`` it could not tell this time."""
    before = dict(asset.shown)
    mine = {value.field: value for value in asset.values if value.source_id == source.id}
    for key, value in values.items():
        if key in mine:
            mine[key].value = value
        else:
            asset.values.append(AssetValue(field=key, value=value, source=source))
    for key, row in mine.items():
        # The name goes last: an asset is never left without one.
        if key not in values and key not in keep and key != "name":
            asset.values.remove(row)
            # What a removed source said of it is older still, and must not show again.
            for old in [v for v in asset.values if v.field == key and v.source]:
                if old.source.removed_at:
                    asset.values.remove(old)
    return _settle(db, asset, before, actor)


def _part_label(kind: str, field: str) -> str:
    """What a detail of a part is called in the history."""
    if kind in SETUP_PARTS:
        _, _, model, details = LISTED_HEADS[kind]
        return {"model": model, "details": details}.get(field, _PART_FIELDS[field]).lower()
    if field == "details" and kind in LISTED_PARTS:
        return "value"
    return _PART_FIELDS[field].lower()


def _part_about(part: Component | Part) -> str:
    return ", ".join(value for value in (part.model, part.serial_number, part.details) if value)


def sync_parts(
    db: Session,
    asset: Asset,
    source: Source,
    parts: Iterable[Part],
    actor: Actor,
    *,
    today: dt.date,
    keep: Iterable[str] = (),
    first: bool = False,
    listed: Iterable[str] = (),
) -> bool:
    """Bring the parts this source reports up to date. Kinds in ``keep`` it could not list
    this time, and those in ``listed`` it did before, even if there were none. For an asset's
    ``first`` sync its parts are not each written to the history."""
    given = {part.key: part for part in parts}
    ranks = _ranks(asset) | {source.id: (source.rank, source.id)}
    better = {
        row.kind
        for row in asset.components
        if row.removed_on is None and ranks.get(row.source_id, ranks[source.id]) < ranks[source.id]
    }

    listed_before = {row.kind for row in asset.components if row.source_id == source.id}
    quiet = better | (set(SETUP_PARTS) - listed_before - set(listed))

    def record(kind: str, *what: str) -> None:
        # Another source already tells the history of parts of this kind, or it starts now.
        if kind not in quiet:
            _record(db, asset, actor, *what)

    here = {
        row.external_id: row
        for row in asset.components
        if row.source_id == source.id and row.removed_on is None
    }
    gone = [row for key, row in here.items() if key not in given and row.kind not in keep]
    changed = False
    for key, part in given.items():
        row = here.get(key)
        if row is None:
            # The same thing under a new ID, as after a VM is put back to a snapshot.
            row = next(
                (
                    old
                    for old in gone
                    if (old.kind, old.name, _part_about(old))
                    == (part.kind, part.name, _part_about(part))
                ),
                None,
            ) or next(
                # Its serial number could not be read before, or no longer.
                (
                    old
                    for old in gone
                    if (old.kind, old.name) == (part.kind, part.name)
                    and not (old.serial_number and part.serial_number)
                    and (old.model == part.model or not (old.model and part.model))
                ),
                None,
            )
            if row is not None:
                gone.remove(row)
                row.external_id = key
        if row is None:
            row = Component(
                source_id=source.id,
                external_id=key,
                kind=part.kind,
                name=part.name,
                model=part.model,
                serial_number=part.serial_number,
                details=part.details,
                added_on=today,
                added_assumed=True,
            )
            asset.components.append(row)
            if not first:
                record(row.kind, "part added", component_words(row), "", _part_about(row))
            changed = True
            continue
        words = component_words(row)
        for field in _PART_FIELDS:
            old, new = getattr(row, field), getattr(part, field)
            if old != new:
                label = _part_label(row.kind, field)
                record(row.kind, "changed", f"{words}: {label}", old, new)
                setattr(row, field, new)
                changed = True
    for row in gone:
        row.removed_on = max(today, row.added_on)
        day = row.removed_on.isoformat()
        record(row.kind, "part removed", component_words(row), "", day)
        changed = True
    return changed


def sync_happened(
    db: Session, asset: Asset, actor: Actor, action: str, subject: str, old: str, new: str
) -> None:
    """Something that is only in the history, such as a restart (app/happened.py)."""
    if subject == happened.POWER and new == db.scalar(
        select(Change.new_value)
        .where(Change.asset_id == asset.id, Change.subject == subject, Change.action == action)
        .order_by(Change.id.desc())
        .limit(1)
    ):
        return  # another source that reads it too was first
    _record(db, asset, actor, action, subject, old, new)


def sync_on_source(
    db: Session,
    source: Source,
    actor: Actor,
    action: str,
    kind: str,
    subject: str,
    old: str = "",
    new: str = "",
) -> None:
    """The history of what is only on the page of its source: one of ON_SOURCE."""
    db.add(
        Change(
            source_id=source.id,
            action=action,
            subject=f"{ON_SOURCE[kind]} {subject}",
            old_value=old,
            new_value=new,
            actor_kind=actor.kind,
            actor=actor.name,
            sync_run_id=actor.sync_run_id,
        )
    )


def _ranks(asset: Asset) -> dict[int, tuple[int, int]]:
    return {v.source_id: (v.source.rank, v.source_id) for v in asset.values if v.source}


def parts_to_show(asset: Asset, *, people: bool) -> tuple[list[Component], dict[str, set[int]]]:
    """An asset's parts, those in place first, and which sources were left out per kind.
    ``people``: with what only editors and admins see.

    Two sources that both see the network ports see the same ones, so of each kind only
    the best-ranked source's are shown, with those that a person added. What a removed source
    told is only shown when no other tells of that kind.
    """
    ranks = _ranks(asset)
    worst = (2**31, 0)
    leaders: dict[str, tuple[bool, bool, tuple[int, int], int]] = {}
    parts = [part for part in asset.components if people or part.kind not in PRIVATE_PARTS]
    for part in parts:
        if part.source_id is not None:
            rank = ranks.get(part.source_id, worst)
            rank = (not part.synced, part.removed_on is not None, rank, part.source_id)
            leaders[part.kind] = min(leaders.get(part.kind, rank), rank)
    shown: list[Component] = []
    left_out: dict[str, set[int]] = {}
    for part in parts:
        if part.source_id is None or part.source_id == leaders[part.kind][-1]:
            shown.append(part)
        elif part.removed_on is None and part.synced:
            left_out.setdefault(part.kind, set()).add(part.source_id)
    return sorted(shown, key=lambda part: part.removed_on is not None), left_out


def sync_link(
    db: Session, asset: Asset, other: Asset, kind: str, source: Source, actor: Actor, *, first: bool
) -> None:
    known = first or _reported_otherwise(db, asset, other, kind, source.id)
    db.add(Relationship(from_id=asset.id, to_id=other.id, kind=kind, source_id=source.id))
    if not known:
        forward, backward = LINK_KINDS[kind]
        _record(db, asset, actor, "link added", forward, new=other.name)
        if kind not in TOLD_ONCE:
            _record(db, other, actor, "link added", backward, new=asset.name)


def _reported_otherwise(db: Session, asset: Asset, other: Asset, kind: str, source_id: int) -> bool:
    """Whether the history has this link already: from another source, or read from the
    other end, as with a cable between two switches."""
    rows = db.execute(
        select(Relationship.from_id, Relationship.source_id).where(
            tuple_(Relationship.from_id, Relationship.to_id).in_(_ends(asset, other, kind)),
            Relationship.kind == kind,
        )
    )
    return any(row != (asset.id, source_id) for row in rows)


def _ends(asset: Asset, other: Asset, kind: str) -> list[tuple[int, int]]:
    """How a link between these is stored: a cable from either end."""
    ends = [(asset.id, other.id)]
    if len(set(LINK_KINDS[kind])) == 1:
        ends.append((other.id, asset.id))
    return ends


def sync_unlink(db: Session, link: Relationship, asset: Asset, other: Asset, actor: Actor) -> None:
    # What a removed source said of it is older, so it does not count against this.
    for old in db.scalars(
        select(Relationship)
        .join(Source, Source.id == Relationship.source_id)
        .where(Source.removed_at.is_not(None), Relationship.id != link.id)
        .where(tuple_(Relationship.from_id, Relationship.to_id).in_(_ends(asset, other, link.kind)))
        .where(Relationship.kind == link.kind)
    ).all():
        db.delete(old)
    if _reported_otherwise(db, asset, other, link.kind, link.source_id):
        db.delete(link)
        return
    forward, backward = LINK_KINDS[link.kind]
    _record(db, asset, actor, "link removed", forward, old=other.name)
    if link.kind not in TOLD_ONCE:
        _record(db, other, actor, "link removed", backward, old=asset.name)
    db.delete(link)


def sync_retire(
    db: Session, asset: Asset, actor: Actor, *, removed: dt.date, today: dt.date
) -> None:
    """Retire something a source no longer has, on the day that became known. A person
    confirming it is the actor then."""
    _take_out(db, asset, actor)
    period = asset.periods[-1]
    period.removed_on = max(min(removed, today), period.installed_on)
    asset.status = "retired"
    asset.revision += 1
    _record(db, asset, actor, "retired", new=period.removed_on.isoformat())


def sync_restore(db: Session, asset: Asset, actor: Actor, *, today: dt.date) -> None:
    """Something that was gone is back: a new period, from the day it was seen again."""
    back = max(today, asset.periods[-1].removed_on or today)
    asset.periods.append(LifecyclePeriod(installed_on=back, installed_assumed=True))
    asset.status = "active"
    asset.revision += 1
    _record(db, asset, actor, "restored", new=back.isoformat())


# ---- a source that is not read any more (called by app/sources.py and app/sync.py) ----


def give_way(db: Session, source: Source, actor: Actor) -> None:
    """This source was removed and has the last rank now, so what others say goes before what
    it said. The caller holds syncs."""
    other = aliased(AssetValue)
    ids = db.scalars(
        select(AssetValue.asset_id)
        .join(other, (other.asset_id == AssetValue.asset_id) & (other.field == AssetValue.field))
        .join(Asset, Asset.id == AssetValue.asset_id)
        .where(AssetValue.source_id == source.id, other.source_id != source.id)
        .where(Asset.status != "joined")
        .distinct()
    ).all()
    for asset_id in sorted(ids):
        asset = lock(db, asset_id)
        _settle(db, asset, dict(asset.shown), actor)
    drop_old_hosts(db, actor)


def drop_old_hosts(db: Session, actor: Actor) -> None:
    """A virtual machine runs on one host. Where a source says on which, what a removed one
    said of that ends."""
    now, by = aliased(Relationship), aliased(Source)
    known = exists().where(
        now.from_id == Relationship.from_id,
        now.kind == Relationship.kind,
        now.to_id != Relationship.to_id,
        now.source_id == by.id,
        by.removed_at.is_(None),
    )
    for link in db.scalars(
        select(Relationship)
        .join(Source, Source.id == Relationship.source_id)
        .where(Source.removed_at.is_not(None), Relationship.kind == "runs_on", known)
        .order_by(Relationship.id)
    ).all():
        sync_unlink(db, link, link.from_asset, link.to_asset, actor)


def take_over(db: Session, records: Iterable[SourceRecord], old: Source, new: Source) -> None:
    """The same system is a source again, so what it recorded before is kept up to date by the
    new one. The history stays under the name of the old one. The caller holds syncs."""
    records = list(records)
    ids = {record.asset_id for record in records}
    retired = dict(
        db.execute(
            select(Change.asset_id, func.max(Change.at))
            .where(Change.asset_id.in_(ids), Change.action == "retired")
            .group_by(Change.asset_id)
        ).all()
    )
    for record in records:
        record.source_id = new.id
        when = retired.get(record.asset_id)
        if record.gone_at is None and when and when > record.last_seen_at:
            # Someone retired it after it was last seen. Now that it is there, it is back.
            record.gone_at = when
    db.flush()
    for table, owner in (
        (AssetValue, AssetValue.asset_id),
        (Component, Component.asset_id),
        (Relationship, Relationship.from_id),
    ):
        db.execute(
            update(table)
            .where(owner.in_(ids), table.source_id == old.id)
            .values(source_id=new.id)
            .execution_options(synchronize_session=False)
        )
    db.expire_all()


# ---- two assets that are one thing (decided by app/matching.py or a person) ----


def seen(record: SourceRecord) -> bool:
    """Whether its source listed it the last time everything was read."""
    return record.missing_since is None and record.gone_at is None


def family(db: Session, asset_id: int) -> list[int]:
    """The asset and all that were joined to it, whose history is now its history too."""
    found, more = [asset_id], [asset_id]
    while more:
        more = list(db.scalars(select(Asset.id).where(Asset.joined_to_id.in_(more))))
        found += more
    return found


def final(db: Session, asset: Asset) -> Asset:
    """The asset that now has everything of this one."""
    while asset.joined_to_id is not None:
        asset = db.get_one(Asset, asset.joined_to_id)
    return asset


def _records_of(db: Session, asset: Asset) -> list[SourceRecord]:
    return list(db.scalars(select(SourceRecord).where(SourceRecord.asset_id == asset.id)))


def join(
    db: Session, first: Asset, second: Asset, actor: Actor, *, reason: str, today: dt.date
) -> Asset:
    """Make two assets one, and return the one that stays. The caller holds syncs and has
    locked both. Nothing is thrown away: ``separate`` takes them apart again."""
    if first.id == second.id or "joined" in (first.status, second.status):
        raise AssetError("These are already one.")
    if first.kind != second.kind:
        return _join_account(db, first, second, actor, reason)
    records = {asset.id: _records_of(db, asset) for asset in (first, second)}
    # The one that was retired, or was there first, has the longer story.
    kept, absorbed = sorted((first, second), key=lambda a: (a.status != "retired", a.id))
    both = {r.source_id for r in records[kept.id]} & {r.source_id for r in records[absorbed.id]}
    for source_id in both:
        now = [
            asset
            for asset in (kept, absorbed)
            if any(r.source_id == source_id and seen(r) for r in records[asset.id])
        ]
        if len(now) == 2:
            name = db.get_one(Source, source_id).name
            raise AssetError(f"{name} lists both of these, so they are two things.")
        if now == [absorbed]:
            # What the source still lists has to stay the one that it describes.
            kept, absorbed = absorbed, kept
    if absorbed.status == "retired":
        if kept.status == "active" and both:
            raise AssetError("One of these is retired. Put it back in service first.")
        kept, absorbed = absorbed, kept
    if kept.status == "retired":
        if absorbed.status == "retired":
            raise AssetError("Both of these are retired. Put one back in service first.")
        sync_restore(db, kept, actor, today=today)
    moving = [r for r in records[absorbed.id] if r.source_id not in both]
    for record in records[absorbed.id]:
        if record.source_id in both:
            record.gone_at = record.gone_at or utcnow()
    return _absorb(db, kept, absorbed, moving, actor, reason)


def machine_and_account(first: Asset, second: Asset) -> tuple[Asset, Asset] | None:
    """(the machine, its account in a directory), if that is what these are."""
    for machine, account in ((first, second), (second, first)):
        if machine.kind in MACHINE_KINDS and account.kind == MACHINE_ACCOUNT:
            return machine, account
    return None


def _join_account(db: Session, first: Asset, second: Asset, actor: Actor, reason: str) -> Asset:
    """A machine and its account become one, which stays the machine."""
    pair = machine_and_account(first, second)
    if pair is None:
        raise AssetError("Only two of the same kind can be the same thing.")
    machine, account = pair
    if (machine.status, account.status) != ("active", "active"):
        raise AssetError("One of these is retired. Put it back in service first.")
    moving = _records_of(db, account)
    theirs = {record.source_id for record in moving}
    for record in _records_of(db, machine):
        if record.source_id not in theirs:
            continue
        if seen(record):
            name = db.get_one(Source, record.source_id).name
            raise AssetError(f"{name} already lists another account of {machine.name}.")
        # It had an account before. This is the one it has now.
        account_gone(db, record, machine, actor)
    return _absorb(db, machine, account, moving, actor, reason, dates=False)


def account_gone(db: Session, record: SourceRecord, machine: Asset, actor: Actor) -> None:
    """The account of a machine is no longer there, which says nothing of the machine: only
    what the directory said about it goes."""
    record.gone_at = record.gone_at or utcnow()
    before = dict(machine.shown)
    own = [value for value in machine.values if value.source_id == record.source_id]
    if any(v.field == "name" and v.source_id != record.source_id for v in machine.values):
        for value in own:
            machine.values.remove(value)
    _settle(db, machine, before, actor)
    for link in db.scalars(
        select(Relationship).where(
            Relationship.from_id == machine.id, Relationship.source_id == record.source_id
        )
    ).all():
        sync_unlink(db, link, machine, link.to_asset, actor)
    db.flush()


def _absorb(
    db: Session,
    kept: Asset,
    absorbed: Asset,
    moving: list[SourceRecord],
    actor: Actor,
    reason: str,
    *,
    dates: bool = True,
) -> Asset:
    """Move all of one asset to another, and write down how to take them apart. Without
    ``dates``, the other's say nothing about when this one was installed."""
    db.flush()
    before = dict(kept.shown)
    sources = {record.source_id for record in moving}
    own = {value.field for value in kept.values if value.source_id is None}
    fits = {field.key for field in KINDS[kept.kind].fields}
    values = [
        value.id
        for value in absorbed.values
        if value.field in fits
        and (value.source_id in sources or (value.source_id is None and value.field not in own))
    ]
    hand_values = [v.id for v in absorbed.values if v.source_id is None and v.id in values]
    parts = [p.id for p in absorbed.components if p.source_id is None or p.source_id in sources]
    hand_parts = [p.id for p in absorbed.components if p.source_id is None]
    moved = {
        "records": [record.id for record in moving],
        "values": hand_values,
        "parts": hand_parts,
        "links": _move_links(db, absorbed, kept),
        "period": None,
    }
    mine, other = kept.periods[-1], absorbed.periods[-1]
    earlier = other.installed_on < mine.installed_on
    follows = len(kept.periods) == 1 or other.installed_on >= kept.periods[-2].removed_on
    if (dates and follows) and (
        (mine.installed_assumed and not other.installed_assumed)
        or (mine.installed_assumed == other.installed_assumed and earlier)
    ):
        moved["period"] = [
            mine.id,
            mine.installed_on.isoformat(),
            mine.installed_assumed,
            other.installed_on.isoformat(),
        ]
        mine.installed_on, mine.installed_assumed = other.installed_on, other.installed_assumed
    absorbed.status, absorbed.joined_to_id = "joined", kept.id
    absorbed.revision += 1
    joined = Join(kept_id=kept.id, absorbed_id=absorbed.id, actor=actor.name, reason=reason)
    joined.moved = moved
    db.add(joined)
    db.flush()
    for table, ids in ((SourceRecord, moved["records"]), (AssetValue, values), (Component, parts)):
        db.execute(update(table).where(table.id.in_(ids)).values(asset_id=kept.id))
    _reload(db, kept, absorbed)
    _record(db, kept, actor, "joined", reason, new=absorbed.name)
    joined.moved = moved | _join_places(db, kept, absorbed, actor)
    _settle(db, kept, before, actor)
    return kept


def _reload(db: Session, *assets: Asset) -> None:
    db.flush()
    for asset in assets:
        db.expire(asset, ["values", "components"])


def _move_links(
    db: Session, old: Asset, new: Asset, only: Iterable[int] | None = None, sources=()
) -> list[int]:
    """Point the links of one asset at another, and return their IDs. A link between the
    two, or one that the other has already, stays behind."""
    rows = db.scalars(
        select(Relationship).where(
            or_(Relationship.from_id == old.id, Relationship.to_id == old.id)
        )
    ).all()
    there = {
        (row.from_id, row.to_id, row.kind, row.source_id)
        for row in db.scalars(
            select(Relationship).where(
                or_(Relationship.from_id == new.id, Relationship.to_id == new.id)
            )
        )
    }
    moved = []
    for row in rows:
        if only is not None and row.id not in only and row.source_id not in sources:
            continue
        ends = [new.id if end == old.id else end for end in (row.from_id, row.to_id)]
        key = (*ends, row.kind, row.source_id)
        if ends[0] == ends[1] or key in there:
            continue
        there.add(key)
        row.from_id, row.to_id = ends
        moved.append(row.id)
    db.flush()
    return moved


def separate(db: Session, join: Join, actor: Actor) -> Asset:
    """Undo a join: the other asset is there again, with what was its own and what its
    sources reported since. They are not joined by themselves again. The caller holds
    syncs and has locked both."""
    if join.undone_at is not None:
        raise AssetError("These were already taken apart.")
    absorbed = join.absorbed
    root = final(db, absorbed)
    before = dict(root.shown)
    moved = join.moved
    records = [r for r in _records_of(db, root) if r.id in moved["records"]]
    sources = {record.source_id for record in records}
    values = [
        value.id
        for value in root.values
        if value.source_id in sources or (value.source_id is None and value.id in moved["values"])
    ]
    parts = [
        part.id
        for part in root.components
        if part.source_id in sources or (part.source_id is None and part.id in moved["parts"])
    ]
    _move_links(db, root, absorbed, set(moved["links"]), sources)
    if moved["period"]:
        period_id, day, assumed, taken = moved["period"]
        for period in root.periods:
            # Only as long as nobody corrected it since.
            if period.id == period_id and period.installed_on.isoformat() == taken:
                period.installed_on, period.installed_assumed = dt.date.fromisoformat(day), assumed
    absorbed.status, absorbed.joined_to_id = "active", None
    join.undone_at, join.undone_by = utcnow(), actor.name
    db.flush()
    for table, ids in (
        (SourceRecord, [record.id for record in records]),
        (AssetValue, values),
        (Component, parts),
    ):
        db.execute(update(table).where(table.id.in_(ids)).values(asset_id=absorbed.id))
    _reload(db, root, absorbed)
    for asset in (root, absorbed):
        if "name" not in resolve(asset.values):
            asset.values.append(AssetValue(field="name", value=asset.name))
    _refresh(absorbed)
    absorbed.revision += 1
    _record(db, root, actor, "separated", new=absorbed.name)
    _record(db, absorbed, actor, "separated", new=root.name)
    _separate_places(db, root, absorbed, moved, actor)
    _settle(db, root, before, actor)
    reject(db, root, absorbed, actor)
    return absorbed


def reject(db: Session, first: Asset, second: Asset, actor: Actor) -> None:
    """A person says that these are two things."""
    low, high = sorted((first.id, second.id))
    pair = db.scalar(
        select(AssetPair).where(AssetPair.first_id == low, AssetPair.second_id == high)
    )
    if pair is None:
        pair = AssetPair(first_id=low, second_id=high, reason="")
        db.add(pair)
    pair.state, pair.decided_at, pair.decided_by = "rejected", utcnow(), actor.name


# ---- what describes people is not kept for ever, if an admin says so ----


def forget_people(db: Session, source: Source, before: dt.datetime, day: dt.date) -> int:
    """Delete the history of people that is older than ``before``, and everything of the
    accounts that were removed before ``day``. Returns how many accounts. The caller holds
    syncs. The database allows it for this alone, and only in this transaction."""
    theirs = select(SourceRecord.asset_id).where(SourceRecord.source_id == source.id)
    # An account that two sources list was joined to itself.
    joined = select(Join.absorbed_id).where(Join.kept_id.in_(theirs), Join.undone_at.is_(None))
    people = select(Asset.id).where(
        Asset.kind.in_(PRIVATE_KINDS), or_(Asset.id.in_(theirs), Asset.id.in_(joined))
    )
    later = select(LifecyclePeriod.id).where(
        LifecyclePeriod.asset_id == Asset.id,
        or_(LifecyclePeriod.removed_on.is_(None), LifecyclePeriod.removed_on >= day),
    )
    gone = db.scalars(people.where(Asset.status == "retired", ~later.exists())).all()
    db.execute(text("SELECT set_config('infraledger.forget', 'on', true)"))
    db.execute(
        delete(Change).where(
            Change.at < before,
            or_(
                Change.asset_id.in_(people),
                Change.subject.in_(PRIVATE_SUBJECTS) & Change.asset_id.in_(theirs),
            ),
        )
    )
    # What was joined to an account goes before the account.
    whole = [one for asset_id in gone for one in reversed(family(db, asset_id))]
    if whole:
        for table, *ends in (
            (Join, Join.kept_id, Join.absorbed_id),
            (AssetPair, AssetPair.first_id, AssetPair.second_id),
            (Relationship, Relationship.from_id, Relationship.to_id),
            (AssetValue, AssetValue.asset_id),
            (LifecyclePeriod, LifecyclePeriod.asset_id),
            (Component, Component.asset_id),
            (SourceRecord, SourceRecord.asset_id),
            (Change, Change.asset_id),
        ):
            db.execute(delete(table).where(or_(*(end.in_(whole) for end in ends))))
        for asset_id in whole:
            db.execute(delete(Asset).where(Asset.id == asset_id))
    db.execute(text("SELECT set_config('infraledger.forget', '', true)"))
    db.expire_all()
    return len(gone)
