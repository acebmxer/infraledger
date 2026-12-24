"""Assets: every way one can change, and the history each change leaves.

All writes to an asset go through here, so none can miss its history entry.
Nothing here commits; the caller does, so a change and its history are saved
together or not at all.
"""

from __future__ import annotations

import datetime as dt
from collections.abc import Iterable, Mapping
from dataclasses import dataclass

from sqlalchemy import or_, select
from sqlalchemy.orm import Session

from app.collectors.base import Part
from app.fields import (
    COMPONENT_KINDS,
    KINDS,
    LINK_KINDS,
    MAX_LONG,
    MAX_TEXT,
    WITH_PARTS,
    FieldError,
    clean,
    parse_date,
)
from app.models import Asset, AssetValue, Change, Component, LifecyclePeriod, Relationship, Source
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
    if kind not in KINDS:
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
        if old != new:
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
    return f"{COMPONENT_KINDS.get(part.kind, part.kind)} {part.name}"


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
    Of a part a sync found, only the dates: the next sync would undo the rest."""
    if part.source_id is None:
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
    if part.source_id is not None:
        raise AssetError("A sync found this part, so only a sync removes it.")
    if part.removed_on:
        raise AssetError("This part is already marked as removed.")
    removed = _past_date(removed_on, "Removed", today)
    if removed < part.added_on:
        raise AssetError(f"Removed cannot be before it was added, {part.added_on.isoformat()}.")
    part.removed_on = removed
    _record(db, part.asset, actor, "part removed", component_words(part), new=removed.isoformat())


# ---- links ----


def links_of(db: Session, asset: Asset) -> list[tuple[Relationship, str, Asset]]:
    """(link, words read from this asset, the other asset), sorted for display."""
    rows = db.scalars(
        select(Relationship).where(
            or_(Relationship.from_id == asset.id, Relationship.to_id == asset.id)
        )
    )
    found = []
    for row in rows:
        forward = row.from_id == asset.id
        words = LINK_KINDS[row.kind][0 if forward else 1]
        found.append((row, words, row.to_asset if forward else row.from_asset))
    return sorted(found, key=lambda item: (item[1], item[2].name.lower(), item[0].id))


def add_link(db: Session, asset: Asset, other: Asset, kind: str, actor: Actor) -> None:
    if kind not in LINK_KINDS:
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
    if link.source_id is not None:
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
    return _settle(db, asset, before, actor)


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
) -> bool:
    """Bring the parts this source reports up to date. Kinds in ``keep`` it could not list
    this time. For an asset's ``first`` sync its parts are not each written to the history."""
    given = {part.key: part for part in parts}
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
                _record(db, asset, actor, "part added", component_words(row), new=_part_about(row))
            changed = True
            continue
        words = component_words(row)
        for field, label in _PART_FIELDS.items():
            old, new = getattr(row, field), getattr(part, field)
            if old != new:
                _record(db, asset, actor, "changed", f"{words}: {label.lower()}", old, new)
                setattr(row, field, new)
                changed = True
    for row in gone:
        row.removed_on = max(today, row.added_on)
        day = row.removed_on.isoformat()
        _record(db, asset, actor, "part removed", component_words(row), new=day)
        changed = True
    return changed


def sync_link(
    db: Session, asset: Asset, other: Asset, kind: str, source: Source, actor: Actor, *, first: bool
) -> None:
    db.add(Relationship(from_id=asset.id, to_id=other.id, kind=kind, source_id=source.id))
    if not first:
        forward, backward = LINK_KINDS[kind]
        _record(db, asset, actor, "link added", forward, new=other.name)
        _record(db, other, actor, "link added", backward, new=asset.name)


def sync_unlink(db: Session, link: Relationship, asset: Asset, other: Asset, actor: Actor) -> None:
    forward, backward = LINK_KINDS[link.kind]
    _record(db, asset, actor, "link removed", forward, old=other.name)
    _record(db, other, actor, "link removed", backward, old=asset.name)
    db.delete(link)


def sync_retire(
    db: Session, asset: Asset, actor: Actor, *, removed: dt.date, today: dt.date
) -> None:
    """Retire something a source no longer has, on the day that became known. A person
    confirming it is the actor then."""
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
