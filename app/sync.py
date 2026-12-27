"""Syncs: which are due, and writing down what a collector read.

The rules for something that is no longer listed:

- Only a complete read can find something missing, and only within the parts of the
  source (pools) that answered.
- It is retired at once when the source said it was deleted. When it is only missing, that is
  after a number of days, which is a setting of the source, and after two complete reads in
  a row that lack it. A second look follows soon after the first.
- When another device answers at the address of the one that was there, a person decides.
- What another source has seen since stays in service.
- What a source recorded that was removed stays as it is until a person retires it, or until the
  same system is a source again and lists it.
- When unusually much would be retired at once, none of it is: that looks more like lost
  permissions than like a clean-up. A person then decides.
- A container is made anew all the time, so the first complete reading that lacks it retires it,
  unless another source that is still read lists it.
- A template or backup job is only on the page of its source, so nobody can retire it. It counts
  as deleted when the source said so or after two readings in a row that lack it, and after the
  number of days when unusually many are gone at once.
"""

from __future__ import annotations

import datetime as dt
import logging
import re
from collections.abc import Iterable
from typing import Any

from sqlalchemy import Engine, delete, exists, func, or_, select, update
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session, joinedload, selectinload

from app import assets as ledger
from app import happened, matching, reading, sources
from app.assets import Actor
from app.collectors import device
from app.collectors.base import CollectorError, Listing, Observed, Part, Refused
from app.collectors.values import contradict
from app.config import Settings
from app.fields import CONTAINER, KINDS, MACHINE_KINDS, ON_SOURCE
from app.models import (
    Asset,
    AssetValue,
    Change,
    Identifier,
    Relationship,
    Source,
    SourceRecord,
    SourceWay,
    SyncRun,
)
from app.security import day_of, today, utcnow

log = logging.getLogger("infraledger.sync")

SECOND_LOOK = dt.timedelta(minutes=2)
_RETRY = dt.timedelta(minutes=10)
# One device is often just switched off.
_RETRY_SINGLE = dt.timedelta(hours=1)
_KEEP_RUNS = dt.timedelta(days=14)
# What a network discovery found once and that no longer answers.
_KEEP_FOUND = dt.timedelta(days=30)
# In Source.status: which kinds of ON_SOURCE it listed whole before, and of which part of it.
_LISTED = "listed"
# What was seen once, under a name that nobody gave it.
_PASSING = "passing"
# A size has to move by more than this to be a change.
_SIZE_SLACK = 0.05
_FINISHED = ("ok", "partial", "failed")
# Unusable in the database, or on a page.
_UNPRINTABLE = re.compile("[\x00-\x08\x0b\x0c\x0e-\x1f\x7f\ud800-\udfff]")


# ---- the queue ----


def request(db: Session, source_id: int, cause: str, by: str = "") -> bool:
    """Ask the worker for a sync. False if one is already waiting. The caller commits."""
    added = db.execute(
        insert(SyncRun)
        .values(source_id=source_id, cause=cause, requested_by=by)
        .on_conflict_do_nothing()
        .returning(SyncRun.id)
    )
    return added.first() is not None


def _why_due(db: Session, source: Source, now: dt.datetime) -> str | None:
    runs = select(SyncRun).where(SyncRun.source_id == source.id)
    if db.scalar(select(runs.where(SyncRun.state.not_in(_FINISHED)).exists())):
        return None
    last = db.scalar(runs.order_by(SyncRun.id.desc()).limit(1))
    if last is None:
        return "schedule"
    if sources.waiting_source(db, source):
        return None
    since = now - last.finished_at
    interval = dt.timedelta(minutes=source.settings["interval_minutes"])
    if last.state == "failed":
        retry = _RETRY_SINGLE if sources.KINDS[source.kind].single else _RETRY
        return "schedule" if since >= min(interval, retry) else None
    if since >= interval:
        return "schedule"
    if since >= SECOND_LOOK and db.scalar(
        select(
            or_(
                sources.missing_records(source.id).where(SourceRecord.missing_runs == 1).exists(),
                exists().where(
                    SourceRecord.source_id == source.id,
                    SourceRecord.missing_runs == 1,
                    SourceRecord.raw["kind"].astext.in_(ON_SOURCE),
                ),
            )
        )
    ):
        return "check"
    return None


def queue_due(db: Session) -> None:
    """Queue every source whose time has come."""
    now = utcnow()
    for source in db.scalars(select(Source).where(Source.enabled)):
        cause = _why_due(db, source, now)
        if cause:
            request(db, source.id, cause)


def claim(db: Session) -> list[int]:
    """Mark every waiting sync that can start as running, and return their IDs. Commits."""
    waiting = db.scalars(
        select(SyncRun).where(SyncRun.state == "queued").order_by(SyncRun.id)
    ).all()
    busy = set(db.scalars(select(SyncRun.source_id).where(SyncRun.state == "running")))
    started = [run for run in waiting if run.source_id not in busy]
    for run in started:
        run.state, run.started_at = "running", utcnow()
    try:
        db.commit()
    except IntegrityError:
        # Another worker was first.
        db.rollback()
        return []
    return [run.id for run in started]


def abandon_running(db: Session) -> None:
    """At the worker's start nothing runs yet: what says so was cut off."""
    db.execute(
        update(SyncRun)
        .where(SyncRun.state == "running")
        .values(state="failed", finished_at=utcnow(), error="InfraLedger was stopped during this.")
    )
    db.execute(update(Source).values(live_since=None))


def fail(db: Session, run_id: int, why: str) -> None:
    db.execute(
        update(SyncRun)
        .where(SyncRun.id == run_id, SyncRun.state == "running")
        .values(state="failed", finished_at=utcnow(), error=why)
    )


def forget_old_runs(db: Session) -> None:
    """Drop old syncs that changed nothing, but never a source's last one."""
    newest = select(func.max(SyncRun.id)).group_by(SyncRun.source_id)
    db.execute(
        delete(SyncRun).where(
            SyncRun.finished_at < utcnow() - _KEEP_RUNS,
            SyncRun.id.not_in(newest),
            ~exists().where(Change.sync_run_id == SyncRun.id),
        )
    )


def forget_people(db: Session, settings: Settings) -> None:
    """Drop what is kept about people for longer than the source's settings allow."""
    for source in db.scalars(select(Source).where(Source.kind == "ad")):
        days = source.settings.get(sources.FORGET_AFTER)
        if not days:
            continue
        ledger.hold_syncs(db)
        limit = dt.timedelta(days=days)
        gone = ledger.forget_people(db, source, utcnow() - limit, today(settings) - limit)
        if gone:
            log.info("forgot %d removed accounts of %r", gone, source.name)


def note_deleted(db: Session, source_id: int, external_id: str) -> None:
    """The source said that this was deleted. The next complete read confirms it."""
    db.execute(
        update(SourceRecord)
        .where(SourceRecord.source_id == source_id, SourceRecord.external_id == external_id)
        .values(delete_seen_at=utcnow())
    )


# ---- one sync ----


def run(engine: Engine, settings: Settings, run_id: int) -> None:
    """Read one source and write down what changed, or why it could not be read."""
    with Session(engine) as db:
        current = db.get_one(SyncRun, run_id)
        source = db.get_one(Source, current.source_id)
        name = source.name
        try:
            _not_removed(source)
            opening = sources.opening(db, source, settings)
            reader = sources.collector(source).read
            db.commit()  # nothing stays open during a long read
            listing = reading.read(opening, reader)
            ledger.hold_syncs(db)
            db.refresh(source)
            _not_removed(source)
            counts, listed = _apply(db, source, current, listing, settings)
            whole = listing.complete and not listing.problems
            current.state = "ok" if whole else "partial"
            current.complete = listing.complete
            current.counts = counts
            current.error = " ".join(_tidy(listing.problems))[:2000]
            if listing.complete:
                source.last_success_at = utcnow()
            source.status = _tidy(listing.status) | ({_LISTED: listed} if listed else {})
            sources.remember(source, listing.ways, _tidy)
        except Exception as exc:
            db.rollback()
            if isinstance(exc, CollectorError):
                message = _tidy(str(exc))
            else:
                log.exception("the sync of %r failed", name)
                message = reading.UNEXPECTED
            current = db.get_one(SyncRun, run_id)
            current.state, current.error = "failed", message[:2000]
            if isinstance(exc, CollectorError) and exc.ways:
                sources.remember(db.get_one(Source, current.source_id), exc.ways, _tidy)
            elif isinstance(exc, Refused):
                sources.note_refusal(db.get_one(Source, current.source_id), message)
        current.finished_at = utcnow()
        db.commit()
        log.info("sync of %r: %s %s %s", name, current.state, current.counts, current.error)
        if current.state == "failed":
            return
        try:
            matching.run(db, settings)
            db.commit()
        except Exception:
            # What was read is saved, and the worker's next round tries this again.
            db.rollback()
            log.exception("looking for the same things after the sync of %r failed", name)


def _not_removed(source: Source) -> None:
    if source.removed_at:
        raise CollectorError("The source was removed.")


def _tidy(value: Any) -> Any:
    """Text from a source without the characters that cannot be stored."""
    if isinstance(value, str):
        return _UNPRINTABLE.sub("", value)
    if isinstance(value, list | tuple):
        return [_tidy(item) for item in value]
    if isinstance(value, dict):
        return {_tidy(key): _tidy(item) for key, item in value.items()}
    return value


def _clean_part(part: Part) -> Part:
    values = {key: _tidy(value)[:500].strip() for key, value in vars(part).items()}
    values["name"] = values["name"] or "without a name"
    return Part(**values)


def _load_assets(db: Session, ids: Iterable[int]) -> dict[int, Asset]:
    """Lock and load. Always in the same order, so a person's edit cannot block this."""
    query = (
        select(Asset)
        .where(Asset.id.in_(sorted(ids)))
        .order_by(Asset.id)
        .options(
            selectinload(Asset.values).joinedload(AssetValue.source),
            selectinload(Asset.components),
            selectinload(Asset.periods),
        )
        .with_for_update(of=Asset)
        .execution_options(populate_existing=True)
    )
    return {asset.id: asset for asset in db.scalars(query)}


def _apply(
    db: Session, source: Source, current: SyncRun, listing: Listing, settings: Settings
) -> tuple[dict[str, int], list[str]]:
    """Returns how much of what happened, and what goes under _LISTED."""
    actor = Actor(source.name, "source", current.id)
    now, day = utcnow(), today(settings)
    _take_over(db, source, listing)
    records = {
        row.external_id: row
        for row in db.scalars(select(SourceRecord).where(SourceRecord.source_id == source.id))
    }
    if sources.KINDS[source.kind].single:
        for item in listing.objects:
            _notice_another(db, item, records, now)
    for item in listing.objects:
        if item.unsure and _is_virtual(db, item, records.get(item.external_id)):
            item.kind = "vm"
            item.identifiers = {("uuid", value) for _, value in item.identifiers}
    neighbours = {item.external_id: _neighbours(db, item, records) for item in listing.objects}
    cables = {
        item.external_id: _cables(db, item, records, neighbours[item.external_id])
        for item in listing.objects
    }
    ends = select(Relationship.to_id).where(Relationship.source_id == source.id)
    assets = _load_assets(
        db,
        {row.asset_id for row in records.values() if row.asset_id}
        | {asset_id for ports in cables.values() for asset_id in ports.values()}
        | set(db.scalars(ends)),
    )
    new: set[int] = set()
    changed: set[int] = set()
    restored = 0

    for item in listing.objects:
        if item.kind in ON_SOURCE:
            continue
        record = records.get(item.external_id)
        if record is None:
            record = SourceRecord(
                source_id=source.id, external_id=item.external_id, raw={}, first_seen_at=now
            )
            records[item.external_id] = record
            db.add(record)
        # Something that is only there for a moment leaves no trace.
        passing = item.passing and not record.raw and item.kind in KINDS
        recorded = item.kind in KINDS and not passing
        if recorded:
            asset = assets.get(record.asset_id)
            if asset is not None and asset.status == "joined":
                # It was taken for an earlier stage of something listed beside it. It is not.
                asset = None
            sizes = _steady_sizes(item, record, asset, source)
            values = ledger.reported(asset.kind if asset else item.kind, _tidy(item.fields))
            if item.kind == CONTAINER:
                values.setdefault("computer", source.name)  # a cluster has no name of its own
            if asset is None:
                values.setdefault("name", item.external_id)
                asset = ledger.sync_create(
                    db, item.kind, source, values, actor, installed=item.installed, today=day
                )
                assets[asset.id] = asset
                record.asset_id = asset.id
                new.add(asset.id)
            else:
                if record.gone_at is not None and asset.status == "retired":
                    ledger.sync_restore(db, asset, actor, today=day)
                    restored += 1
                for key in item.fill_fields:
                    if any(v.field == key and v.source_id == source.id for v in asset.values):
                        values.pop(key, None)
                        item.keep_fields.add(key)
                if ledger.sync_values(db, asset, source, values, actor, keep=item.keep_fields):
                    changed.add(asset.id)
            if ledger.sync_parts(
                db,
                asset,
                source,
                [_clean_part(part) for part in item.parts],
                actor,
                today=day,
                keep=item.keep_parts,
                first=asset.id in new,
                listed=record.raw.get("listed", ()),
            ):
                changed.add(asset.id)
            raw = {"sizes": sizes, "cables": cables[item.external_id]}
            raw |= _tidy(happened.remembered(record.raw, item))
            if neighbours[item.external_id]:
                raw["neighbours"] = neighbours[item.external_id]
            if listed := item.listed_parts | set(record.raw.get("listed", ())):
                raw["listed"] = sorted(listed)
        else:
            raw = {"behind": item.behind} if item.behind else {}
        raw |= {
            "kind": _PASSING if passing else item.kind,
            "name": _tidy(item.name),
            "scope": item.scope,
            "facts": _facts(item),
            "tables": [
                {"title": table.title, "columns": list(table.columns), "rows": _tidy(table.rows)}
                for table in item.tables
            ]
            + happened.kept_tables(record.raw, item),
        }
        if recorded:
            for one in happened.between(record.raw, raw, settings.timezone):
                ledger.sync_happened(db, asset, actor, *one)
                changed.add(asset.id)
        if record.raw != raw:
            record.raw = raw
        record.last_seen_at = now
        _present(record, current)
    for external_id, noted in listing.noted.items():
        record = records.get(external_id)
        if record is not None and record.asset_id is not None:
            raw = record.raw | {"noted": record.raw.get("noted", {}) | _tidy(noted)}
            for one in happened.noted(record.raw, raw):
                ledger.sync_happened(db, assets[record.asset_id], actor, *one)
                changed.add(record.asset_id)
            record.raw = raw
    on_source, listed = _on_source(db, source, current, listing, records, actor)
    db.flush()
    _identifiers(db, source, listing, records)
    changed |= _links(db, source, listing, records, cables, assets, new, actor)
    ledger.drop_old_hosts(db, actor)

    listing.also_present |= {
        key for key, row in records.items() if row.raw.get("scope") in listing.silent
    }
    for external_id in listing.also_present & records.keys():
        _present(records[external_id], current)
    retired = held = 0
    if listing.complete:
        seen = {item.external_id for item in listing.objects} | listing.also_present
        absent = [
            row
            for key, row in records.items()
            if key not in seen and row.raw.get("kind") not in ON_SOURCE
        ]
        retired, held = _missing_now(db, source, listing, absent, assets, actor, settings)
    counts = {
        "listed": sum(records[item.external_id].asset_id is not None for item in listing.objects),
        "added": len(new),
        "changed": len(changed - new) + on_source,
        "retired": retired,
        "restored": restored,
        "held": held,
    }
    return counts, listed


def _facts(item: Observed) -> list[list[str]]:
    return [[label, _tidy(value)] for label, value in item.facts if value]


def _on_source(
    db: Session,
    source: Source,
    current: SyncRun,
    listing: Listing,
    records: dict[str, SourceRecord],
    actor: Actor,
) -> tuple[int, list[str]]:
    """What is only on the page of its source: templates and backup jobs. Returns how many of
    them changed, and what goes under _LISTED."""
    now = utcnow()
    # Of a kind that was not listed before, everything was there already. So it was in a part of
    # the source that is new, such as a pool.
    before = set(source.status.get(_LISTED, ()))
    changed: set[str] = set()

    def write(action: str, kind: str, key: str, *what: str) -> None:
        ledger.sync_on_source(db, source, actor, action, kind, *what)
        changed.add(key)

    for item in listing.objects:
        if item.kind not in ON_SOURCE:
            continue
        record = records.get(item.external_id)
        raw = {"kind": item.kind, "name": _tidy(item.name), "scope": item.scope, "tables": []}
        old = record.raw if record else {}
        raw["facts"] = _facts(item) + happened.kept_facts(old, item)
        raw |= _tidy(happened.remembered(old, item))
        if record is None:
            record = SourceRecord(source_id=source.id, external_id=item.external_id, raw=raw)
            record.first_seen_at = now
            records[item.external_id] = record
            db.add(record)
            if _part_of(raw) in before:
                about = ", ".join(value for label, value in raw["facts"] if label != "Built in")
                write("added", item.kind, item.external_id, raw["name"], "", about)
        else:
            for label, was, value in happened.altered(old, raw):
                subject = f"{old['name']}: {label.lower()}"
                write("changed", item.kind, item.external_id, subject, was, value)
        if record.raw != raw:
            record.raw = raw
        record.last_seen_at = now
        _present(record, current)

    present = {item.external_id for item in listing.objects} | listing.also_present
    days = dt.timedelta(days=sources.retire_days(source))
    parts = set(before)
    for kind in ON_SOURCE:
        ours = [row for row in records.values() if row.raw.get("kind") == kind]
        if kind not in listing.told:
            continue  # it could not be listed, which says nothing
        # What has no part of its own belongs to the source itself.
        parts |= {f"{kind}:{scope}" for scope in listing.scopes | {""}}
        ripe = []
        for record in ours:
            if record.external_id in present or record.raw.get("scope") in listing.silent:
                continue
            record.missing_since = record.missing_since or now
            waited = now - record.missing_since >= days
            scope = record.raw.get("scope")
            if scope and scope not in listing.scopes:
                # Its whole pool did not answer. After the days it is forgotten: it is no news
                # when that pool is there again.
                if waited:
                    parts.discard(_part_of(record.raw))
                    _forget(db, records, record)
                continue
            record.missing_runs += 1
            if record.delete_seen_at or record.missing_runs >= 2:
                ripe.append((record, waited))
        held = sources.too_many(len(ripe), len(ours))
        for record, waited in ripe:
            if held and not waited:
                # So a second look is not asked for again and again.
                record.missing_runs = max(record.missing_runs, 2)
                continue
            if _part_of(record.raw) in before:
                write("deleted", kind, record.external_id, record.raw["name"])
            _forget(db, records, record)
    return len(changed), sorted(parts)


def _part_of(raw: dict[str, Any]) -> str:
    return f"{raw['kind']}:{raw.get('scope') or ''}"


def _forget(db: Session, records: dict[str, SourceRecord], record: SourceRecord) -> None:
    del records[record.external_id]
    db.delete(record)


def _take_over(db: Session, source: Source, listing: Listing) -> None:
    """What was a source before and was removed may be one again. Then what it lists goes on from
    where that one stopped, and is not recorded a second time."""
    own = db.execute(
        select(SourceRecord.external_id, SourceRecord.asset_id).where(
            SourceRecord.source_id == source.id
        )
    ).all()
    known, taken = {row[0] for row in own}, {row[1] for row in own}
    new = {item.external_id: item for item in listing.objects if item.external_id not in known}
    if not any(item.kind in KINDS for item in new.values()):
        return
    before = select(Source).where(Source.kind == source.kind, Source.removed_at.is_not(None))
    for old in db.scalars(before.order_by(Source.removed_at.desc(), Source.id.desc())).all():
        rows = select(SourceRecord).where(SourceRecord.source_id == old.id)
        records = {
            row.external_id: row
            for row in db.scalars(rows.where(SourceRecord.asset_id.is_not(None)))
            if row.asset_id not in taken
        }
        same = _same_things(db, source, old, new, records)
        if sources.KINDS[source.kind].single and same:
            same |= _earlier_ways(db, source, old, listing, new) & records.keys()
        if not same:
            continue
        taken |= {records[key].asset_id for key in same}
        ledger.take_over(db, [records[key] for key in same], old, source)
        new = {key: item for key, item in new.items() if key not in same}


def _same_things(
    db: Session,
    source: Source,
    old: Source,
    new: dict[str, Observed],
    records: dict[str, SourceRecord],
) -> set[str]:
    """Which of these the removed source listed too, or none when it was another system."""
    ids: dict[int, set[tuple[str, str]]] = {row.id: set() for row in records.values()}
    for one in db.scalars(select(Identifier).where(Identifier.source_record_id.in_(ids))):
        ids[one.source_record_id].add((one.kind, one.value))
    same, sure, clash = set(), False, False
    for key in new.keys() & records.keys():
        item, before = new[key], ids[records[key].id]
        now = {(kind, _tidy(value)) for kind, value in item.identifiers if value}
        kinds = {item.kind, records[key].raw.get("kind")}
        if (len(kinds) > 1 and not kinds <= set(MACHINE_KINDS)) or contradict(
            before, now, item.kind
        ):
            clash = True
            continue
        same.add(key)
        sure |= bool(before & now)
    if sources.KINDS[source.kind].single and device.SELF not in same:
        return set()
    # What a system calls its things can be the same in another one, such as the first host. So
    # one of them has to be known for certain, or else it has to be at the same address.
    sure |= not clash and sources.address(source) == sources.address(old)
    return same if sure else set()


def _earlier_ways(
    db: Session, source: Source, old: Source, listing: Listing, new: dict[str, Observed]
) -> set[str]:
    """A device may be read in fewer ways than before. As when a way is taken away from a source,
    what it told stays. Returns the IDs of what else those ways listed."""
    have = {way.way for way in source.ways}
    ways = [way for way in old.ways if way.said and way.way not in have]
    told = [one for way in ways for one in device.unpack(way.said)]
    if not told:
        return set()
    item = new[device.SELF]
    mains = [one for one in told if one.external_id == device.SELF]
    pools = device.pools_in([*listing.objects, *told])
    listing.objects[listing.objects.index(item)] = device.with_earlier(item, mains, pools)
    others = {one.external_id for one in told} - {device.SELF}
    listing.also_present |= others
    db.execute(
        update(SourceWay).where(SourceWay.id.in_([w.id for w in ways])).values(source_id=source.id)
    )
    return others


def _present(record: SourceRecord, current: SyncRun) -> None:
    record.missing_since, record.missing_runs, record.gone_at = None, 0, None
    # A deletion reported since this read began is newer than what was read.
    if record.delete_seen_at and record.delete_seen_at < current.started_at:
        record.delete_seen_at = None


def _is_virtual(db: Session, item: Observed, record: SourceRecord | None) -> bool:
    """Whether this is known as a virtual machine, here or in another source. The ID in the
    mainboard of one is its own ID."""
    if record is not None and record.asset_id is not None:
        return db.get_one(Asset, record.asset_id).kind == "vm"
    ids = {value for kind, value in item.identifiers if kind in ("smbios", "uuid")}
    kinds = db.scalars(
        select(Asset.kind)
        .join(SourceRecord, SourceRecord.asset_id == Asset.id)
        .join(Identifier, Identifier.source_record_id == SourceRecord.id)
        .where(Identifier.kind.in_(("smbios", "uuid")), Identifier.value.in_(ids))
        .where(Asset.status == "active", SourceRecord.gone_at.is_(None))
        .distinct()
    ).all()
    return kinds == ["vm"]


def _notice_another(
    db: Session, item: Observed, records: dict[str, SourceRecord], now: dt.datetime
) -> None:
    """When another device answers at the address of a source for one device, the old one
    is set aside under a name of its own, and this one is recorded as new. So are the containers
    of the old one: they are known by their names, which the new one can have too."""
    record = records.get(item.external_id)
    if record is None:
        return
    query = select(Identifier.kind, Identifier.value)
    before = {
        (kind, value)
        for kind, value in db.execute(query.where(Identifier.source_record_id == record.id))
    }
    after = {(kind, _tidy(value)) for kind, value in item.identifiers if value}
    if not contradict(before, after, item.kind):
        return
    old = [record]
    if item.external_id == device.SELF:
        old += [one for one in records.values() if one.raw.get("kind") == CONTAINER]
    for one in old:
        if one.raw.get("replaced"):
            continue
        del records[one.external_id]
        one.external_id = f"{one.external_id}~{one.id}"
        one.raw = one.raw | {"replaced": True}
        if one.gone_at is None:
            one.missing_since, one.missing_runs = now, 2
        records[one.external_id] = one
    db.flush()


def _neighbours(
    db: Session, item: Observed, records: dict[str, SourceRecord]
) -> list[dict[str, Any]]:
    """Each neighbour as the network map needs it. ``asset`` is there when exactly one asset
    is known by what the neighbour says about itself. ``key`` tells one without from others,
    and ``keys`` is all that it says, since another source may read less of it."""
    found = []
    for line in item.neighbours:
        known = sorted(line.identifiers)
        found.append(
            {
                "port": _tidy(line.port),
                "name": _tidy(line.name),
                "to": _tidy(line.remote_port),
                "asset": next(filter(None, (_known_by(db, *one) for one in known)), None),
                "key": _tidy(":".join(known[0])) if known else "",
                "keys": [_tidy(":".join(one)) for one in known],
                "address": _tidy(line.address),
            }
        )
    if "connected_to" in item.keep_links and item.external_id in records:
        # Not all could be read this time.
        told = {line["port"] for line in found}
        before = records[item.external_id].raw.get("neighbours", [])
        found += [line for line in before if line["port"] not in told]
    return found


def _known_by(db: Session, kind: str, value: str) -> int | None:
    # The card of its management board leads to a server too.
    kinds = ("mac", "board") if kind == "mac" else (kind,)
    ids = db.scalars(
        select(Asset.id)
        .join(SourceRecord, SourceRecord.asset_id == Asset.id)
        .join(Identifier, Identifier.source_record_id == SourceRecord.id)
        .where(Identifier.kind.in_(kinds), Identifier.value == value)
        .where(Asset.status == "active", SourceRecord.gone_at.is_(None))
        .distinct()
        .limit(2)
    ).all()
    return ids[0] if len(ids) == 1 else None


def _cables(
    db: Session,
    item: Observed,
    records: dict[str, SourceRecord],
    neighbours: list[dict[str, Any]],
) -> dict[str, int]:
    """Port: the asset at the other end, as far as it is known."""
    record = records.get(item.external_id)
    own = record.asset_id if record else None
    found: dict[str, int] = {}
    for port, asset_id in (record.raw.get("cables", {}) if record else {}).items():
        # Behind a port without a signal is what was there last.
        if port in item.quiet_ports or "connected_to" in item.keep_links:
            asset = db.get(Asset, asset_id)
            found[port] = ledger.final(db, asset).id if asset else asset_id
    found |= {line["port"]: line["asset"] for line in neighbours if line["asset"]}
    return {port: asset_id for port, asset_id in found.items() if asset_id != own}


def _steady_sizes(
    item: Observed, record: SourceRecord, asset: Asset | None, source: Source
) -> dict[str, int]:
    """The sizes to remember. An estimate that hardly moved keeps its earlier value."""
    before = record.raw.get("sizes", {})
    kept = {}
    for key, size in item.sizes.items():
        old = before.get(key)
        stored = asset and next(
            (v.value for v in asset.values if v.field == key and v.source_id == source.id), None
        )
        near = old and abs(size - old) <= old * _SIZE_SLACK
        if near and stored and key not in item.exact_sizes:
            item.fields[key] = stored
            size = old
        kept[key] = size
    return kept


def _identifiers(
    db: Session, source: Source, listing: Listing, records: dict[str, SourceRecord]
) -> None:
    ours = select(SourceRecord.id).where(SourceRecord.source_id == source.id)
    here: dict[int, dict[tuple[str, str], Identifier]] = {}
    for row in db.scalars(select(Identifier).where(Identifier.source_record_id.in_(ours))):
        here.setdefault(row.source_record_id, {})[row.kind, row.value] = row
    for item in listing.objects:
        record = records[item.external_id]
        given = {(kind, _tidy(value)) for kind, value in item.identifiers if value}
        before = here.get(record.id, {})
        for key in before.keys() - given:
            db.delete(before[key])
        for kind, value in sorted(given - before.keys()):
            db.add(Identifier(source_record_id=record.id, kind=kind, value=value))


def _links(
    db: Session,
    source: Source,
    listing: Listing,
    records: dict[str, SourceRecord],
    cables: dict[str, dict[str, int]],
    assets: dict[int, Asset],
    new: set[int],
    actor: Actor,
) -> set[int]:
    """Make the links of everything listed match. Returns the assets this changed."""
    here: dict[int, dict[tuple[str, int], Relationship]] = {}
    for row in db.scalars(select(Relationship).where(Relationship.source_id == source.id)):
        here.setdefault(row.from_id, {})[row.kind, row.to_id] = row
    changed: set[int] = set()
    for item in listing.objects:
        asset_id = records[item.external_id].asset_id
        if asset_id is None:
            continue
        wanted = {
            (kind, records[other].asset_id)
            for kind, other in item.links
            if other in records and records[other].asset_id not in (None, asset_id)
        }
        wanted |= {("connected_to", other) for other in cables[item.external_id].values()}
        before = here.get(asset_id, {})
        for key in sorted(before.keys() - wanted):
            # "Last ran there" ends once it is known to run somewhere else.
            if key[0] not in item.keep_links:
                ledger.sync_unlink(db, before[key], assets[asset_id], assets[key[1]], actor)
                changed |= {asset_id, key[1]}
        for kind, other_id in sorted(wanted - before.keys()):
            first = asset_id in new or other_id in new
            other = assets[other_id]
            ledger.sync_link(db, assets[asset_id], other, kind, source, actor, first=first)
            if not first:
                changed |= {asset_id, other_id}
    return changed


# ---- what is no longer there ----


def _missing_now(
    db: Session,
    source: Source,
    listing: Listing,
    absent: list[SourceRecord],
    assets: dict[int, Asset],
    actor: Actor,
    settings: Settings,
) -> tuple[int, int]:
    """Count what is absent, and retire what is certain. Returns (retired, held)."""
    now = utcnow()
    days = dt.timedelta(days=sources.retire_days(source))
    ripe: list[SourceRecord] = []
    gone: list[SourceRecord] = []
    db.flush()
    elsewhere = set(
        db.scalars(
            select(SourceRecord.id).where(
                SourceRecord.source_id == source.id, sources.seen_elsewhere()
            )
        )
    )
    vouched = _still_listed(db, source, absent, now)
    for record in absent:
        asset = assets.get(record.asset_id)
        if asset is None:
            # Only ever shown on the source's page.
            if record.raw.get("kind") != "found" or now - record.last_seen_at > _KEEP_FOUND:
                db.delete(record)
            else:
                record.missing_since = record.missing_since or now
            continue
        if record.gone_at is not None:
            continue
        record.missing_since = record.missing_since or now
        waited = now - record.missing_since >= days
        if sources.is_account(record, source):
            record.missing_runs += 1
            if record.missing_runs >= 2 and waited:
                ledger.account_gone(db, record, asset, actor)
            continue
        if asset.status == "retired":
            record.gone_at = now  # a person was first
            continue
        if record.id in elsewhere:
            record.missing_runs += 1
            if record.raw.get("replaced"):
                record.gone_at = now  # it has moved, and this address has another now
            continue
        if record.raw.get("scope") not in listing.scopes:
            # Its whole pool did not answer: that says nothing about this one.
            record.missing_runs = 0
            continue
        record.missing_runs += 1
        if record.raw.get("replaced"):
            continue  # whether it still exists, only a person knows
        if asset.kind == CONTAINER:
            if record.id in vouched:
                record.missing_runs = max(record.missing_runs, 2)  # no second look is needed
            else:
                gone.append(record)
            continue
        if record.delete_seen_at or (record.missing_runs >= 2 and waited):
            ripe.append(record)

    for record in gone:
        _retire(db, record, assets[record.asset_id], actor, settings)
    ours = set(db.scalars(select(SourceRecord.asset_id).where(SourceRecord.source_id == source.id)))
    known = [assets[i] for i in ours if i is not None]
    in_service = sum(one.status == "active" and one.kind != CONTAINER for one in known)
    if sources.too_many(len(ripe), in_service):
        # So a second look is not asked for again and again.
        for record in ripe:
            record.missing_runs = max(record.missing_runs, 2)
        return len(gone), len(ripe)
    for record in ripe:
        _retire(db, record, assets[record.asset_id], actor, settings)
    return len(gone) + len(ripe), 0


def _still_listed(
    db: Session, source: Source, absent: list[SourceRecord], now: dt.datetime
) -> set[int]:
    """Which of these another source listed at its last reading, as long as that one is read on
    time. It then retires them itself, once it does not list them either."""
    ids = {record.asset_id: record.id for record in absent if record.asset_id is not None}
    others = select(SourceRecord).where(
        SourceRecord.asset_id.in_(ids),
        SourceRecord.source_id != source.id,
        SourceRecord.missing_since.is_(None),
        SourceRecord.gone_at.is_(None),
    )
    return {
        ids[other.asset_id]
        for other in db.scalars(others.options(joinedload(SourceRecord.source)))
        if other.source.enabled and not sources.overdue(other.source, now)
    }


def _retire(
    db: Session, record: SourceRecord, asset: Asset, actor: Actor, settings: Settings
) -> None:
    removed = day_of(record.delete_seen_at or record.missing_since, settings)
    ledger.sync_retire(db, asset, actor, removed=removed, today=today(settings))
    record.gone_at = utcnow()


def confirm_gone(
    db: Session, source_id: int, record_ids: Iterable[int], actor: Actor, settings: Settings
) -> int:
    """Retire what a person was shown as missing, as far as it still is. A machine of which
    only the account is gone is not."""
    ledger.hold_syncs(db)
    shown = set(record_ids)
    rows = [row for row in sources.waiting(db, source_id) if row.id in shown]
    assets = _load_assets(db, {row.asset_id for row in rows})
    done = 0
    for row in rows:
        db.refresh(row)
        asset = assets[row.asset_id]
        if row.missing_since is None or asset.status != "active":
            continue
        if sources.is_account(row, row.source):
            continue
        _retire(db, row, asset, actor, settings)
        done += 1
    return done
