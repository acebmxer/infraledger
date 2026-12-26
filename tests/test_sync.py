"""Syncs into the database: what is recorded, retired, kept and left to a person."""

from __future__ import annotations

import datetime as dt
import time
from zoneinfo import ZoneInfo

import pytest
from sqlalchemy import select, text, update

from app import assets as ledger
from app import sources, sync
from app.assets import Actor
from app.models import (
    Asset,
    Change,
    Component,
    Credential,
    Identifier,
    Relationship,
    SourceRecord,
    SyncRun,
)
from app.security import utcnow
from app.worker import Listener, Syncs
from tests.fake_xo import TOKEN

PERSON = Actor("someone")
UTC = dt.UTC


@pytest.fixture
def go(engine, settings, db, source):
    """Runs one sync the way the worker does, and returns how it went."""

    def run() -> SyncRun:
        sync.request(db, source.id, "request", "someone")
        db.commit()
        (run_id,) = sync.claim(db)
        sync.run(engine, settings, run_id)
        db.expire_all()
        return db.get(SyncRun, run_id)

    return run


def asset(db, name: str) -> Asset:
    return db.scalars(select(Asset).where(Asset.name == name).order_by(Asset.id)).first()


def record(db, name: str) -> SourceRecord:
    return db.scalar(select(SourceRecord).where(SourceRecord.asset_id == asset(db, name).id))


def history(db, name: str) -> list[tuple[str, str, str, str]]:
    rows = db.scalars(
        select(Change).where(Change.asset_id == asset(db, name).id).order_by(Change.id)
    )
    return [(row.action, row.subject, row.old_value, row.new_value) for row in rows]


def links(db, name: str) -> list[tuple[str, str]]:
    return [(words, other.name) for _, words, other in ledger.links_of(db, asset(db, name))]


# ---- the first sync, and the next ----


def test_the_first_sync_records_everything_once(go, db, source):
    run = go()
    assert (run.state, run.complete, run.error) == ("ok", True, "")
    assert run.counts["added"] == run.counts["listed"] == 15
    mail = asset(db, "mail")
    assert mail.kind == "vm" and mail.shown["ip_address"] == "192.0.2.12, 198.51.100.13"
    assert mail.periods[0].installed_on == dt.date(2026, 9, 20)
    assert not mail.periods[0].installed_assumed
    assert asset(db, "host-1").periods[0].installed_assumed
    # One line per thing found, not one per field, part and link.
    assert history(db, "mail") == [("created", "", "", "mail")]
    assert ("Runs on", "host-2") in links(db, "mail") and ("Runs", "mail") in links(db, "host-2")
    change = db.scalar(select(Change).limit(1))
    assert (change.actor, change.actor_kind, change.sync_run_id) == ("Lab XO", "source", run.id)
    assert db.scalar(select(Identifier).where(Identifier.value == record(db, "mail").external_id))
    db.refresh(source)
    assert source.last_success_at and source.status["pools"] == ["pool-1"]


def test_a_second_sync_of_the_same_changes_nothing(go, db):
    go()
    before = db.scalar(select(Change.id).order_by(Change.id.desc()))
    run = go()
    assert run.counts == {
        "listed": 15,
        "added": 0,
        "changed": 0,
        "retired": 0,
        "restored": 0,
        "held": 0,
    }
    assert db.scalar(select(Change.id).order_by(Change.id.desc())) == before


def test_changes_are_recorded_with_old_and_new(go, db, xo):
    go()
    vm = xo.one("vms", "mail")
    vm["name_label"], vm["CPUs"]["number"] = "mail-2", 8
    vm["$container"] = xo.one("hosts", "host-1")["id"]
    disk = next(row["VDI"] for row in xo.data["vbds"] if row["VM"] == vm["id"] and row.get("VDI"))
    next(row for row in xo.data["vdis"] if row["id"] == disk)["size"] = 50 * 2**30
    assert go().counts["changed"] == 3
    assert history(db, "mail-2")[1:] == [
        ("changed", "Name", "mail", "mail-2"),
        ("changed", "CPUs", "4", "8"),
        ("changed", "Disk", "35 GiB", "50 GiB"),
        ("changed", "Disk xvda: details", "35 GiB on fast", "50 GiB on fast"),
        ("link removed", "Runs on", "host-2", ""),
        ("link added", "Runs on", "", "host-1"),
    ]
    assert ("link added", "Runs", "", "mail-2") in history(db, "host-1")


def test_switching_off_loses_nothing(go, db, xo):
    go()
    vm = xo.one("vms", "mail")
    vm |= {"power_state": "Halted", "$container": vm["$pool"], "addresses": {}, "os_version": {}}
    assert go().counts["changed"] == 0
    assert asset(db, "mail").shown["ip_address"] and ("Runs on", "host-2") in links(db, "mail")
    assert ["Power", "Halted"] in record(db, "mail").raw["facts"]


def test_ipv6_never_replaces_a_known_ipv4_address(go, db, xo):
    go()
    xo.one("vms", "mail")["addresses"] = {"0/ipv6/0": "2001:db8::5"}
    assert go().counts["changed"] == 0
    assert asset(db, "mail").shown["ip_address"] == "192.0.2.12, 198.51.100.13"


def test_a_disk_added_and_removed(go, db, xo):
    go()
    vm = xo.one("vms", "mail")
    sr = xo.one("srs", "slow")["id"]
    xo.data["vdis"].append({"id": "vdi-n", "$SR": sr, "name_label": "data", "size": 2**40})
    added = {"id": "vbd-n", "VM": vm["id"], "VDI": "vdi-n", "position": "1", "is_cd_drive": False}
    xo.data["vbds"].append(added)
    go()
    assert ("part added", "Disk xvdb", "", "data, 1 TiB on slow") in history(db, "mail")
    assert ("Stored on", "slow") in links(db, "mail")
    xo.data["vbds"].remove(added)
    go()
    assert history(db, "mail")[-2][:2] == ("part removed", "Disk xvdb")
    part = db.scalar(select(Component).where(Component.name == "xvdb", Component.model == "data"))
    assert part.removed_on and part.source_id


def test_the_same_disk_under_a_new_id_is_not_a_new_disk(go, db, xo):
    """Putting a virtual machine back to a snapshot makes its disks and cards anew."""
    go()
    vm = xo.one("vms", "mail")
    for name, key in (("vbds", "VM"), ("vifs", "$VM")):
        for row in xo.data[name]:
            if row[key] == vm["id"]:
                row["id"] = "new-" + row["id"]
    assert go().counts["changed"] == 0
    assert go().counts["changed"] == 0


def test_a_size_that_drifts_is_not_a_change_but_growth_is(go, db, xo):
    go()
    storage = xo.one("srs", "slow")
    first = storage["size"]
    for step in range(1, 4):  # small steps from where it was, not from the last one
        storage["size"] = int(first * (1 - 0.012 * step))
        assert go().counts["changed"] == 0
    storage["size"] = int(first * 0.9)
    assert go().counts["changed"] == 1
    assert asset(db, "slow").shown["capacity"] == "5.4 TiB"


# ---- gone, and back ----


def in_days(days: int) -> str:
    return (utcnow() + dt.timedelta(days=days)).date().isoformat()


@pytest.mark.parametrize(
    ("kind", "name"), [("vms", "mail"), ("srs", "slow"), ("networks", "desks"), ("hosts", "host-1")]
)
def test_what_is_only_missing_is_retired_after_fifteen_days(
    go, db, xo, source, days_pass, kind, name
):
    go()
    xo.remove(kind, name)
    for _ in range(3):
        assert go().counts["retired"] == 0
    # Until then it is shown as missing, with the day that it ends.
    (row,) = sources.outlook(db, source, UTC)
    assert row.record.missing_since and row.when == f"on {in_days(15)}"
    ((_, words),) = sources.problems(db, source, UTC)
    assert "1 item is no longer listed" in words and f"retired on {in_days(15)}." in words
    days_pass(14)
    assert go().counts["retired"] == 0
    days_pass(1)
    assert "at the next complete reading" in sources.outlook(db, source, UTC)[0].words
    assert go().counts["retired"] == 1
    gone = asset(db, name)
    assert gone.status == "retired"
    # With the day it was first missed.
    assert gone.periods[-1].removed_on == max(
        (utcnow() - dt.timedelta(days=15)).date(), gone.periods[-1].installed_on
    )
    assert go().counts["retired"] == 0


def test_the_first_reading_in_a_long_time_is_looked_at_twice(go, db, xo, days_pass):
    go()
    xo.remove("vms", "mail")
    go()
    days_pass(20)
    db.execute(update(SourceRecord).values(missing_runs=0))
    db.commit()
    assert go().counts["retired"] == 0
    assert go().counts["retired"] == 1


def test_a_number_of_days_counts_for_everything(go, db, xo, source, days_pass):
    source.settings = source.settings | {"retire_devices_after_days": 3}
    db.commit()
    go()
    xo.remove("vms", "mail"), xo.remove("hosts", "host-1")
    go(), go()
    days_pass(2)
    assert go().counts["retired"] == 0
    days_pass(1)
    assert go().counts["retired"] == 2


@pytest.mark.parametrize("before", [{"retire_devices_after_days": None}, {}])
def test_a_source_from_before_gets_fifteen_days(go, db, xo, source, days_pass, before):
    kept = {k: v for k, v in source.settings.items() if k != "retire_devices_after_days"}
    source.settings = kept | before
    db.commit()
    go()
    xo.remove("hosts", "host-1")
    go(), go()
    days_pass(14)
    assert go().counts["retired"] == 0
    days_pass(1)
    assert go().counts["retired"] == 1


def test_the_links_of_what_is_retired_stay(go, db, xo, days_pass):
    go()
    xo.remove("vms", "mail")
    go(), days_pass()
    assert go().counts["retired"] == 1
    # So where it ran is still known.
    assert ("Runs on", "host-2") in links(db, "mail")


@pytest.mark.parametrize(("kind", "name"), [("vms", "mail"), ("hosts", "host-1")])
def test_a_reported_deletion_is_retired_at_the_next_read(go, db, xo, source, kind, name):
    go()
    gone = xo.remove(kind, name)
    sync.note_deleted(db, source.id, gone["id"])
    db.commit()
    assert go().counts["retired"] == 1
    assert asset(db, name).periods[-1].removed_on == utcnow().date()


def test_a_wrong_report_of_a_deletion_does_nothing(go, db, xo, source):
    go()
    sync.note_deleted(db, source.id, record(db, "mail").external_id)
    db.commit()
    go()
    assert asset(db, "mail").status == "active"
    db.expire_all()
    assert record(db, "mail").delete_seen_at is None


def test_coming_back_starts_a_new_period(go, db, xo, days_pass):
    go()
    row = xo.remove("vms", "mail")
    go(), days_pass(), go()
    xo.data["vms"].append(row)
    assert go().counts["restored"] == 1
    mail = asset(db, "mail")
    assert mail.status == "active" and len(mail.periods) == 2
    assert mail.periods[0].removed_on and mail.periods[1].installed_assumed


def test_back_in_time_was_never_gone(go, db, xo, days_pass):
    go()
    row = xo.remove("vms", "mail")
    go(), go(), days_pass(14)
    xo.data["vms"].append(row)
    go()
    xo.data["vms"].remove(row)
    go(), go(), days_pass(14)
    assert go().counts["retired"] == 0 and len(asset(db, "mail").periods) == 1


def test_what_a_person_decided_is_not_undone(go, db, xo, settings, days_pass):
    go()
    day = utcnow().date()
    for name in ("mail", "desk"):
        ledger.retire(db, asset(db, name), PERSON, removed_on=day.isoformat(), today=day)
    db.commit()
    xo.remove("vms", "desk")
    go(), days_pass(), go()
    # Retired by hand though it is still there: stays retired.
    assert asset(db, "mail").status == "retired"
    # Put back by hand though it is gone there: stays in service.
    ledger.restore(db, asset(db, "desk"), PERSON, installed_on=day.isoformat(), today=day)
    db.commit()
    go(), days_pass(), go()
    assert asset(db, "desk").status == "active"


@pytest.mark.parametrize("fault", [403, 500, "junk", "cut"])
def test_a_failed_or_partial_read_retires_nothing(go, db, xo, fault):
    go()
    xo.remove("vms", "mail")
    xo.faults["vms"] = fault
    for _ in range(3):
        run = go()
        assert run.state == ("failed" if fault == "cut" else "partial") and not run.complete
        assert run.error and TOKEN not in run.error
    assert db.scalar(select(Asset).where(Asset.status == "retired")) is None
    assert db.scalar(select(SourceRecord).where(SourceRecord.missing_since.is_not(None))) is None


def test_unreachable_retires_nothing_and_says_so(go, db, xo, source):
    go()
    db.refresh(source)
    success = source.last_success_at
    xo.server.shutdown()
    xo.server.server_close()
    for _ in range(3):
        assert go().state == "failed"
    db.refresh(source)
    assert source.last_success_at == success
    assert "cannot be reached" in sources.problems(db, source, UTC)[0][1]
    assert db.scalar(select(Asset).where(Asset.status == "retired")) is None


def test_missing_disks_in_a_partial_read_are_not_removed(go, db, xo):
    go()
    xo.faults["vbds"] = 500
    assert go().counts["changed"] == 0
    assert db.scalar(select(Component).where(Component.removed_on.is_not(None))) is None


def test_a_pool_that_is_not_connected_keeps_everything(go, db, xo, source, settings, days_pass):
    go()
    for name in xo.data:
        if name not in ("servers", "users", "backup-jobs", "schedules"):
            xo.data[name].clear()
    for _ in range(3):
        run = go()
        assert run.counts["retired"] == 0 and "lists no pool" in run.error
        days_pass()
    waiting = sources.waiting(db, source.id)
    assert len(waiting) == 15 and {row.missing_runs for row in waiting} == {0}
    assert {row.when for row in sources.outlook(db, source, UTC)} == {""}
    # A person who knows better can still say so.
    done = sync.confirm_gone(db, source.id, [waiting[0].id], PERSON, settings)
    db.commit()
    assert done == 1 and len(sources.waiting(db, source.id)) == 14


def test_many_at_once_wait_for_a_person(go, db, xo, source, settings):
    go()
    for name in ("mail", "desk", "files", "build"):
        gone = xo.remove("vms", name)
        sync.note_deleted(db, source.id, gone["id"])
    db.commit()
    for _ in range(3):
        run = go()
        assert (run.counts["retired"], run.counts["held"]) == (0, 4)
    waiting = sources.waiting(db, source.id)
    assert [row.asset.name for row in waiting] == ["build", "desk", "files", "mail"]
    db.refresh(source)
    assert "4 items are no longer listed" in sources.problems(db, source, UTC)[0][1]
    sync.confirm_gone(db, source.id, [row.id for row in waiting], PERSON, settings)
    db.commit()
    assert asset(db, "mail").status == "retired"
    last = db.scalars(select(Change).order_by(Change.id.desc())).first()
    assert (last.actor, last.actor_kind) == ("someone", "user")
    assert not sources.waiting(db, source.id) and go().counts["held"] == 0


def test_many_that_are_only_missing_wait_for_a_person_too(go, db, xo, source, days_pass):
    go()
    for name in ("mail", "desk", "files", "build"):
        xo.remove("vms", name)
    go(), go()
    # That is said from the start, and no day is promised.
    rows = sources.outlook(db, source, UTC)
    assert len(rows) == 4 and {row.when for row in rows} == {""}
    assert all("Many disappeared at once" in row.words for row in rows)
    ((_, words),) = sources.problems(db, source, UTC)
    assert "4 items are" in words and "until someone confirms" in words
    days_pass()
    run = go()
    assert (run.counts["retired"], run.counts["held"]) == (0, 4)
    assert {row.words for row in sources.outlook(db, source, UTC)} == {rows[0].words}


def test_as_many_on_different_days_are_retired_in_turn(go, db, xo, source, days_pass):
    go()
    for name in ("mail", "desk", "files", "build"):
        xo.remove("vms", name)
        go(), go()
        days_pass(1)
    rows = {row.record.asset.name: row.when for row in sources.outlook(db, source, UTC)}
    assert rows["mail"] == f"on {in_days(11)}" and rows["build"] == f"on {in_days(14)}"
    ((_, words),) = sources.problems(db, source, UTC)
    assert "4 items are" in words and f"in turn, the first on {in_days(11)}." in words
    days_pass(11)
    for _ in range(4):
        assert go().counts["retired"] == 1
        days_pass(1)


def test_nothing_is_promised_for_a_source_that_is_turned_off(go, db, xo, source):
    go()
    xo.remove("vms", "mail")
    go(), go()
    source.enabled = False
    db.commit()
    (row,) = sources.outlook(db, source, UTC)
    assert not row.when and "turned off" in row.words
    assert sources.problems(db, source, UTC) == []


def test_the_day_is_that_of_the_time_zone(go, db, xo, source):
    go()
    xo.remove("vms", "mail")
    go(), go()
    late = dt.datetime(2030, 1, 1, 23, 30, tzinfo=UTC)
    db.execute(update(SourceRecord).where(SourceRecord.missing_runs > 0).values(missing_since=late))
    db.commit()
    db.expire_all()
    assert sources.outlook(db, source, UTC)[0].when == "on 2030-01-16"
    assert sources.outlook(db, source, ZoneInfo("Asia/Tokyo"))[0].when == "on 2030-01-17"


def test_a_backup_job_that_is_gone_just_leaves(go, db, xo):
    go()
    jobs = select(SourceRecord).where(SourceRecord.asset_id.is_(None))
    assert db.scalar(jobs).raw["name"] == "nightly"
    xo.data["backup-jobs"].clear()
    go()
    assert db.scalar(jobs) is None


# ---- a person's values ----


def test_a_persons_values_survive_and_can_be_dropped(go, db, xo):
    go()
    mail = asset(db, "mail")
    form = {"name": "Mail server", "memory": "16 GiB", "purpose": "Mail"}
    ledger.edit(db, mail, form, PERSON, revision=str(mail.revision))
    db.commit()
    xo.one("vms", "mail")["memory"]["dynamic"] = [2**32, 2**32]
    assert go().counts["changed"] == 0
    mail = asset(db, "Mail server")
    assert (mail.shown["memory"], mail.shown["purpose"]) == ("16 GiB", "Mail")
    origin = ledger.origins(mail)
    assert origin["memory"].source is None and origin["memory"].differs.value == "4 GiB"
    assert origin["cpus"].source.name == "Lab XO" and origin["purpose"].differs is None
    ledger.drop_own(db, mail, "memory", PERSON)
    db.commit()
    assert asset(db, "Mail server").shown["memory"] == "4 GiB"
    with pytest.raises(ledger.AssetError):
        ledger.drop_own(db, mail, "purpose", PERSON)


def test_only_the_dates_of_a_synced_part_can_be_corrected(go, db):
    go()
    part = db.scalar(select(Component).where(Component.name == "xvda"))
    day = utcnow().date()
    form = {"name": "other", "model": "other", "added_on": "2025-01-02"}
    ledger.edit_component(db, part, form, PERSON, today=day)
    assert (part.name, part.added_on, part.added_assumed) == ("xvda", dt.date(2025, 1, 2), False)
    with pytest.raises(ledger.AssetError, match="only a sync"):
        ledger.remove_component(db, part, PERSON, removed_on=day.isoformat(), today=day)
    link = db.scalar(select(Relationship))
    with pytest.raises(ledger.AssetError, match="only a sync"):
        ledger.remove_link(db, link, PERSON)


def test_odd_text_is_stored_without_harm(go, db, xo):
    vm = xo.one("vms", "mail")
    vm["name_label"] = "a\x00b\ud800<script>" + "x" * 2000
    vm["name_description"] = "line\nline"
    assert go().state == "ok"
    found = db.scalar(select(Asset).where(Asset.name.like("ab<script>%")))
    assert len(found.name) == 500


# ---- when ----


def test_one_request_waits_and_one_runs(db, source):
    assert sync.request(db, source.id, "request", "a")
    assert not sync.request(db, source.id, "event")
    db.commit()
    assert len(sync.claim(db)) == 1
    assert sync.request(db, source.id, "event")
    db.commit()
    assert sync.claim(db) == []


def test_what_is_due(go, db, xo, source):
    def due() -> str | None:
        return sync._why_due(db, source, utcnow() + ahead)

    ahead = dt.timedelta()
    assert due() == "schedule"
    go()
    assert due() is None
    ahead = dt.timedelta(minutes=59)
    assert due() is None
    ahead = dt.timedelta(minutes=61)
    assert due() == "schedule"
    xo.remove("vms", "mail")
    go()
    ahead = dt.timedelta(minutes=1)
    assert due() is None
    ahead = dt.timedelta(minutes=3)
    assert due() == "check"
    go()
    assert due() is None
    xo.token = "revoked"
    go()
    assert due() is None
    ahead = dt.timedelta(minutes=11)
    assert due() == "schedule"
    source.enabled = False
    db.commit()
    sync.queue_due(db)
    assert db.scalar(select(SyncRun).where(SyncRun.state == "queued")) is None


def test_what_was_cut_off_is_marked_and_does_not_block(db, source):
    sync.request(db, source.id, "schedule")
    db.commit()
    sync.claim(db)
    sync.abandon_running(db)
    db.commit()
    db.expire_all()
    assert db.scalar(select(SyncRun)).state == "failed"
    assert sync.request(db, source.id, "schedule")


def test_old_syncs_go_unless_the_history_needs_them(go, db, xo):
    go()  # added everything: the history refers to it
    go(), go()
    db.execute(update(SyncRun).values(finished_at=utcnow() - dt.timedelta(days=30)))
    sync.forget_old_runs(db)
    db.commit()
    assert db.scalars(select(SyncRun.id).order_by(SyncRun.id)).all() == [1, 3]


def test_an_unexpected_failure_is_reported_without_details(go, db, monkeypatch, caplog):
    def broken(*_: object, **__: object) -> None:
        raise RuntimeError("inside")

    monkeypatch.setattr(sync, "_links", broken)
    run = go()
    assert run.state == "failed" and "inside" not in run.error
    assert db.scalar(select(Asset)) is None  # nothing half written
    assert TOKEN not in caplog.text


def test_the_token_is_stored_nowhere_else(go, db, engine, xo):
    go()
    xo.token = "revoked"
    go()
    tables = ("sources", "sync_runs", "source_records", "audit_events", "credentials")
    with engine.connect() as conn:
        rows = [str(r) for t in tables for r in conn.execute(text(f"SELECT t::text FROM {t} t"))]
    assert "S3cret" not in "".join(rows)


# ---- the worker, live ----


def _until(condition, seconds: float = 15) -> None:
    end = time.monotonic() + seconds
    while not condition():
        assert time.monotonic() < end, "it did not happen in time"
        time.sleep(0.05)


def test_the_worker_follows_changes_as_they_happen(engine, settings, db, source, xo, monkeypatch):
    for name, seconds in (("QUIET", 0.2), ("LONGEST", 1.0), ("BETWEEN", 0.3)):
        monkeypatch.setattr(Listener, name, seconds)
    monkeypatch.setattr(Listener, "RETRY", (0.1,))
    syncs = Syncs(engine, settings)

    def happens(check) -> None:
        def look() -> bool:
            syncs.look()
            db.expire_all()
            return check()

        _until(look)

    def idle() -> bool:
        return not db.scalar(select(SyncRun).where(SyncRun.state.in_(("queued", "running"))))

    def status(name: str) -> str | None:
        found = asset(db, name)
        return found and found.status

    happens(lambda: status("mail") == "active" and source.live_since and idle())
    # Deleted while it listens: retired without waiting for a second read.
    xo.remove("vms", "mail", tell=True)
    happens(lambda: status("mail") == "retired")
    # New ones were seen to arrive as an update of something unknown.
    xo.data["vms"].append(xo.one("vms", "desk") | {"id": "new-vm", "name_label": "fresh"})
    xo.tell("update", {"id": "new-vm", "$subscription": "VM"})
    happens(lambda: status("fresh") == "active")
    # The line drops: it listens again, and reads everything because it may have missed some.
    xo.one("vms", "desk")["name_label"] = "desk-2"
    xo.drop_streams()
    happens(lambda: status("desk-2") == "active" and bool(xo._streams))
    # Another token means another listener; turned off means none.
    happens(idle)
    before = syncs._listeners[source.id]
    db.execute(update(Credential).values(changed_at=utcnow()))
    db.commit()
    syncs.look()
    assert syncs._listeners[source.id] is not before
    source.enabled = False
    db.commit()
    syncs.look()
    assert syncs._listeners == {}
    happens(idle)
