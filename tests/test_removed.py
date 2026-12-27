"""A source that was removed: what stays, what gives way to other sources, and adding the same
system again."""

from __future__ import annotations

import datetime as dt
from dataclasses import replace

import pytest
from sqlalchemy import func, select

from app import assets as ledger
from app import sources, sync
from app.assets import Actor, AssetError
from app.collectors.base import Observed, Part
from app.models import (
    Asset,
    AssetValue,
    AuditEvent,
    Change,
    Component,
    Credential,
    Relationship,
    Source,
    SourceRecord,
    SyncRun,
)
from tests.test_matching import CARD, SMBIOS, serial, there, thing
from tests.test_sync import asset, links

PERSON = Actor("someone")
TODAY = dt.date.today()
MAC = ("mac", CARD + "1")


@pytest.fixture
def read(engine, settings, db):
    """One real sync of this source."""

    def run(source: Source) -> None:
        sync.request(db, source.id, "request", "someone")
        db.commit()
        (run_id,) = sync.claim(db)
        sync.run(engine, settings, run_id)
        db.expire_all()
        run = db.get(SyncRun, run_id)
        assert run.state == "ok", run.error

    return run


def changes(db, action: str = "changed") -> list[tuple[str, str, str, str]]:
    rows = db.scalars(select(Change).where(Change.action == action).order_by(Change.id))
    return [(row.actor, row.subject, row.old_value, row.new_value) for row in rows]


def count(db, table) -> int:
    return db.scalar(select(func.count()).select_from(table))


# ---- removing ----


def test_what_it_recorded_stays(admin, editor, viewer, db, read, source):
    read(source)
    before = count(db, Asset), count(db, Change), count(db, SourceRecord)
    number = db.scalar(select(func.count()).where(Asset.status == "active"))
    for browser in (editor, viewer):
        assert browser.get("/sources/1/remove").status_code == 403
        assert browser.submit("/sources/1/remove").status_code == 403
    assert '"/sources/1/remove"' in admin.get("/sources/1").text
    page = admin.get("/sources/1/remove").text
    assert f"{number} things in service. They are not updated any more" in page
    assert "The stored login stays" in page and "deleted completely" not in page
    assert admin.submit("/sources/1/remove").headers["location"] == "/sources"
    db.expire_all()
    assert (count(db, Asset), count(db, Change), count(db, SourceRecord)) == before
    assert db.scalar(select(func.count()).where(Asset.status == "active")) == number
    assert db.scalar(select(AuditEvent).where(AuditEvent.event == "source removed"))
    for path in ("/sources", "/", "/export"):
        assert "Lab XO" not in viewer.get(path).text or path == "/", path
    assert "Lab XO" not in admin.get("/export").text
    # It opens from what it recorded, and says so. Nothing can be done with it.
    mail = asset(db, "mail")
    page = editor.get(f"/assets/{mail.id}").text
    assert 'Reported by <a href="/sources/1">Lab XO</a> <span class="badge">Removed' in page
    assert "This source was removed on" in page and "/sources/1/sync" not in page
    page = admin.get("/sources/1").text
    assert "is not read any more" in page
    for words in ("/sources/1/", "Turn off", "Turn on", "Sync now", "what=source:", "/logins/"):
        assert words not in page, words
    for path in ("edit", "test", "remove"):
        assert admin.get(f"/sources/1/{path}").status_code == 404
    for path in ("edit", "test", "sync", "enabled", "remove"):
        assert admin.submit(f"/sources/1/{path}", enabled="yes").status_code == 404
    # The login is there, and is not in use.
    login = db.scalar(select(Credential.id))
    assert admin.submit(f"/logins/{login}/delete").status_code == 303


def test_it_is_never_read_again(db, source, read, remove, xo):
    read(source)
    sync.request(db, source.id, "request", "someone")
    remove(source)
    assert not db.scalar(select(SyncRun).where(SyncRun.state == "queued"))
    sync.queue_due(db)
    db.commit()
    assert sync.claim(db) == []
    assert sources.problems(db, source, dt.UTC) == []


def test_it_can_be_removed_while_it_is_read(db, make, reads, engine, settings, say, remove):
    source = make("a")
    say(source, thing("box", MAC))

    class Removes(dict):
        def __getitem__(self, key):
            # Someone removes it in the middle of the reading.
            with sync.Session(engine) as other:
                sources.remove(other, other.get(Source, key), PERSON)
                other.commit()
            return super().__getitem__(key)

    listing = replace(reads[source.id], objects=[thing("renamed", MAC), thing("new", key="2")])
    gone = Removes({source.id: listing})
    sync.request(db, source.id, "request", "someone")
    db.commit()
    (run_id,) = sync.claim(db)
    reads.clear()
    sources.collector(source).read = lambda key: gone[key]
    sync.run(engine, settings, run_id)
    db.expire_all()
    run = db.get(SyncRun, run_id)
    assert (run.state, run.error) == ("failed", "The source was removed.")
    assert [one.name for one in there(db)] == ["box"]


def test_the_name_is_free_again(db, make, say, remove, admin):
    old = make("a", "discovery", ranges="192.0.2.0/30")
    old.kind = "device"
    say(old, thing("box", MAC))
    remove(old)
    make("a")
    assert [one.name for one in db.scalars(sources.listed())] == ["a"]
    assert old.name == "a" and old.removed_at


def test_what_never_recorded_anything_is_deleted(db, make, remove):
    assert remove(make("a")) is False
    assert count(db, Source) == 0


# ---- another source ----


def test_the_other_source_is_shown(db, make, say, remove, viewer):
    best, other = make("best"), make("other")
    best.rank = 1
    disk = Part("d", "disk", "SSD", serial_number="S1")
    say(best, thing("box", MAC, fields={"os": "Old", "model": "M1"}, parts=[disk]))
    say(other, thing("box", MAC, fields={"os": "New"}, parts=[replace(disk, name="NVMe")]))
    (one,) = there(db)
    assert one.shown["os"] == "Old"
    assert sources.only_there(db, best) == 0
    remove(best)
    (one,) = there(db)
    # Only what nobody else says is still from it.
    assert (one.shown["os"], one.shown["model"]) == ("New", "M1")
    assert changes(db)[-1] == ("someone", "Operating system", "Old", "New")
    shown, left_out = ledger.parts_to_show(one, people=False)
    assert [part.name for part in shown] == ["NVMe"] and left_out == {}
    # Both say it is there, and only one of them still knows.
    page = viewer.get(f"/assets/{one.id}").text
    assert "Reported by" in page and "/sources/1" not in page.split("Reported by")[1][:80]
    # When the other one stops saying it, the older word does not come back.
    say(other, thing("box", MAC, parts=[disk]))
    assert "os" not in there(db)[0].shown


def test_the_cables_and_hosts_of_the_other_source(db, make, say, remove):
    old, new = make("old", "xo", url="https://a.example.com"), make("new", "proxmox")
    hosts = [thing(name, serial(name), key=name) for name in ("one", "two")]
    vm = thing("vm", SMBIOS, key="vm", kind="vm")
    say(old, *hosts, replace(vm, links={("runs_on", "one")}))
    say(new, *hosts, replace(vm, links={("runs_on", "two")}))
    remove(old)
    assert links(db, "vm") == [("Runs on", "two")]
    assert changes(db, "link removed")
    # It moves on, and what the removed one said does not hold it back.
    say(new, *hosts, replace(vm, links={("runs_on", "one")}))
    assert links(db, "vm") == [("Runs on", "one")]


def test_it_moves_after_the_removal(db, make, say, remove):
    old, new = make("old", "xo", url="https://a.example.com"), make("new", "proxmox")
    hosts = [thing(name, serial(name), key=name) for name in ("one", "two")]
    vm = thing("vm", SMBIOS, key="vm", kind="vm", links={("runs_on", "one")})
    say(old, *hosts, vm)
    say(new, *hosts, vm)
    remove(old)
    say(new, *hosts, replace(vm, links={("runs_on", "two")}))
    assert links(db, "vm") == [("Runs on", "two")]


def test_what_was_retired_is_back_when_another_source_finds_it(db, make, say, remove):
    old = make("old")
    say(old, thing("box", MAC, serial("A1")))
    ledger.retire(db, there(db)[0], PERSON, removed_on=TODAY.isoformat(), today=TODAY)
    db.commit()
    remove(old)
    say(make("new"), thing("box", MAC, serial("A1")))
    (one,) = there(db)
    assert one.status == "active"


# ---- by hand ----


def test_parts_and_links_can_be_corrected_by_hand(db, make, say, remove, editor):
    source = make("a", "xo", url="https://a.example.com")
    host = thing("host", serial("H"), key="h", parts=[Part("d", "disk", "SSD")])
    say(source, host, thing("vm", SMBIOS, key="vm", kind="vm", links={("runs_on", "h")}))
    link, part = db.scalar(select(Relationship)), db.scalar(select(Component))
    with pytest.raises(AssetError):
        ledger.remove_link(db, link, PERSON)
    with pytest.raises(AssetError):
        ledger.remove_component(db, part, PERSON, removed_on="", today=TODAY)
    remove(source)
    url = f"/assets/{link.from_id}/links/{link.id}/remove"
    assert url in editor.get(f"/assets/{link.from_id}").text
    assert editor.submit(url).status_code == 303
    page = editor.get(f"/assets/{part.asset_id}/parts/{part.id}").text
    assert "Mark as removed" in page and " disabled>" not in page
    url = f"/assets/{part.asset_id}/parts/{part.id}/remove"
    assert editor.submit(url, removed_on=TODAY.isoformat()).status_code == 303
    db.expire_all()
    assert not db.scalar(select(Relationship)) and db.scalar(select(Component)).removed_on


def test_what_was_missing_can_still_be_retired(db, make, say, remove, editor):
    source = make("a", "xo", url="https://a.example.com")
    say(source, thing("one", serial("1"), key="1"), thing("two", serial("2"), key="2"))
    for _ in range(2):
        say(source, thing("one", serial("1"), key="1"))
    remove(source)
    row = db.scalar(select(SourceRecord).where(SourceRecord.missing_since.is_not(None)))
    assert "Nothing, because this source was removed" in editor.get("/sources/1").text
    assert editor.submit("/sources/1/confirm", **{f"row_{row.id}": "yes"}).status_code == 303
    db.expire_all()
    assert asset(db, "two").status == "retired" and asset(db, "one").status == "active"


# ---- added again ----


def test_the_same_system_goes_on_where_it_stopped(
    db,
    source,
    read,
    remove,
    xo,
    viewer,
):
    read(source)
    before = {table: count(db, table) for table in (Asset, AssetValue, Component, Relationship)}
    db.execute(sync.update(Component).values(added_on=dt.date(2020, 1, 1)))
    db.commit()
    form = {"name": "Lab XO", "url": xo.url, "interval_minutes": "60"}
    form["credential_id"] = str(source.credential_id)
    remove(source)
    lines_before = count(db, Change)
    again = sources.create(db, "xo", form)
    db.commit()
    read(again)
    assert {table: count(db, table) for table in before} == before
    assert count(db, Change) == lines_before, "nothing changed there"
    assert set(db.scalars(select(Component.added_on))) == {dt.date(2020, 1, 1)}
    assert set(db.scalars(select(Component.source_id))) == {again.id}
    page = viewer.get(f"/assets/{asset(db, 'mail').id}").text
    assert "Removed</span>" not in page and f"/sources/{again.id}" in page


def test_what_is_not_there_any_more_stays_for_a_person(db, make, say, remove):
    old = make("a", "xo", url="https://a.example.com")
    one, two = thing("one", serial("1"), key="1"), thing("two", serial("2"), key="2")
    say(old, one, two)
    remove(old)
    new = make("a", "xo", url="https://a.example.com")
    say(new, one)
    say(new, one)
    assert [(x.name, x.status) for x in there(db)] == [("one", "active"), ("two", "active")]
    assert asset(db, "two").values[0].source_id == old.id


def test_what_was_retired_since_is_put_back(db, make, say, remove):
    old = make("a", "xo", url="https://a.example.com")
    one = thing("one", serial("1"), key="1")
    say(old, one)
    remove(old)
    ledger.retire(db, there(db)[0], PERSON, removed_on=TODAY.isoformat(), today=TODAY)
    db.commit()
    say(make("a", "xo", url="https://a.example.com"), one)
    assert [(x.name, x.status) for x in there(db)] == [("one", "active")]


def test_another_system_is_not_taken_for_it(db, make, say, remove):
    old = make("a", "proxmox", host="192.0.2.1", port=8006)
    say(old, thing("one", serial("1"), key="1"))
    remove(old)
    # The same ID there, for another thing, at another address.
    new = make("b", "proxmox", host="192.0.2.2", port=8006)
    say(new, thing("else", serial("2"), key="1"))
    assert [x.name for x in there(db)] == ["one", "else"]
    # Nor at the same address, when the thing itself says otherwise.
    remove(new)
    say(make("c", "proxmox", host="192.0.2.2", port=8006), thing("third", serial("3"), key="1"))
    assert [x.name for x in there(db)] == ["one", "else", "third"]


def test_networks_and_storage_go_on_too(db, make, say, remove):
    has = {("connected_to", "self")}
    more = [
        Observed("network:eno1", "network", "eno1", fields={"name": "eno1"}, links=has),
        Observed("pool:tank", "storage", "tank", fields={"name": "tank"}, links=has),
    ]
    old = make("a", host="192.0.2.1")
    say(old, thing("box", MAC), *more)
    names = [x.name for x in there(db)]
    remove(old)
    # The address changed, and it is known by its card.
    say(make("a", host="192.0.2.9"), thing("box", MAC), *more)
    assert [x.name for x in there(db)] == names and len(names) == 3


def test_a_source_of_another_kind_is_joined(db, make, say, remove):
    old = make("a")
    say(old, thing("box", MAC, serial("A1"), fields={"os": "Old"}))
    remove(old)
    say(make("console", "unifi", url="https://192.0.2.1"), thing("ap", MAC, serial("A1"), key="x"))
    (one,) = there(db)
    assert one.shown["name"] == "ap" and one.shown["os"] == "Old"


def test_added_again_twice(db, make, say, remove):
    for _ in range(3):
        source = make("a", "xo", url="https://a.example.com")
        say(source, thing("one", serial("1"), key="1"))
        remove(source)
    assert [x.name for x in there(db)] == ["one"] and count(db, Source) == 3
    assert count(db, SourceRecord) == 1
