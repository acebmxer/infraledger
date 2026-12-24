"""The same thing from more than one source: what is joined, what is asked, and undoing it."""

from __future__ import annotations

import datetime as dt
from contextlib import nullcontext
from types import SimpleNamespace

import pytest
from sqlalchemy import select

from app import assets as ledger
from app import matching, sources, sync
from app.assets import Actor, AssetError
from app.collectors.base import Listing, Neighbour, Observed, Part, Table
from app.collectors.values import serial_key
from app.models import (
    Asset,
    AssetPair,
    Change,
    Component,
    Join,
    Relationship,
    Source,
    SourceRecord,
    SyncRun,
)
from app.security import utcnow

PERSON = Actor("someone")
TODAY = dt.date(2026, 12, 1)
# Of a real maker, so not chosen by software.
CARD = "3c:ec:ef:00:00:0"
SOFT = "02:00:00:00:00:0"


def serial(number: str, maker: str = "Dell Inc.") -> tuple[str, str]:
    return ("serial", serial_key(maker, number))


@pytest.fixture
def reads(monkeypatch) -> dict[int, Listing]:
    """What each source reports, by its ID, in place of a real connection."""
    said: dict[int, Listing] = {}
    monkeypatch.setattr(sources, "open_client", lambda db, source, _: nullcontext(source.id))
    fake = SimpleNamespace(read=lambda source_id: said[source_id])
    monkeypatch.setattr(sources, "collector", lambda source: fake)
    return said


@pytest.fixture
def make(db):
    def add(name: str, kind: str = "ssh", **settings: object) -> Source:
        settings = {"interval_minutes": 60, "host": name, "port": 22} | settings
        source = Source(
            name=name, kind=kind, rank=sources.KINDS[kind].rank, settings=settings, status={}
        )
        db.add(source)
        db.commit()
        return source

    return add


@pytest.fixture
def say(engine, settings, db, reads):
    """One sync in which this source reports exactly these."""

    def run(source: Source, *objects: Observed, complete: bool = True) -> SyncRun:
        reads[source.id] = Listing(list(objects), complete=complete, scopes={""})
        sync.request(db, source.id, "request", "someone")
        db.commit()
        (run_id,) = sync.claim(db)
        sync.run(engine, settings, run_id)
        db.expire_all()
        run = db.get(SyncRun, run_id)
        assert run.state != "failed", run.error
        return run

    return run


def thing(name: str, *identifiers: tuple[str, str], key: str = "self", **more) -> Observed:
    fields = {"name": name} | more.pop("fields", {})
    kind = more.pop("kind", "device")
    return Observed(key, kind, name, fields=fields, identifiers=set(identifiers), **more)


def there(db) -> list[Asset]:
    query = select(Asset).where(Asset.status != "joined").order_by(Asset.id)
    return list(db.scalars(query.execution_options(populate_existing=True)))


def pairs(db) -> list[tuple[str, str, str]]:
    return [(p.first.name, p.second.name, p.reason) for p in matching.open_pairs(db)]


def history(db, asset: Asset) -> list[tuple[str, str, str]]:
    rows = db.scalars(
        select(Change).where(Change.asset_id.in_(ledger.family(db, asset.id))).order_by(Change.id)
    )
    return [(row.action, row.subject, row.new_value) for row in rows]


# ---- what is the same, and what is not ----

SMBIOS = ("smbios", "4c4c4544-0000-0000-0000-000000000001")
OTHER = ("smbios", "4c4c4544-0000-0000-0000-000000000002")


@pytest.mark.parametrize(
    ("one", "two", "joined", "asked"),
    [
        # What a thing is known by
        ([SMBIOS], [SMBIOS], True, ""),
        ([serial("ABC1")], [serial("abc1", "DELL")], True, ""),
        ([serial("ABC1")], [serial("ABC1", "Supermicro")], False, ""),
        ([("mac", CARD + "1")], [("mac", CARD + "1")], True, ""),
        ([("mac", CARD + "1"), ("mac", CARD + "2")], [("mac", CARD + "1")], True, ""),
        # A card that went from one machine into another
        (
            [("mac", CARD + n) for n in "123456"],
            [("mac", CARD + n) for n in "6789a"],
            False,
            "Same network card",
        ),
        # The mainboard says otherwise
        ([SMBIOS, serial("ABC1")], [OTHER, serial("ABC1")], False, "Same maker and serial number"),
        ([SMBIOS, ("mac", CARD + "1")], [OTHER, ("mac", CARD + "1")], False, "Same network card"),
        ([serial("A"), ("mac", CARD + "1")], [("mac", CARD + "1")], True, ""),
        # Addresses that software chose, or that many devices use
        ([("mac", SOFT + "1")], [("mac", SOFT + "1")], False, ""),
        ([("mac", "00:00:5e:00:01:01")], [("mac", "00:00:5e:00:01:01")], False, ""),
        ([], [], False, ""),
    ],
)
def test_two_devices(db, make, say, one, two, joined, asked):
    say(make("a"), thing("left", *one))
    say(make("b"), thing("right", *two))
    assert len(there(db)) == (1 if joined else 2)
    assert pairs(db) == ([("left", "right", asked)] if asked else [])


@pytest.mark.parametrize(
    "number", ["To Be Filled By O.E.M.", "System Serial Number", "Default string", "0123456789", ""]
)
def test_a_placeholder_is_no_serial_number(number):
    assert serial_key("ASUS", number) == ""


def test_things_of_two_kinds_are_never_the_same(db, make, say):
    say(make("a"), thing("x", ("mac", CARD + "1")))
    say(make("b"), thing("x", ("mac", CARD + "1"), kind="vm"))
    assert len(there(db)) == 2 and pairs(db) == []


def test_cloned_machines_stay_apart(db, make, say):
    xo = make("xo", "xo", url="https://xo.example.com")
    clone = ("mac", "00:16:3e:00:00:01")
    say(
        xo,
        thing("web", ("uuid", "u-1"), clone, key="1", kind="vm"),
        thing("web-copy", ("uuid", "u-2"), clone, key="2", kind="vm"),
    )
    # The card alone does not say which of them this is; the ID does.
    say(make("a"), thing("web", clone, kind="vm", key="self"))
    assert [asset.name for asset in there(db)] == ["web", "web-copy", "web"]
    assert pairs(db) == [("web", "web", "Same name")]
    say(make("b"), thing("inside", ("uuid", "u-2"), clone, kind="vm"))
    names = {asset.name: asset for asset in there(db)}
    assert "inside" not in names and len(names["web-copy"].values) == 2


def test_a_device_that_three_sources_read_is_one(db, make, say):
    for name in "abc":
        say(make(name), thing(name, serial("ABC1")))
    (one,) = there(db)
    assert one.name == "a" and len(one.values) == 3


def test_a_serial_number_that_does_not_tell_apart_only_asks(db, make, say):
    say(make("a"), thing("a", serial("ABC1"), SMBIOS))
    say(make("b"), thing("b", serial("ABC1"), OTHER))
    say(make("c"), thing("c", serial("ABC1")))
    assert len(there(db)) == 3
    assert [row[:2] for row in pairs(db)] == [("a", "b"), ("a", "c"), ("b", "c")]


def test_one_source_that_lists_both_knows_them_apart(db, make, say):
    xo = make("xo", "xo", url="https://xo.example.com")
    say(xo, thing("x", serial("A"), key="1"), thing("x", serial("A"), key="2"))
    assert len(there(db)) == 2 and pairs(db) == []


@pytest.mark.parametrize(
    ("one", "two", "asked"),
    [
        ({"name": "nas.example.com"}, {"name": "NAS1"}, []),
        ({"name": "vault.example.com"}, {"name": "VAULT"}, ["Same name"]),
        ({"name": "localhost"}, {"name": "localhost"}, []),
        ({"name": "192.0.2.1"}, {"name": "192.0.2.1"}, []),
        ({"name": "a1", "ip_address": "192.0.2.1"}, {"name": "b1", "ip_address": "192.0.2.1"}, 1),
    ],
)
def test_a_name_or_address_only_asks(db, make, say, one, two, asked):
    say(make("a"), thing(one["name"], fields=one))
    say(make("b"), thing(two["name"], fields=two))
    assert len(there(db)) == 2
    assert [row[2] for row in pairs(db)] == (["Same IP address"] if asked == 1 else asked)


def test_what_was_typed_by_hand_is_found_again(db, make, say, settings):
    given = {"name": "box", "manufacturer": "Dell", "serial_number": "abc1", "notes": "top shelf"}
    ledger.create(db, "device", given, PERSON, installed_on="2020-05-01", today=TODAY)
    ledger.create(db, "device", {"name": "spare"}, PERSON, installed_on="", today=TODAY)
    db.commit()
    say(make("a"), thing("box.example.com", serial("ABC1"), fields={"model": "R640"}))
    box, _ = there(db)
    # A person's own words stay, and the source adds to them.
    assert box.shown["name"] == "box" and box.shown["notes"] == "top shelf"
    assert box.shown["model"] == "R640"
    assert box.periods[0].installed_on == dt.date(2020, 5, 1)
    assert history(db, box)[-2:] == [
        ("joined", "Same maker and serial number", "box.example.com"),
        ("changed", "Model", "R640"),
    ]


def test_networks_and_storage_only_ask_when_one_is_typed(db, make, say):
    xo = make("xo", "xo", url="https://xo.example.com")
    second = make("xo2", "xo", url="https://xo2.example.com")
    say(xo, thing("LAN", key="1", kind="network"))
    say(second, thing("LAN", key="1", kind="network"))
    assert pairs(db) == []
    ledger.create(db, "network", {"name": "lan"}, PERSON, installed_on="", today=TODAY)
    db.commit()
    say(xo, thing("LAN", key="1", kind="network"))
    assert [row[2] for row in pairs(db)] == ["Same name", "Same name"]


def test_a_retired_device_that_turns_up_elsewhere_is_put_back(db, make, say):
    first = make("a")
    say(first, thing("box", serial("ABC1")))
    asset = there(db)[0]
    ledger.sync_retire(db, asset, PERSON, removed=utcnow().date(), today=utcnow().date())
    db.scalar(select(SourceRecord)).gone_at = utcnow()
    db.commit()
    say(make("b"), thing("box", serial("ABC1")))
    (asset,) = there(db)
    assert asset.status == "active" and len(asset.periods) == 2
    assert [row[0] for row in history(db, asset)][:3] == ["created", "retired", "created"]


def test_a_host_that_was_installed_again_is_asked_about(db, make, say):
    xo = make("xo", "xo", url="https://xo.example.com")
    say(xo, thing("host", ("uuid", "u-1"), serial("ABC1"), key="u-1"))
    say(xo, thing("host", ("uuid", "u-2"), serial("ABC1"), key="u-2"))
    ((_, _, why),) = pairs(db)
    assert why == "Same maker and serial number"
    old, new = there(db)
    kept = ledger.join(db, old, new, PERSON, reason="", today=TODAY)
    db.commit()
    # The one that is still listed has to be the one that stays.
    assert kept.id == new.id and history(db, kept)[0][0] == "created"
    assert say(xo, thing("host", ("uuid", "u-2"), serial("ABC1"), key="u-2")).counts["added"] == 0
    assert len(there(db)) == 1 and pairs(db) == []


# ---- joining and taking apart ----


def state(db, asset: Asset) -> tuple:
    db.refresh(asset)
    db.expire(asset)
    parts = sorted((p.kind, p.name, p.source_id or 0, str(p.removed_on)) for p in asset.components)
    links = sorted((words, other.name) for _, words, other in ledger.links_of(db, asset))
    dates = [(p.installed_on, p.installed_assumed, p.removed_on) for p in asset.periods]
    values = sorted((v.field, v.source_id or 0, v.value) for v in asset.values)
    return asset.status, dict(asset.shown), values, parts, links, dates


def test_undoing_a_join_gives_back_exactly_what_was_there(db, make, say):
    xo = make("xo", "xo", url="https://xo.example.com")
    ssh = make("box")
    say(
        xo,
        thing("host", ("uuid", "u-1"), key="1", links={("connected_to", "2")}),
        thing("LAN", key="2", kind="network"),
    )
    say(ssh, thing("box", key="self", parts=[Part("sda", "disk", "sda", serial_number="S1")]))
    host, lan, box = there(db)
    ledger.edit(db, box, {"notes": "mine", "name": "box"}, PERSON, revision=str(box.revision))
    ledger.add_component(db, box, {"kind": "disk", "name": "spare"}, PERSON, today=TODAY)
    ledger.add_link(db, box, lan, "part_of", PERSON)
    ledger.add_link(db, box, host, "related_to", PERSON)
    ledger.correct_dates(
        db, box, box.periods[0].id, PERSON, installed_on="2019-01-01", removed_on="", today=TODAY
    )
    db.commit()
    before = state(db, host), state(db, box)

    kept = ledger.join(db, box, host, PERSON, reason="", today=TODAY)
    db.commit()
    assert kept.id == host.id and state(db, box)[0] == "joined"
    _, shown, _, parts, links, dates = state(db, host)
    assert shown["notes"] == "mine" and shown["name"] == "host"
    assert [p[1] for p in parts] == ["sda", "spare"]
    assert links == [("Connected to", "LAN"), ("Part of", "LAN")]
    assert dates == [(dt.date(2019, 1, 1), False, None)]
    # Every sync goes to the one that stays, and nothing is reported as new.
    run = say(ssh, thing("box", key="self", parts=[Part("sda", "disk", "sda", serial_number="S1")]))
    assert (run.counts["added"], run.counts["changed"]) == (0, 0)

    ledger.separate(db, db.scalar(select(Join)), PERSON)
    db.commit()
    assert (state(db, host), state(db, box)) == before
    told = history(db, host)
    assert ("joined", "", "box") in told and ("separated", "", "box") in told
    assert history(db, box)[-1] == ("separated", "", "host")
    # Two things now, whatever they share.
    say(ssh, thing("host", ("uuid", "u-1"), key="self"))
    assert len(there(db)) == 3 and pairs(db) == []


def test_what_a_source_reported_since_goes_along_when_taken_apart(db, make, say):
    one, two = make("a"), make("b")
    say(one, thing("a", SMBIOS))
    say(two, thing("b", SMBIOS, fields={"os": "Debian 13"}))
    say(two, thing("b", SMBIOS, fields={"os": "Debian 14"}, parts=[Part("sda", "disk", "sda")]))
    (kept,) = there(db)
    assert kept.shown["os"] == "Debian 14" and len(kept.components) == 1
    ledger.separate(db, db.scalar(select(Join)), PERSON)
    db.commit()
    first, second = there(db)
    assert "os" not in first.shown and second.shown == {"name": "b", "os": "Debian 14"}
    assert first.components == [] and len(second.components) == 1


def test_three_in_a_row_and_taking_the_middle_one_out(db, make, say):
    one, two, three = make("a"), make("b"), make("c")
    say(two, thing("b", serial("ABC1")))
    say(three, thing("c", serial("ABC1")))
    say(one, thing("a", serial("ABC1")))
    (kept,) = there(db)
    assert len(kept.values) == 3
    ledger.separate(db, db.scalar(select(Join).order_by(Join.id)), PERSON)
    db.commit()
    assert len(there(db)) == 2
    for source, name in ((two, "b"), (three, "c"), (one, "a")):
        say(source, thing(name, serial("ABC1")))
    # Also not joined again by way of the third.
    assert len(there(db)) == 2


def test_what_cannot_be_joined_says_why(db, make, say):
    xo = make("xo", "xo", url="https://xo.example.com")
    say(xo, thing("x", key="1"), thing("y", key="2"), thing("v", key="3", kind="vm"))
    x, y, v = there(db)
    for pair, words in (((x, y), "xo lists both"), ((x, v), "same kind"), ((x, x), "already one")):
        with pytest.raises(AssetError, match=words):
            ledger.join(db, *pair, PERSON, reason="", today=TODAY)


def test_links_follow_to_the_one_that_stays(db, make, say):
    xo = make("xo", "xo", url="https://xo.example.com")
    vm = thing("vm", key="2", kind="vm", links={("runs_on", "1")})
    say(make("a"), thing("box", SMBIOS))
    say(xo, thing("host", SMBIOS, key="1"), vm)
    box = there(db)[0]
    assert [(w, o.name) for _, w, o in ledger.links_of(db, box)] == [("Runs", "vm")]
    assert say(xo, thing("host", SMBIOS, key="1"), vm).counts["changed"] == 0
    assert len(db.scalars(select(Relationship)).all()) == 1


# ---- one device per source ----


def test_another_device_at_the_same_address_is_a_new_one(db, make, say):
    source = make("a")
    say(source, thing("old", serial("A"), parts=[Part("sda", "disk", "sda")]))
    say(source, thing("new", serial("B")))
    old, new = there(db)
    assert (old.name, new.name) == ("old", "new") and old.status == new.status == "active"
    # Whether the old one still exists, only a person knows.
    (row,) = sync.waiting(db, source.id)
    assert row.asset_id == old.id and "Another device" in sync.why_waiting(row)
    say(source, thing("new", serial("B")))
    assert len(sync.waiting(db, source.id)) == 1 and len(there(db)) == 2


def test_a_device_that_moved_to_another_address_is_still_one(db, make, say):
    first, second = make("a"), make("b")
    say(first, thing("box", serial("A")))
    say(first, thing("other", serial("B")))
    say(second, thing("box", serial("A")))
    box, other = there(db)
    assert (box.name, other.name) == ("box", "other")
    assert len(db.scalars(select(Join)).all()) == 1
    say(first, thing("other", serial("B")))
    assert sync.waiting(db, first.id) == [] and there(db)[0].status == "active"


def test_a_new_network_card_does_not_make_a_new_device(db, make, say):
    source = make("a")
    say(source, thing("box", serial("A"), ("mac", CARD + "1")))
    say(source, thing("box", serial("A"), ("mac", CARD + "2")))
    say(source, thing("box", ("mac", CARD + "2")))
    assert len(there(db)) == 1
    say(source, thing("box", ("mac", CARD + "3")))
    assert len(there(db)) == 2


def test_a_swapped_part_shows_in_the_history(db, make, say):
    source = make("a")
    disk = {"kind": "disk", "name": "sda", "model": "X100"}
    say(source, thing("box", serial("A"), parts=[Part("s1", serial_number="S1", **disk)]))
    say(source, thing("box", serial("A"), parts=[Part("s2", serial_number="S2", **disk)]))
    (box,) = there(db)
    assert [(p.serial_number, bool(p.removed_on)) for p in box.components] == [
        ("S1", True),
        ("S2", False),
    ]
    assert [row[0] for row in history(db, box)] == ["created", "part added", "part removed"]


def test_a_serial_number_that_could_be_read_later_is_the_same_part(db, make, say):
    source = make("a")
    say(source, thing("box", serial("A"), parts=[Part("sda", "disk", "sda", model="X100")]))
    better = Part("sda:S1", "disk", "sda", model="X100", serial_number="S1")
    say(source, thing("box", serial("A"), parts=[better]))
    (part,) = db.scalars(select(Component)).all()
    assert part.removed_on is None and part.serial_number == "S1"


def test_parts_that_two_sources_see_are_shown_and_told_once(db, make, say):
    good, other = make("ssh"), make("snmp", "snmp")
    say(good, thing("box", SMBIOS, parts=[Part("1", "nic", "eth0")]))
    say(other, thing("box", SMBIOS, parts=[Part("1", "nic", "eth0"), Part("2", "psu", "PSU 1")]))
    (box,) = there(db)
    parts, left_out = ledger.parts_to_show(box)
    assert [(p.kind, p.source_id) for p in parts] == [("nic", good.id), ("psu", other.id)]
    assert left_out == {"nic": {other.id}}
    before = len(history(db, box))
    say(good, thing("box", SMBIOS, parts=[Part("1", "nic", "eth0"), Part("3", "nic", "eth1")]))
    say(
        other,
        thing(
            "box",
            SMBIOS,
            parts=[Part("1", "nic", "eth0"), Part("3", "nic", "eth1"), Part("2", "psu", "PSU 1")],
        ),
    )
    assert len(history(db, box)) == before + 1


# ---- what another source still sees ----


def test_what_another_source_still_sees_is_not_retired(db, make, say):
    xo = make("xo", "xo", url="https://xo.example.com")
    ssh = make("vm")
    vm = ("uuid", "u-1")
    say(xo, thing("vm", vm, key="u-1", kind="vm"), thing("x", key="2", kind="vm"))
    say(ssh, thing("vm", vm, kind="vm"))
    say(xo, thing("x", key="2", kind="vm"))
    say(ssh, thing("vm", vm, kind="vm"))
    say(xo, thing("x", key="2", kind="vm"))
    say(xo, thing("x", key="2", kind="vm"))
    assert there(db)[0].status == "active" and sync.waiting(db, xo.id) == []
    # Turned off, that source says nothing any more.
    db.get(Source, ssh.id).enabled = False
    db.commit()
    say(xo, thing("x", key="2", kind="vm"))
    assert there(db)[0].status == "retired"


def test_found_addresses_are_kept_for_a_while(db, make, say):
    source = make("net", "discovery", ranges="192.0.2.0/24")
    say(source, Observed("192.0.2.1", "found", "192.0.2.1"), Observed("192.0.2.2", "found", "b"))
    say(source, Observed("192.0.2.1", "found", "192.0.2.1"))
    rows = db.scalars(select(SourceRecord).order_by(SourceRecord.id)).all()
    assert [bool(row.missing_since) for row in rows] == [False, True] and there(db) == []
    rows[1].last_seen_at -= dt.timedelta(days=31)
    db.commit()
    say(source, Observed("192.0.2.1", "found", "192.0.2.1"))
    assert len(db.scalars(select(SourceRecord)).all()) == 1


# ---- cables ----


def test_a_neighbour_that_is_known_becomes_a_link(db, make, say):
    a, b = make("a", "snmp"), make("b", "snmp")
    left = {"identifiers": frozenset({("mac", CARD + "1")})}
    right = {"identifiers": frozenset({("mac", CARD + "2")})}
    say(a, thing("left", ("mac", CARD + "1"), neighbours=[Neighbour("1", "right", "8", **right)]))
    say(b, thing("right", ("mac", CARD + "2"), neighbours=[Neighbour("8", "left", "1", **left)]))
    say(a, thing("left", ("mac", CARD + "1"), neighbours=[Neighbour("1", "right", "8", **right)]))
    one, two = there(db)
    assert [(w, o.name) for _, w, o in ledger.links_of(db, one)] == [("Connected to", "right")]
    assert [(w, o.name) for _, w, o in ledger.links_of(db, two)] == [("Connected to", "left")]
    # The other end is switched off: the cable is still there.
    say(a, thing("left", ("mac", CARD + "1"), quiet_ports={"1"}))
    assert len(ledger.links_of(db, one)) == 1
    told = [row for row in history(db, one) if row[0].startswith("link")]
    # Pulled out, as both ends tell. It is in the history once.
    say(a, thing("left", ("mac", CARD + "1")))
    say(b, thing("right", ("mac", CARD + "2")))
    assert ledger.links_of(db, one) == []
    after = [row for row in history(db, one) if row[0].startswith("link")]
    assert [row[0] for row in after] == [*(row[0] for row in told), "link removed"]


def test_a_neighbour_that_could_be_two_things_is_no_link(db, make, say):
    xo = make("xo", "xo", url="https://xo.example.com")
    say(xo, thing("x", ("mac", CARD + "2"), key="1"), thing("y", ("mac", CARD + "2"), key="2"))
    seen = Neighbour("1", "x", "", frozenset({("mac", CARD + "2")}))
    say(make("a", "snmp"), thing("left", ("mac", CARD + "1"), neighbours=[seen]))
    assert db.scalars(select(Relationship)).all() == []


# ---- the pages ----


@pytest.fixture
def doubtful(db, make, say) -> tuple[Asset, Asset]:
    table = Table("MAC addresses seen", ("MAC address", "Port"), [(CARD + "5", "1")])
    say(make("a"), thing("vault", serial("A"), tables=[table]))
    say(make("b"), thing("vault.example.com", ("mac", CARD + "5")))
    return tuple(there(db))


def test_deciding_that_two_are_the_same(editor, viewer, db, doubtful):
    one, two = doubtful
    assert "1 pair waits" in viewer.get("/").text
    page = viewer.get("/duplicates").text
    assert "Same name" in page and "The same thing</button>" not in page
    assert "may be the same thing as" in viewer.get(f"/assets/{two.id}").text
    assert (
        f'<a href="/assets/{two.id}">vault.example.com</a>' in viewer.get(f"/assets/{one.id}").text
    )
    assert viewer.submit("/duplicates/1", answer="same").status_code == 403
    assert editor.submit("/duplicates/1", answer="perhaps").status_code == 400
    answer = editor.submit("/duplicates/1", answer="same")
    assert answer.headers["location"] == f"/assets/{one.id}"
    assert editor.submit("/duplicates/1", answer="same").status_code == 409

    page = editor.get(f"/assets/{one.id}").text
    assert "Also recorded as vault.example.com" in page and "by editor (same name)" in page
    assert "Joined with vault.example.com, which is the same thing (Same name)" in page
    # The old address leads to what it is now, also for a form that was still open.
    assert editor.get(f"/assets/{two.id}").headers["location"] == f"/assets/{one.id}"
    assert editor.get(f"/assets/{two.id}/history").headers["location"] == f"/assets/{one.id}"
    late = editor.submit(f"/assets/{two.id}/retire", removed_on="2026-01-01")
    assert late.headers["location"] == f"/assets/{one.id}"
    assert "vault.example.com" not in editor.get("/assets?status=all").text
    assert "/duplicates" in viewer.get("/").text and "waits" not in viewer.get("/").text

    undone = editor.submit(f"/assets/{one.id}/joins/1/undo")
    assert undone.headers["location"] == f"/assets/{one.id}"
    assert "vault.example.com" in editor.get("/assets").text
    assert editor.submit(f"/assets/{one.id}/joins/1/undo").status_code in (400, 404)
    assert "Nothing to decide" in editor.get("/duplicates").text


def test_deciding_that_they_are_two(editor, db, settings, doubtful):
    assert editor.submit("/duplicates/1", answer="different").status_code == 303
    matching.run(db, settings)
    db.commit()
    assert pairs(db) == [] and len(there(db)) == 2
    row = db.scalar(select(AssetPair))
    assert (row.state, row.decided_by) == ("rejected", "editor")


def test_choosing_the_other_one_oneself(editor, db, doubtful):
    one, two = doubtful
    editor.submit("/assets/new", kind="vm", name="a vm")
    page = editor.get(f"/assets/{two.id}/join").text
    assert "vault" in page and "a vm" not in page
    assert "Nothing matches" in editor.get(f"/assets/{two.id}/join?q=zzz").text
    answer = editor.submit(f"/assets/{two.id}/join", other=str(one.id))
    assert answer.headers["location"] == f"/assets/{one.id}"
    again = editor.submit(f"/assets/{one.id}/join", other=str(one.id))
    assert again.status_code == 400 and "already one" in again.text


def test_a_retired_device_says_so_only_when_seen_since(editor, db, make, say):
    source = make("a")
    say(source, thing("box", serial("A")))
    day = utcnow().date().isoformat()
    editor.submit(
        "/assets/1/retire", removed_on=(utcnow() - dt.timedelta(days=1)).date().isoformat()
    )
    editor.submit("/assets/1/dates/1", installed_on="2020-01-01")
    editor.submit("/assets/1/retire", removed_on=day)
    assert "it is still there" not in editor.get("/assets/1").text
    say(source, thing("box", serial("A")))
    assert "it is still there" in editor.get("/assets/1").text
