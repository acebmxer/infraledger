"""What was found in a network: what the other sources add to it, and which ways of reading are
suggested for it."""

from __future__ import annotations

import datetime as dt

import pytest
from sqlalchemy import select

from app import sources, sync
from app.collectors import discovery
from app.collectors.base import Neighbour, Observed, Table
from app.collectors.discovery import Seen
from app.known import seen_by_others
from app.models import Source, SourceRecord, SourceWay
from app.security import utcnow
from tests.test_matching import CARD, thing

RANGES = {"ranges": "192.0.2.0/24"}


def found(address: str = "", *, card: str = "", name: str = "", ways: str = "", **more) -> Observed:
    facts = [("Ports", "22 SSH"), ("Name", name), ("Address", address), ("MAC address", card)]
    facts += [("Maker", more.get("maker", "")), ("Model", ""), ("Ways", ways)]
    key = address or card
    return Observed(key, "found", name or key, facts=facts)


def rows(db, source: Source) -> dict[str, list[sources.Found]]:
    records = db.scalars(select(SourceRecord).where(SourceRecord.source_id == source.id)).all()
    return sources.found_devices(db, records)


def add_way(db, source: Source, way: str, **settings) -> None:
    source.ways.append(
        SourceWay(
            way=way,
            settings={"port": 1, "open": True} | settings,
            error="",
            refusals=0,
            credential=None,
        )
    )
    db.commit()


# ---- what others know ----


def test_what_the_other_sources_know(db, make, say):
    switch, console = make("sw"), make("console", "unifi", url="https://192.0.2.1")
    core = frozenset({("mac", CARD + "7")})
    say(
        switch,
        thing(
            "sw",
            ("mac", CARD + "1"),
            tables=[
                Table(
                    "IP addresses seen",
                    ("IP address", "MAC address", "Port"),
                    [("192.0.2.5", CARD + "5", "1"), ("fe80::1", CARD + "6", "2")],
                ),
                Table(
                    "DHCP leases",
                    ("IP address", "MAC address", "Name"),
                    [("192.0.2.8", CARD + "8", "phone")],
                ),
                Table("VLANs", ("VLAN", "Name"), [("1", "default")]),
            ],
            neighbours=[
                Neighbour("48", "core", "1", core, "192.0.2.2"),
                Neighbour("47", "far", "1"),
            ],
        ),
    )
    facts = [("Address", ""), ("MAC address", CARD + "9"), ("Name", "tv"), ("Maker", "Example")]
    say(console, Observed("c1", "found", "tv", facts=facts))
    assert seen_by_others(db) == [
        Seen("192.0.2.5", CARD + "5", by="sw"),
        Seen("", CARD + "6", by="sw"),
        Seen("192.0.2.8", CARD + "8", "phone", by="sw"),
        Seen("192.0.2.2", CARD + "7", "core", by="sw"),
        Seen("", CARD + "9", "tv", "Example", "console"),
    ]
    # Of a source that is turned off, or that was read long ago, nothing.
    switch.enabled = False
    db.commit()
    assert {one.by for one in seen_by_others(db)} == {"console"}
    record = db.scalar(select(SourceRecord).where(SourceRecord.source_id == console.id))
    record.last_seen_at = utcnow() - dt.timedelta(days=3)
    db.commit()
    assert seen_by_others(db) == []


def test_it_reaches_the_search(db, make, say, settings, monkeypatch):
    table = Table("DHCP leases", ("IP", "MAC", "Name"), [("192.0.2.8", CARD + "8", "phone")])
    say(make("gw"), thing("gw", ("mac", CARD + "1"), tables=[table]))
    monkeypatch.undo()  # the pretend connections of ``say``
    source = make("net", "discovery", **RANGES, look="quiet")
    with sources.open_client(db, source, settings) as client:
        assert client.how == "quiet" and client._seen[0].name == "phone"


# ---- what is suggested ----


def test_suggestions_for_something_new(db, make, say):
    net = make("net", "discovery", **RANGES)
    say(net, found("192.0.2.5", ways="api:opnsense,kind:proxmox:8006,kind:xo,snmp,kind:x,junk"))
    (one,) = rows(db, net)["new"]
    assert one.fitting == "Proxmox VE, SNMP, Web API for OPNsense, Xen Orchestra"
    assert one.ways == "api:opnsense,snmp"
    assert [(k.kind, k.address) for k in one.kinds] == [
        ("proxmox", "192.0.2.5:8006"),
        ("xo", "192.0.2.5"),
    ]
    assert one.reader is None


def test_only_what_nothing_uses_yet_is_offered(db, make, say):
    net = make("net", "discovery", **RANGES)
    box = make("box", host="192.0.2.5")
    add_way(db, box, "ssh")
    add_way(db, box, "redfish", host="192.0.2.6")
    make("pve", "proxmox", url="https://192.0.2.7:8006")
    make("vault", host="vault.example.com")
    say(
        net,
        found("192.0.2.5", ways="snmp,ssh"),
        found("192.0.2.6", ways="redfish"),
        found("192.0.2.7", ways="kind:proxmox:8006,ssh"),
        found("192.0.2.8", ways="ssh", name="Vault.example.com"),
    )
    known = {one.address: one for one in rows(db, net)["known"]}
    assert known["192.0.2.5"].ways == "snmp" and known["192.0.2.5"].reader == box.id
    assert known["192.0.2.6"].ways == ""
    assert known["192.0.2.8"].owner[1] == "vault"
    (node,) = rows(db, net)["new"]
    assert (node.kinds, node.ways) == ((), "ssh")
    assert node.fitting == "Proxmox VE, SSH"


def test_a_device_that_is_read_at_another_of_its_addresses(db, make, say):
    net = make("net", "discovery", **RANGES)
    box = make("box", host="192.0.2.5")
    add_way(db, box, "ssh")
    fields = {"ip_address": "192.0.2.5, 192.0.2.99"}
    say(box, thing("box", ("mac", CARD + "1"), fields=fields))
    say(net, found("192.0.2.99", ways="snmp,ssh"), found("192.0.2.50", card=CARD + "1", ways="ssh"))
    one, other = rows(db, net)["known"]
    assert {one.owner[1], other.owner[1]} == {"box"}
    assert {one.address: one.ways, other.address: other.ways} == {
        "192.0.2.50": "",
        "192.0.2.99": "snmp",
    }
    assert one.reader == other.reader == box.id


def test_a_client_of_a_controller_goes_by_its_card(db, make, say):
    console = make("console", "unifi", url="https://192.0.2.1")
    make("other", host="192.0.2.9")
    facts = [("Ports", "By Wi-Fi"), ("Name", "tv"), ("Address", "192.0.2.9")]
    say(console, Observed("c1", "found", "tv", facts=[*facts, ("MAC address", CARD + "9")]))
    # The address may have been that of something else before.
    (one,) = rows(db, console)["new"]
    assert (one.address, one.fitting, one.ways, one.kinds) == ("192.0.2.9", "", "", ())


# ---- the pages ----


@pytest.fixture
def page(admin, editor, viewer, db, make, say):
    net = make("net", "discovery", **RANGES, look="full")
    box = make("box", host="192.0.2.5")
    add_way(db, box, "ssh")
    pve = make("pve", "xo", url="https://192.0.2.50")
    host = {"ip_address": "192.0.2.6"}
    say(pve, thing("server", ("mac", CARD + "6"), key="h", fields=host))
    say(
        net,
        found("192.0.2.5", ways="snmp,ssh"),
        found("192.0.2.6", ways="snmp"),
        found("192.0.2.7", ways="kind:proxmox:8006,ssh", name="p&v", maker="<Example>"),
        found("", card=CARD + "9"),
    )
    return lambda who: {"admin": admin, "editor": editor, "viewer": viewer}[who].get(
        f"/sources/{net.id}"
    )


def test_the_list(page, db):
    text = page("admin").text
    box = db.scalar(select(Source.id).where(Source.name == "box"))
    assert "Try every address, and see how each can be read" in text
    new, known = text.split("already recorded")
    link = "/sources/new?kind={}&amp;name=p%26v&amp;address=192.0.2.7{}".format
    assert link("proxmox", ":8006") + '">As Proxmox VE</a>' in new
    assert link("device", "") + '&amp;ways=ssh">As a device</a>' in new
    assert "&lt;Example&gt;" in new and "<Example>" not in text
    # Without an address there is nothing to read, but it can be written down.
    assert f"mac_address={CARD}9" in new and "address=&amp;" not in new
    assert f'/sources/{box}/edit?ways=snmp">Add a way</a>' in known
    assert 'address=192.0.2.6&amp;ways=snmp">Read it too</a>' in known
    for who in ("editor", "viewer"):
        text = page(who).text
        assert "Proxmox VE, SSH" in text
        assert "/sources/new?" not in text and "/edit" not in text


def test_the_form_starts_with_what_fits(admin, db, make):
    text = admin.get(
        "/sources/new?kind=device&name=gw&address=192.0.2.1&ways=api:opnsense,snmp,nonsense"
    ).text
    assert text.count(">Suggested<") == 2
    legends = [part.split("<")[0] for part in text.split("<legend>")[1:]]
    assert set(legends[:2]) == {"SNMP", "Web API"} and "SSH" in legends[2:]
    assert '<option value="opnsense" selected>' in text
    assert ">Suggested<" not in admin.get("/sources/new?kind=device").text
    box = make("box", host="192.0.2.5")
    add_way(db, box, "ssh")
    text = admin.get(f"/sources/{box.id}/edit?ways=api:pfsense").text
    assert text.count(">Suggested<") == 1 and '<option value="pfsense" selected>' in text
    # For every source with a web address, with its port.
    text = admin.get("/sources/new?kind=vmware&address=192.0.2.4").text
    assert 'value="https://192.0.2.4"' in text
    text = admin.get("/sources/new?kind=proxmox&address=192.0.2.4:8006").text
    assert 'value="https://192.0.2.4:8006"' in text


def test_how_to_look(admin, db, make, monkeypatch):
    async def look(self):
        return [], None

    monkeypatch.setattr(discovery.Client, "_look", look)
    text = admin.get("/sources/new?kind=discovery").text
    assert '<option value="full" selected>' in text
    given = {"kind": "discovery", "name": "net", "interval_minutes": "1440"}
    wide = given | {"ranges": "10.0.0.0/8"}
    assert admin.submit("/sources/new", **wide, look="full").status_code == 400
    refused = admin.submit("/sources/new", **wide, look="sideways")
    assert refused.status_code == 400 and "Choose how to look" in refused.text
    assert admin.submit("/sources/new", **wide, look="quiet").status_code == 303
    source = db.scalar(select(Source))
    assert source.settings["look"] == "quiet"
    assert "Addresses that answer" not in admin.get(f"/sources/{source.id}/test").text
    # One from before there was a choice stays as it is until someone changes it.
    old = make("old", "discovery", **RANGES)
    assert '<option value="search" selected>' in admin.get(f"/sources/{old.id}/edit").text
    assert "Try every address, and nothing more" in admin.get(f"/sources/{old.id}").text


def test_the_export_has_it_too(page, admin, db):
    from tests.test_export import excel

    net = db.scalar(select(Source.id).where(Source.name == "net"))
    sheet = {row["Address"]: row for row in excel(admin, what=f"source:{net}")["Found in networks"]}
    assert sheet["192.0.2.7"]["Can be read by"] == "Proxmox VE, SSH"
    assert sheet["192.0.2.7"]["Maker"] == "<Example>"


def test_nothing_is_recorded_from_it(page, db):
    assert sync.waiting(db, db.scalar(select(Source.id).where(Source.name == "net"))) == []
