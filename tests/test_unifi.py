"""Reading a UniFi console: what is made of its answers, and what happens without them."""

from __future__ import annotations

import datetime as dt
import re

import pytest
from sqlalchemy import select

from app import netmap, sync
from app.collectors import device, unifi
from app.collectors.base import CollectorError, Neighbour, Observed, Refused
from app.collectors.values import serial_key
from app.models import Asset, AuditEvent, Component, Credential, Source, SourceRecord, SyncRun
from app.security import utcnow
from tests.fake_unifi import AP, GATEWAY, KEY, PHONE, PRINTER, SITE, SWITCH, FakeUnifi
from tests.test_devices import add_login
from tests.test_export import excel


@pytest.fixture
def console():
    fake = FakeUnifi()
    yield fake
    fake.close()


def read(fake: FakeUnifi):
    with unifi.Client(fake.url, KEY) as client:
        return unifi.read(client)


def named(listing) -> dict[str, Observed]:
    return {one.name: one for one in listing.objects}


def table(one: Observed, title: str) -> list[tuple]:
    return next((each.rows for each in one.tables if each.title == title), [])


# ---- what is made of it ----


def test_everything_that_it_manages(console):
    listing = read(console)
    assert listing.complete and listing.problems == []
    assert {(one.kind, one.name) for one in listing.objects} == {
        ("device", "gateway"),
        ("device", "access"),
        ("device", "hall"),
        ("network", "Office"),
        ("network", "Guests"),
        ("wifi", "Office Wi-Fi"),
        ("found", "printer"),
        ("found", "phone"),
    }
    assert listing.status == {
        "sites": ["Main office"],
        "version": "10.4.57",
        "internet": ["Fibre"],
        "older": True,
    }
    assert {method for method, _ in console.asked} == {"GET"}


def test_a_switch(console):
    switch = named(read(console))["access"]
    assert switch.external_id == SWITCH
    assert switch.fields == {
        "name": "access",
        "device_type": "Switch",
        "manufacturer": "Ubiquiti",
        "model": "USW Pro Max 24 PoE",
        "serial_number": "0CEA14000002",
        "firmware": "7.2.1",
        "ip_address": "192.0.2.2",
        "mac_address": SWITCH,
    }
    assert switch.identifiers == {
        ("mac", SWITCH),
        ("serial", serial_key("Ubiquiti", "0cea14000002")),
    }
    assert [(part.name, part.details) for part in switch.parts] == [
        ("Port 3", "RJ45, up to 2.5 Gb/s"),
        ("Port 5", "RJ45, up to 2.5 Gb/s"),
        ("Port 25", "SFP+, up to 10 Gb/s"),
    ]
    assert table(switch, "Port status") == [
        ("Port 3", "Up", "1 Gb/s", "", "Gives power"),
        ("Port 5", "Up", "100 Mb/s", "Printer room", ""),
        ("Port 25", "Up", "10 Gb/s", "", ""),
    ]
    assert table(switch, "MAC addresses seen") == [("1", PRINTER, "Port 5")]
    assert table(switch, "Temperatures") == [("CPU", "51 °C")]
    assert switch.neighbours == [
        Neighbour("Port 25", "gateway", "Port 1", frozenset({("mac", GATEWAY)})),
        Neighbour("Port 3", "hall", "eth0", frozenset({("mac", AP)})),
    ]
    assert switch.links == {("connected_to", GATEWAY)}
    facts = dict(switch.facts)
    assert (facts["State"], facts["Firmware update"]) == ("Online", "Available")
    assert facts["Running since"].endswith("UTC")


def test_a_gateway_and_an_access_point(console):
    found = named(read(console))
    gateway, hall = found["gateway"], found["hall"]
    # The console itself tells only the address on the internet.
    assert gateway.fields["ip_address"] == "192.0.2.1, 198.51.100.1, 203.0.113.7"
    assert gateway.fields["device_type"] == "Router"
    assert (gateway.fields["memory"], gateway.sizes) == ("4 GiB", {"memory": 4 * 1024**3})
    assert gateway.quiet_ports == {"Port 2"} and gateway.installed == dt.date(2025, 3, 4)
    assert hall.fields["device_type"] == "Access point"
    assert table(hall, "Radios") == [("5 GHz", "44", "80 MHz", "802.11be")]


@pytest.mark.parametrize(
    ("model", "older", "kind"),
    [
        ("UniFi Dream Machine PRO SE", None, "Router"),
        ("Dream Router 7", None, "Router"),
        ("UniFi Cloud Gateway Ultra", None, "Router"),
        ("Security Gateway Pro", None, "Router"),
        ("UniFi Express 7", None, "Router"),
        ("UDW", None, "Router"),
        # A name that is not known, with and without what the older API calls it.
        ("Something New", "udm", "Router"),
        ("Something New", "usw", "Switch"),
        ("Something New", None, "Switch"),
        ("USW Enterprise 24 PoE", "usw", "Switch"),
        # It counts as a switch there.
        ("USP PDU Pro", "usw", "PDU"),
    ],
)
def test_the_type_of_a_device_with_switch_ports(console, model, older, kind):
    console.site("devices")[0]["model"] = model
    if older:
        console.older["stat/device"][0]["type"] = older
    gateway = named(read(console))["gateway"]
    assert (gateway.fields["device_type"], gateway.fields["model"]) == (kind, model)
    # The addresses that it has in the networks.
    assert ("198.51.100.1" in gateway.fields["ip_address"]) is (kind == "Router")


def test_networks_wifi_and_clients(console):
    found = named(read(console))
    assert found["Office"].fields == {
        "name": "Office",
        "vlan": "1",
        "subnet": "192.0.2.0/25",
        "gateway": "192.0.2.1",
    }
    assert dict(found["Guests"].facts)["Isolated"] == "Yes"
    wifi = dict(found["Office Wi-Fi"].facts)
    assert wifi["Security"] == "WPA2 WPA3 Personal"
    assert (wifi["Network"], wifi["Bands"]) == ("Office", "2.4 GHz, 5 GHz")
    printer, phone = dict(found["printer"].facts), dict(found["phone"].facts)
    assert printer["Ports"] == "By cable, Port 5 of access" and printer["Maker"] == "Kyocera"
    assert (phone["Ports"], phone["Address"], phone["MAC address"]) == ("By Wi-Fi, hall", "", PHONE)
    behind = {"device": SWITCH, "port": "Port 5", "wireless": False}
    assert found["printer"].behind == behind
    assert found["phone"].behind == {"device": AP, "port": "", "wireless": True}


def test_nothing_secret_is_kept(console):
    assert "S3cret" not in repr(read(console))


def test_long_lists_come_in_pages(console):
    clients = console.site("clients")
    clients += [
        {"type": "WIRED", "id": f"x{n}", "name": f"pc{n}", "macAddress": f"001122{n:06x}"}
        for n in range(450)
    ]
    assert sum(one.kind == "found" for one in read(console).objects) == 452
    console.most = 50
    assert sum(one.kind == "found" for one in read(console).objects) == 452


def test_a_list_that_breaks_off_is_not_taken_for_all_of_it(console):
    console.most = 0
    with pytest.raises(CollectorError, match="Sites: the list broke off"):
        read(console)


def test_a_server_of_ones_own(console):
    console.place = ""
    assert len(read(console).objects) == 8


# ---- what goes wrong ----


def test_a_wrong_key_is_tried_once(console):
    console.key = "another"
    with pytest.raises(Refused, match="does not accept the API key"):
        read(console)
    assert len(console.asked) == 1


def test_a_key_without_rights(console):
    console.faults["info"] = (403, {})
    with pytest.raises(Refused, match="may not read the network"):
        read(console)


@pytest.mark.parametrize(
    ("fault", "words"),
    [
        ((302, {"Location": "https://192.0.2.77/"}), "sends visitors on to https://192.0.2.77/"),
        ((503, {}), "may still be starting"),
        ((404, {}), "does not offer UniFi's API"),
        ("junk", "does not offer UniFi's API"),
    ],
)
def test_what_is_no_console(console, fault, words):
    console.faults["info"] = fault
    with pytest.raises(CollectorError, match=words) as told:
        read(console)
    assert not isinstance(told.value, Refused)


def test_a_key_with_odd_characters_is_not_sent(console):
    with pytest.raises(CollectorError, match="characters") as told:
        unifi.Client(console.url, "a key\nX: 1")
    assert "X: 1" not in str(told.value) and console.asked == []


def test_it_waits_when_the_console_asks_for_patience(console, monkeypatch):
    waited = []
    monkeypatch.setattr(unifi.time, "sleep", waited.append)
    path = f"sites/{SITE}/devices"
    console.faults[path], console.once = (429, {"Retry-After": "7"}), {path}
    assert read(console).complete and waited == [7]
    console.faults[path] = (429, {"Retry-After": "900"})
    listing = read(console)
    assert not listing.complete and waited == [7]
    assert listing.problems == ["Devices: the console asks to wait longer before it answers more."]


def test_without_the_older_api_the_rest_is_read(console):
    console.older = None
    listing = read(console)
    assert listing.complete and listing.problems == [] and listing.status["older"] is False
    switch = named(listing)["access"]
    assert {"serial_number", "memory"} <= switch.keep_fields and "connected_to" in switch.keep_links
    # What the official one says of the uplink is still there.
    assert switch.neighbours == [Neighbour("", "gateway", "", frozenset({("mac", GATEWAY)}))]
    assert dict(named(listing)["printer"].facts)["Ports"] == "By cable, access"


def test_one_odd_device_does_not_stop_the_rest(console):
    console.site("devices")[1]["interfaces"] = {"ports": [{"idx": {}}]}
    console.site("devices")[1]["features"] = 5
    console.site("devices")[1]["model"] = "new thing"
    listing = read(console)
    assert "gateway" in named(listing) and "access" not in named(listing)
    assert listing.also_present == {SWITCH}
    assert listing.problems == ["Devices: access could not be read."]


@pytest.mark.parametrize("path", ["devices", "networks"])
def test_a_list_that_matters_and_is_refused(console, path):
    console.faults[f"sites/{SITE}/{path}"] = (500, {})
    listing = read(console)
    assert not listing.complete and "error 500" in listing.problems[0]


def test_the_test_of_the_connection(console):
    console.older = None
    console.faults[f"sites/{SITE}/wans"] = (403, {})
    with unifi.Client(console.url, KEY) as client:
        found, _ = unifi.check(client)
    counts = {words: number for words, number, _ in found}
    assert (counts["Sites"], counts["Devices"], counts["Connected clients"]) == (1, 3, 3)
    assert counts["Internet connections"] is None
    assert counts["Serial numbers, ports and neighbours"] is None


# ---- on the pages ----


@pytest.fixture
def work(db, engine, settings):
    def run() -> SyncRun:
        (run_id,) = sync.claim(db)
        sync.run(engine, settings, run_id)
        db.expire_all()
        return db.get(SyncRun, run_id)

    return run


@pytest.fixture
def secure(tmp_path):
    fake = FakeUnifi(tmp_path / "console")
    yield fake
    fake.close()


@pytest.fixture
def added(admin, db, secure) -> Source:
    """The console as a source, set up on the pages and trusted."""
    login = add_login(admin, db, "token", token=KEY)
    page = admin.get("/sources/new?kind=unifi").text
    assert "docs/unifi.md" in page and "https://192.0.2.1" in page
    given = {"kind": "unifi", "name": "UniFi", "url": secure.url, "credential_id": login}
    given |= {"interval_minutes": "60"}
    assert admin.submit("/sources/new", **given).headers["location"] == "/sources/1/test"
    page = admin.get("/sources/1/test").text
    assert "Unknown certificate" in page and "gets the API key" in page and secure.asked == []
    shown = re.search(r'name="fingerprint" value="([^"]+)"', page)[1]
    assert admin.submit("/sources/1/trust", fingerprint=shown).status_code == 303
    page = admin.get("/sources/1/test").text
    assert "Everything can be read." in page and "works until" not in page
    return db.get(Source, 1)


def test_from_adding_it_to_its_page(added, admin, viewer, db, work):
    admin.submit("/sources/1/sync")
    run = work()
    assert (run.state, run.error) == ("ok", "")
    assert set(db.scalars(select(Asset.name))) == {"gateway", "access", "hall", "Office", "Guests"}
    page = admin.get("/sources/1").text
    for words in ("Main office", "Fibre", "10.4.57", "Connected clients, not recorded yet"):
        assert words in page
    assert "Office Wi-Fi" in page and "WPA2 WPA3 Personal" in page
    assert f"&amp;mac_address={PRINTER}" in page and "address=192.0.2.9" in page
    assert "Listed" in page and "from home" not in page and "Not offered for this key" not in page
    assert KEY not in page
    assert "/assets/new" not in viewer.get("/sources/1").text
    form = admin.get(f"/assets/new?kind=device&name=printer&mac_address={PRINTER}").text
    assert PRINTER in form
    assert db.scalars(select(AuditEvent.event).where(AuditEvent.event.like("%trusted"))).all()

    # Recorded by its network card, the printer is no longer new; the phone still is.
    given = {"kind": "device", "name": "Kyocera", "device_type": "Printer"}
    assert admin.submit("/assets/new", **given, mac_address=PRINTER).status_code == 303
    new, known = admin.get("/sources/1").text.split("1 already recorded")
    assert ">printer<" not in new and ">phone<" in new and ">Kyocera</a>" in known
    rows = {row["Name"]: row for row in excel(admin, what="source:1")["Found in networks"]}
    assert rows["printer"]["Recorded as"] == "Kyocera"
    assert rows["phone"]["MAC address"] == PHONE and not rows["phone"]["Address"]


def test_an_address_alone_does_not_make_a_client_known(added, admin, db, work):
    """Addresses move from one device to the next."""
    given = {"kind": "device", "name": "old laptop", "ip_address": "192.0.2.9"}
    admin.submit("/assets/new", **given)
    admin.submit("/sources/1/sync")
    work()
    assert "already recorded" not in admin.get("/sources/1").text


def test_a_client_that_leaves_and_a_wifi_that_goes(added, admin, db, work, secure):
    admin.submit("/sources/1/sync")
    work()
    secure.site("clients").clear()
    secure.site("wifi/broadcasts").clear()
    admin.submit("/sources/1/sync")
    work()
    kept = db.scalars(select(SourceRecord).where(SourceRecord.asset_id.is_(None))).all()
    assert {row.external_id for row in kept} == {f"client:{PRINTER}", f"client:{PHONE}"}
    assert all(row.missing_since for row in kept)


def test_a_device_that_is_gone_is_retired_after_a_while(added, admin, db, work, secure, days_pass):
    admin.submit("/sources/1/sync")
    work()
    # Forgotten and adopted again, it has another ID and is the same device.
    secure.site("devices")[2]["id"] = "d9"
    admin.submit("/sources/1/sync")
    assert work().counts["added"] == 0
    secure.site("devices").pop()
    for _ in range(3):
        admin.submit("/sources/1/sync")
        work()
    assert db.scalar(select(Asset.status).where(Asset.name == "hall")) == "active"
    page = admin.get("/sources/1").text
    assert "No longer listed" in page and "unless it comes back" in page
    days_pass()
    admin.submit("/sources/1/sync")
    work()
    assert db.scalar(select(Asset.status).where(Asset.name == "hall")) == "retired"


def test_a_unifi_device_offers_unifi_and_not_truenas(admin, db):
    """Its form once had a box for the key of a TrueNAS, and none for that of UniFi."""
    login = add_login(admin, db, "snmp_v2c", community="public")
    token = add_login(admin, db, "token", token=KEY)
    given = {"kind": "device", "name": "gw", "address": "192.0.2.1", "interval_minutes": "60"}
    given |= {"snmp_credential_id": login, "truenas_credential_id": token}
    assert "add UniFi</a> instead" in admin.get("/sources/new?kind=device").text
    admin.submit("/sources/new", **given)
    # Nothing is known about it yet.
    page = admin.get("/sources/1/edit").text
    assert "TrueNAS API" in page and "Add the UniFi console" not in page
    gateway = Observed("self", "device", "gw", fields={"device_type": "Router"})
    gateway.fields["manufacturer"] = "Ubiquiti"
    way = next(way for way in db.get(Source, 1).ways if way.way == "snmp")
    way.said = device.pack([gateway])
    db.commit()
    page = admin.get("/sources/1/edit").text
    assert "UniFi API" in page and "TrueNAS API" not in page
    link = re.search(r'href="(/sources/new[?]kind=unifi[^"]+)"', page)[1].replace("&amp;", "&")
    form = admin.get(link).text
    assert 'value="https://192.0.2.1"' in form and 'value="UniFi"' in form
    # What was chosen there by mistake goes with the next Save.
    admin.submit("/sources/1/edit", **given)
    db.expire_all()
    assert [way.way for way in db.get(Source, 1).ways] == ["snmp"]
    page = admin.get("/sources/1").text
    assert "Adding its UniFi console as a source" in page and "docs/unifi.md" in page


def test_it_must_be_encrypted(admin, db):
    login = add_login(admin, db, "token", token=KEY)
    given = {"kind": "unifi", "name": "U", "credential_id": login, "interval_minutes": "60"}
    for url in ("http://192.0.2.1", "https://192.0.2.1/network", ""):
        answer = admin.submit("/sources/new", **given, url=url)
        assert answer.status_code == 400 and "https://192.0.2.1." in answer.text
    assert admin.submit("/sources/new", **given, url="192.0.2.1").status_code == 303


def test_a_refused_key_is_not_tried_over_and_over(added, admin, db, work, secure):
    admin.submit("/sources/1/sync")
    work()
    secure.key = "another"

    def due(**later) -> bool:
        db.expire_all()
        source = db.get(Source, 1)
        return sync._why_due(db, source, utcnow() + dt.timedelta(**later)) is not None

    def back(**ago) -> None:
        """As if the last refusal were longer ago."""
        source = db.get(Source, 1)
        refused = source.status["refused"]
        at = dt.datetime.fromisoformat(refused["at"]) - dt.timedelta(**ago)
        source.status = source.status | {"refused": refused | {"at": at.isoformat()}}
        for login in db.scalars(select(Credential)):
            login.changed_at -= dt.timedelta(days=30)
        db.commit()

    admin.submit("/sources/1/sync")
    assert work().state == "failed"
    assert not due(hours=5)
    page = admin.get("/sources/1").text
    assert "tried again only a day later" in page and "Main office" in page
    back(days=2)
    assert due(hours=5)
    sync.request(db, 1, "schedule")
    db.commit()
    work()
    back(days=9)
    assert not due(days=9)
    assert "not tried again by itself" in admin.get("/sources/1").text

    # Another key is a reason to try.
    db.scalar(select(Credential)).changed_at = utcnow()
    db.commit()
    assert due(hours=5)
    secure.key = KEY
    admin.submit("/sources/1/sync")
    assert work().state == "ok"
    assert "refused" not in db.get(Source, 1).status


def test_a_test_counts_as_a_refusal_and_another_login_as_a_new_start(added, admin, db, secure):
    secure.key = "another"
    assert "does not accept the API key" in admin.get("/sources/1/test").text
    db.expire_all()
    assert db.get(Source, 1).status["refused"]["times"] == 1
    admin.submit("/logins/new", kind="token", name="second", token="another")
    second = str(db.scalar(select(Credential.id).where(Credential.name == "second")))
    given = {"name": "UniFi", "url": secure.url, "credential_id": second}
    admin.submit("/sources/1/edit", **given, interval_minutes="60")
    db.expire_all()
    source = db.get(Source, 1)
    assert "refused" not in source.status and source.settings["certificate"]


# ---- beside a source that reads the same device itself ----


def test_a_switch_that_also_tells_over_snmp(console, db, make, say):
    """One asset with the ports once, and every cable once, whatever each calls a port."""
    own = Observed(
        "self",
        "device",
        "access",
        fields={"name": "access", "serial_number": "0cea14000002", "model": "USW"},
        identifiers={("serial", serial_key("Ubiquiti", "0cea14000002"))},
        neighbours=[
            Neighbour("0/25", "gateway", "Port 1", frozenset({("mac", GATEWAY)})),
            Neighbour("0/3", "hall", "eth0", frozenset({("mac", AP)})),
        ],
    )
    itself = make("switch")
    source = make("console", "unifi", url=console.url)
    say(itself, own)
    say(source, *read(console).objects)
    say(itself, own)
    switch = db.scalars(select(Asset).where(Asset.name == "access", Asset.status == "active")).one()
    assert source.rank > itself.rank
    assert switch.shown["model"] == "USW" and switch.shown["firmware"] == "7.2.1"
    drawn = [
        {(line.a.name, line.a_port), (line.b.name, line.b_port)} for line in netmap.build(db).lines
    ]
    assert len(drawn) == 2
    assert {("gateway", "Port 1"), ("access", "0/25")} in drawn
    ports = db.scalars(
        select(Component.name).where(Component.asset_id == switch.id, Component.kind == "port")
    ).all()
    assert len(ports) == len(set(ports)) == 3
