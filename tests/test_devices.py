"""The pages for computers over SSH, devices over SNMP and network discovery, from adding
one to what is recorded."""

from __future__ import annotations

import re

import pytest
from sqlalchemy import select

from app import sources, sync
from app.collectors import discovery
from app.models import Asset, AuditEvent, Credential, Source, SourceRecord
from tests.fake_snmp import COMMUNITY, FakeSnmp
from tests.fake_ssh import SERVER, XCP, FakeSsh


@pytest.fixture
def work(engine, settings, db):
    """Does what the worker would: every sync that is waiting."""

    def run() -> None:
        sync.queue_due(db)
        db.commit()
        for run_id in sync.claim(db):
            sync.run(engine, settings, run_id)
        db.expire_all()

    return run


@pytest.fixture
def computer():
    fake = FakeSsh(SERVER)
    yield fake
    fake.close()


@pytest.fixture
def switch():
    fake = FakeSnmp("switch-cisco")
    yield fake
    fake.close()


def add_login(admin, db, kind: str, **fields: str) -> str:
    assert admin.submit("/logins/new", kind=kind, name=f"a {kind}", **fields).status_code == 303
    return str(db.scalar(select(Credential.id).where(Credential.kind == kind)))


def test_a_computer_over_ssh(admin, db, work, computer):
    key = computer.login["private_key"]
    login = add_login(admin, db, "ssh_key", username="reader", private_key=key)
    page = admin.get("/sources/new?kind=ssh&name=db01&address=192.0.2.20").text
    assert 'value="192.0.2.20"' in page and "SSH key" in page and "docs/ssh.md" in page
    given = {"kind": "ssh", "name": "db01", "address": f"127.0.0.1:{computer.port}"}
    given |= {"credential_id": login, "interval_minutes": "1440"}
    assert admin.submit("/sources/new", **given).headers["location"] == "/sources/1/test"

    # Nothing is read before an admin has looked at its key.
    work()
    assert computer.asked == []
    assert "not known yet" in admin.get("/sources/1").text
    page = admin.get("/sources/1/test").text
    assert "Unknown host key" in page and "Trust this host key" in page and "token" not in page
    shown = re.search(r'name="fingerprint" value="(SHA256:[^"]+)"', page)[1]
    refused = admin.submit("/sources/1/trust", fingerprint="SHA256:other")
    assert refused.status_code == 400 and "another host key" in refused.text
    assert admin.submit("/sources/1/trust", fingerprint=shown).status_code == 303
    page = admin.get("/sources/1/test").text
    assert "Everything can be read." in page and "token" not in page
    assert "Serial numbers and memory modules" in page

    admin.submit("/sources/1/sync")
    work()
    asset = db.scalar(select(Asset))
    page = admin.get(f"/assets/{asset.id}").text
    for words in ("PowerEdge R640", "7ABC123", "HMA84GR7CJR4N-XN", "FAILS its own check"):
        assert words in page
    page = admin.get("/sources/1").text
    assert "Trusted host key" in page and shown.replace("+", "&#43;") in page.replace("+", "&#43;")
    assert "Changes as they happen" not in page and "Pools" not in page and ">db01</a>" in page
    assert key.splitlines()[1] not in page

    # Installed again: reading stops until someone has looked.
    computer.install_again()
    page = admin.get("/sources/1/test").text
    assert "The host key has changed" in page
    admin.submit("/sources/1/sync")
    work()
    assert "another host key" in admin.get("/sources/1").text
    assert db.scalar(select(Asset)).status == "active"
    events = db.scalars(select(AuditEvent.event)).all()
    assert "source host key trusted" in events


def test_moving_a_source_to_another_address_asks_for_trust_again(admin, db, computer):
    login = add_login(admin, db, "password", username="reader", password="S3cret-password")
    given = {"kind": "ssh", "name": "a", "credential_id": login, "interval_minutes": "1440"}
    admin.submit("/sources/new", address="192.0.2.1", **given)
    source = db.scalar(select(Source))
    source.settings = source.settings | {"host_key": "a key"}
    db.commit()
    admin.submit("/sources/1/edit", **given | {"name": "b", "address": "192.0.2.1"})
    db.refresh(source)
    assert source.name == "b" and source.settings["host_key"] == "a key"
    assert 'value="192.0.2.1"' in admin.get("/sources/1/edit").text.replace("\n", "")
    admin.submit("/sources/1/edit", **given | {"address": "192.0.2.1:2222"})
    db.refresh(source)
    assert "host_key" not in source.settings and sources.address(source) == "192.0.2.1:2222"


def test_a_switch_over_snmp(admin, db, work, switch):
    login = add_login(admin, db, "snmp_v2c", community=COMMUNITY)
    given = {"kind": "snmp", "name": "core", "credential_id": login, "interval_minutes": "240"}
    admin.submit("/sources/new", address=f"127.0.0.1:{switch.port}", **given)
    page = admin.get("/sources/1/test").text
    assert "Everything can be read." in page and "Neighbours" in page and COMMUNITY not in page
    # It has nothing to prove who it is with.
    assert admin.submit("/sources/1/trust", fingerprint="x").status_code == 404
    work()
    asset = db.scalar(select(Asset))
    page = admin.get(f"/assets/{asset.id}").text
    for words in ("N9K-C92160YC-X", "PowerSupply-1", "MAC addresses seen (6)", "VLANs (3)"):
        assert words in page
    assert not re.search(r"<style|<script| style=| on\w+=", page)
    # An address that belongs to something known leads there.
    seen = "3c:ec:ef:00:00:0a"
    admin.submit("/assets/new", kind="device", name="access switch", mac_address=seen)
    work()
    assert "access switch" not in page
    admin.submit("/sources/1/sync")
    work()
    # Typed by hand, it has no reading of its own to go by, so it stays a plain address.
    assert seen in admin.get(f"/assets/{asset.id}").text


def test_one_server_in_xen_orchestra_and_over_ssh(admin, db, work, source, xo, settings):
    """The host of the pretend pool, read by both, is one asset with the parts of both."""
    work()
    host = xo.one("hosts", "host-1")
    before = db.scalar(select(Asset).where(Asset.name == "host-1"))
    said = str(XCP["xen"]).replace("AAAAAAAA-2222-4333-8444-555555555555", host["id"])
    fake = FakeSsh(XCP | {"host": "host-1.example.com\n", "xen": said})
    try:
        login = add_login(admin, db, "ssh_key", **fake.login)
        given = {"kind": "ssh", "name": "host-1", "credential_id": login}
        given |= {"address": f"127.0.0.1:{fake.port}", "interval_minutes": "1440"}
        admin.submit("/sources/new", **given)
        added = db.scalar(select(Source).where(Source.kind == "ssh"))
        added.settings = added.settings | {"host_key": fake.settings["host_key"]}
        db.commit()
        work()
        hosts = db.scalars(select(Asset).where(Asset.kind == "device", Asset.status != "joined"))
        assert before.id in [asset.id for asset in hosts]
        assert not db.scalar(
            select(Asset).where(Asset.name == "host-1.example.com", Asset.status != "joined")
        )
        page = admin.get(f"/assets/{before.id}").text
        assert "Reported by <a" in page and page.count("Reported by <a") == 2
        # From XO, the name; from SSH, what only the computer itself can tell.
        assert "(Lab XO)" in page and "HMA84GR7CJR4N-XN" in page
        assert "Joined with host-1.example.com, which is the same thing (Same ID)" in page
    finally:
        fake.close()


def test_looking_for_devices(admin, editor, viewer, db, work, monkeypatch):
    found = [
        ("192.0.2.1", [22, 443], "gw.example.com"),
        ("192.0.2.9", [], ""),
        ("192.0.2.30", [22], "<b>vault</b>"),
    ]

    async def look(self):
        return found, True

    monkeypatch.setattr(discovery.Client, "_look", look)
    given = {"kind": "discovery", "name": "home", "interval_minutes": "1440"}
    # It can get the server cut off, so the page says so before anything is searched.
    assert "decoy addresses" in admin.get("/sources/new?kind=discovery").text
    refused = admin.submit("/sources/new", ranges="10.0.0.0/8", **given)
    assert refused.status_code == 400 and "10.0.0.0/8</textarea>" in refused.text
    answer = admin.submit("/sources/new", ranges="192.0.2.0/24", **given)
    assert answer.headers["location"] == "/sources/1/test"
    page = admin.get("/sources/1/test").text
    assert "Addresses that answer" in page and "login" not in page.split("<main")[1]
    editor.submit("/assets/new", kind="device", name="router", ip_address="192.0.2.1")
    work()
    # It lists; it adds nothing.
    assert len(db.scalars(select(Asset)).all()) == 1
    page = admin.get("/sources/1").text
    new, known = page.split("already recorded")
    assert "192.0.2.9" in new and "Only ping" in new and "192.0.2.1<" not in new
    assert ">router</a>" in known and "<b>vault" not in page
    assert "/sources/new?kind=snmp&amp;name=192.0.2.9&amp;address=192.0.2.9" in new
    assert "/sources/new?" not in editor.get("/sources/1").text
    assert "/assets/new?kind=device" in editor.get("/sources/1").text
    assert "/assets/new?" not in viewer.get("/sources/1").text
    page = editor.get("/assets/new?kind=device&name=box&ip_address=192.0.2.9").text
    assert 'value="box"' in page and 'value="192.0.2.9"' in page
    # Nothing here counts as history, so it can be deleted.
    assert "192.0.2.0/24" in viewer.get("/sources").text
    assert admin.submit("/sources/1/delete").status_code == 303
    assert db.scalars(select(SourceRecord)).all() == []


@pytest.mark.parametrize(
    ("address", "host", "port"),
    [
        ("192.0.2.10", "192.0.2.10", 161),
        (" Switch-1.Example.com ", "switch-1.example.com", 161),
        ("switch-1:1161", "switch-1", 1161),
        ("2001:db8::1", "2001:db8::1", 161),
        ("[2001:db8::1]:1161", "2001:db8::1", 1161),
    ],
)
def test_addresses(admin, db, address, host, port):
    login = add_login(admin, db, "snmp_v2c", community="c")
    given = {"kind": "snmp", "name": "s", "credential_id": login, "interval_minutes": "240"}
    assert admin.submit("/sources/new", address=address, **given).status_code == 303
    source = db.scalar(select(Source))
    assert (source.settings["host"], source.settings["port"]) == (host, port)
    # What is shown can be typed back in.
    again = admin.submit("/sources/1/edit", address=sources.address(source), **given)
    assert again.status_code == 303
    db.refresh(source)
    assert (source.settings["host"], source.settings["port"]) == (host, port)


@pytest.mark.parametrize(
    "address",
    ["", "https://192.0.2.1", "192.0.2.1/24", "192.0.2.300", "a b", "-x", "h:0", "h:99999", "h:x"],
)
def test_wrong_addresses(admin, db, address):
    login = add_login(admin, db, "snmp_v2c", community="c")
    given = {"kind": "snmp", "name": "s", "credential_id": login, "interval_minutes": "240"}
    answer = admin.submit("/sources/new", address=address, **given)
    assert answer.status_code == 400 and db.scalar(select(Source)) is None


def test_every_kind_takes_only_its_own_logins(admin, db):
    login = add_login(admin, db, "token", token="t")
    for kind in ("ssh", "snmp"):
        given = {"kind": kind, "name": "s", "credential_id": login, "interval_minutes": "1440"}
        assert admin.submit("/sources/new", address="192.0.2.1", **given).status_code == 400
        assert "First store what" in admin.get(f"/sources/new?kind={kind}").text
    assert "First store what" not in admin.get("/sources/new?kind=discovery").text


def test_a_device_that_is_off_is_no_alarm(admin, db, work, switch):
    login = add_login(admin, db, "snmp_v2c", community=COMMUNITY)
    given = {"kind": "snmp", "name": "core", "credential_id": login, "interval_minutes": "240"}
    admin.submit("/sources/new", address=f"127.0.0.1:{switch.port}", **given)
    work()
    switch.broken = {(1,)}
    switch.rows = {}
    admin.submit("/sources/1/sync")
    work()
    source = db.scalar(select(Source))
    assert [level for level, _ in sources.problems(db, source)] == ["warn"]
    # Once it is retired, nobody needs to hear of it again.
    admin.submit("/assets/1/retire", removed_on="2026-12-01")
    asset = db.scalar(select(Asset))
    db.refresh(asset)
    if asset.status == "active":  # it was installed today
        day = asset.periods[0].installed_on.isoformat()
        admin.submit("/assets/1/retire", removed_on=day)
    assert sources.problems(db, source) == []
