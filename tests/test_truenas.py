"""Reading a TrueNAS over its own API, and the WebSocket underneath."""

from __future__ import annotations

import re

import pytest
from sqlalchemy import select

from app import sync
from app.collectors import device, tls, truenas
from app.collectors.base import CollectorError, Observed, Refused
from app.collectors.values import serial_key
from app.collectors.websocket import Broken, WebSocket
from app.models import Asset, SourceWay, SyncRun
from tests.fake_truenas import CARD, KEY, FakeTruenas
from tests.test_devices import add_login


@pytest.fixture
def nas(tmp_path):
    fake = FakeTruenas(tmp_path / "nas")
    yield fake
    fake.close()


def client(fake: FakeTruenas, **more) -> truenas.Client:
    settings = {"host": "127.0.0.1", "port": fake.port, "certificate": fake.certificate} | more
    return truenas.connect(settings, {"token": KEY})


def read(fake: FakeTruenas) -> tuple[Observed, object]:
    listing = truenas.read(client(fake))
    one = listing.objects[0]
    return one, listing


def table(one: Observed, title: str) -> list[tuple]:
    return next((each.rows for each in one.tables if each.title == title), [])


def test_the_device_itself(nas):
    one, listing = read(nas)
    assert listing.complete and listing.problems == []
    assert one.kind == "device" and one.fields == {
        "name": "vault",
        "os": "TrueNAS 25.10.1",
        "ip_address": "192.0.2.30",
        "mac_address": f"{CARD}, 3c:ec:ef:00:00:02",
        "memory": "62.6 GiB",
        "device_type": "NAS",
        "manufacturer": "Supermicro",
        "model": "X12STH-F",
        "serial_number": "S400000X1234567",
    }
    assert ("serial", serial_key("Supermicro", "S400000X1234567")) in one.identifiers
    assert ("mac", CARD) in one.identifiers
    parts = [(p.kind, p.name, p.model, p.serial_number, p.details) for p in one.parts]
    assert parts == [
        ("cpu", "1", "Intel(R) Xeon(R) E-2334 CPU @ 3.40GHz", "", "8 threads"),
        ("disk", "HDD", "ST18000NM000J", "ZL200001", "16.4 TiB SATA"),
        ("disk", "NVMe", "Samsung SSD 980", "S6AB00001", "465.8 GiB"),
        ("port", "eno1", "", "", CARD),
        ("port", "eno2", "", "", "3c:ec:ef:00:00:02"),
    ]
    assert dict(one.facts)["Memory corrects errors (ECC)"] == "Yes"


def test_what_runs_on_it_and_how_it_is(nas):
    one, _ = read(nas)
    assert table(one, "Alerts") == [("Critical", "2025-10-09 08:53 UTC", "Pool tank is DEGRADED.")]
    assert table(one, "Storage pools")[0][:2] == ("tank", "Degraded, needs attention")
    assert table(one, "Disks in pools") == [
        ("sda", "ZL200001", "tank", "34 °C"),
        ("nvme0n1", "S6AB00001", "", ""),
    ]
    assert table(one, "Virtual machines") == [("builder", "Stopped", "4", "4 GiB")]
    assert table(one, "Port status") == [
        ("eno1", "Up", "10Gbase-T", CARD),
        ("eno2", "Down", "", "3c:ec:ef:00:00:02"),
    ]
    assert "S3cret" not in repr(one)


def test_its_apps_are_containers(nas):
    _, listing = read(nas)
    (app,) = [one for one in listing.objects if one.kind == "container"]
    assert app.external_id == "container:app:jellyfin" and listing.whole == {"container:app:"}
    assert {key: value for key, value in app.fields.items() if value} == {
        "name": "jellyfin",
        "container_type": "App",
        "image": "jellyfin/jellyfin:10.10.7",
        "version": "10.10.7_1.2.3",
        "open_ports": "30013 to 8096/tcp",
    }
    assert app.facts == [("State", "Running"), ("Update", "Available")]
    assert app.identifiers == {("container", "ab" * 32)}

    # One that could not be read says nothing about what was there.
    nas.errors["app.query"] = {"code": -32001, "message": "m", "data": {"error": 13}}
    _, listing = read(nas)
    assert listing.unread == {"container:app:"} and not listing.whole


def test_only_what_reads_is_asked_and_over_one_login(nas):
    with client(nas) as line:
        truenas.check(line)
        truenas.read(line)
    assert nas.logins == 1
    assert [method for method, _ in nas.asked] == list(truenas._CALLS)
    # Without it TrueNAS leaves out which pool a disk is in.
    assert dict(nas.asked)["disk.query"] == [[], {"extra": {"pools": True}}]


def test_its_pools_are_storage(nas):
    _, listing = read(nas)
    (pool,) = [one for one in listing.objects if one.kind == "storage"]
    assert (pool.kind, pool.external_id, pool.links) == (
        "storage",
        "pool:tank",
        {("part_of", "self")},
    )
    assert pool.fields == {"name": "tank", "storage_type": "ZFS pool", "capacity": "32.7 TiB"}
    facts = dict(pool.facts)
    assert (facts["State"], facts["Free"]) == ("Degraded", "10.9 TiB")
    assert facts["Layout"] == "Mirror of 2 disks, Cache: 1 disk"
    assert table(pool, "Disks") == [
        ("sda", "ZL200001", "Data", "Mirror", "Online"),
        ("987", "", "Data", "Mirror", "Unavail"),
        ("nvme0n1", "S6AB00001", "Cache", "", "Online"),
    ]


def test_the_networks_it_is_in(nas):
    def port(name: str, *addresses: tuple, kind: str = "VLAN", **more) -> dict:
        aliases = [{"type": t, "address": a, "netmask": m} for t, a, m in addresses]
        return {"name": name, "type": kind, "state": {"aliases": aliases, "mtu": 9000}} | more

    nas.answers["interface.query"] += [
        port("vlan20", ("INET", "198.51.100.30", "255.255.255.0"), vlan_tag=20, description="VMs")
        | {"vlan_parent_interface": "eno2"},
        port("vlan30", vlan_tag=30),
        port("br30", ("INET", "203.0.113.5", 24), kind="BRIDGE", bridge_members=["vlan30"]),
        port("br0", ("INET", "10.0.0.5", 8), kind="BRIDGE", bridge_members=["eno1", "vlan30"]),
        port("eno3", ("INET", "10.1.0.5", 24), ("INET", "10.2.0.5", 24), kind="PHYSICAL"),
        port("eno4", ("INET6", "2001:db8::5", 64), kind="PHYSICAL"),
        port("docker0", ("INET", "172.17.0.1", 16), kind="BRIDGE"),
        port("odd", ("INET", "x", 24), ("INET", "192.0.2.1", None), kind="PHYSICAL"),
    ]
    found = [one for one in read(nas)[1].objects if one.kind == "network"]
    assert [
        (one.external_id, one.name, one.fields["vlan"], one.fields["subnet"]) for one in found
    ] == [
        ("network:eno1", "eno1", "", "192.0.2.0/24"),
        ("network:vlan20", "VMs", "20", "198.51.100.0/24"),
        ("network:vlan30", "vlan30", "30", ""),
        ("network:br30", "br30", "30", "203.0.113.0/24"),
        ("network:br0", "br0", "", "10.0.0.0/8"),
        ("network:eno3", "eno3", "", "10.1.0.0/24"),
        ("network:eno3:10.2.0.0/24", "eno3", "", "10.2.0.0/24"),
        ("network:eno4", "eno4", "", "2001:db8::/64"),
    ]
    assert found[1].links == {("connected_to", "self")}
    facts = dict(found[1].facts)
    assert (facts["On port"], facts["Address of the device"]) == ("eno2", "198.51.100.30")


def test_a_virtual_one(nas):
    nas.answers["system.info"] |= {"system_manufacturer": "QEMU", "system_product": "Standard PC"}
    one, _ = read(nas)
    assert one.kind == "vm" and one.fields["cpus"] == "8" and "model" not in one.fields


# ---- what goes wrong ----


def test_a_key_that_is_not_accepted(nas):
    nas.key = "another"
    with pytest.raises(Refused, match="does not accept the API key"):
        read(nas)
    assert nas.logins == 1 and nas.asked == []


def test_a_user_that_may_not_read_everything(nas):
    nas.errors["disk.query"] = {"code": -32001, "message": "m", "data": {"error": 13}}
    nas.errors["vm.query"] = {"code": -32601, "message": "Method does not exist"}
    nas.errors["pool.query"] = {"code": -32001, "message": "m", "data": {"reason": "[E] broke."}}
    one, listing = read(nas)
    assert not listing.complete and one.keep_parts == {"disk"}
    # What this TrueNAS does not have is no problem.
    assert listing.problems == [
        "Disks: the user of the key may not read it.",
        "Storage pools: [E] broke.",
    ]
    found, _ = truenas.check(client(nas))
    counts = {words: number for words, number, _ in found}
    assert counts["Disks"] is None and counts["System"] == 1 and counts["Apps"] == 1
    assert "Virtual machines" not in counts


def test_without_the_system_itself_nothing_is_known(nas):
    nas.errors["system.info"] = {"code": -32001, "message": "m", "data": {"error": 13}}
    with pytest.raises(CollectorError, match="System: the user of the key may not read it"):
        read(nas)


def test_what_is_no_truenas(nas):
    nas.trouble = "web"
    with pytest.raises(CollectorError, match=r"TrueNAS 25\.04 or newer"):
        read(nas)
    nas.trouble = "mute"
    with pytest.raises(CollectorError, match="was lost"):
        read(nas)


def test_the_key_is_not_sent_to_a_certificate_nobody_trusted(nas, tmp_path):
    with pytest.raises(tls.NotTrusted, match="not trusted"):
        truenas.read(client(nas, certificate=None))
    before = nas.certificate
    nas.new_certificate(tmp_path / "other")
    with pytest.raises(tls.NotTrusted):
        truenas.read(client(nas, certificate=before))
    assert nas.logins == 0


def test_nobody_there(nas):
    nas.close()
    with pytest.raises(CollectorError, match="cannot be reached"):
        read(nas)


def test_long_messages_both_ways(nas):
    """Over 65535 bytes a message says its length in another way."""
    nas.answers["system.info"]["hostname"] = "n" * 70_000
    one, _ = read(nas)
    assert len(one.name) == 70_000
    trust = tls.context(nas.certificate)
    line = WebSocket("127.0.0.1", nas.port, "/api/current", trust, 5)
    with pytest.raises(Broken, match="closed"):
        line.send('{"method": "close me"}' + " " * 60_000, 5)
        line.receive()
    line.close()


# ---- together with another way ----


def test_it_is_suggested_only_for_a_truenas():
    def hints(system: str) -> str:
        one = Observed("self", "device", "n", fields={"device_type": "NAS", "os": system})
        return " ".join(how for row in device.origins([("snmp", one, True)]) for how, _ in row.how)

    assert "TrueNAS API" in hints("TrueNAS 25.10.1")
    assert "TrueNAS API" not in hints("DSM 7.2")


def test_from_adding_it_to_its_asset(admin, db, engine, settings, nas):
    login = add_login(admin, db, "token", token=KEY)
    assert "docs/truenas.md" in admin.get("/sources/new?kind=device").text
    given = {"kind": "device", "name": "vault", "address": "127.0.0.1", "interval_minutes": "60"}
    given |= {"truenas_credential_id": login, "truenas_port": str(nas.port)}
    assert admin.submit("/sources/new", **given).headers["location"] == "/sources/1/test"
    page = admin.get("/sources/1/test").text
    assert "Unknown certificate" in page and "Trust this certificate" in page
    assert "ssh-keygen" not in page and nas.logins == 0
    shown = re.search(r'name="fingerprint" value="([^"]+)"', page)[1]
    wrong = admin.submit("/sources/1/trust", way="truenas", fingerprint="AA")
    assert wrong.status_code == 400 and "another certificate" in wrong.text
    assert admin.submit("/sources/1/trust", way="truenas", fingerprint=shown).status_code == 303
    page = admin.get("/sources/1/test").text
    assert "Over TrueNAS API" in page and "Temperatures of disks" in page

    def go() -> SyncRun:
        admin.submit("/sources/1/sync")
        (run_id,) = sync.claim(db)
        sync.run(engine, settings, run_id)
        db.expire_all()
        return db.get(SyncRun, run_id)

    assert go().state == "ok"
    page = admin.get(f"/assets/{db.scalar(select(Asset.id))}").text
    for words in ("TrueNAS 25.10.1", "ZL200001", "jellyfin", "Degraded, needs attention"):
        assert words in page
    page = admin.get("/sources/1").text
    assert "TrueNAS API" in page and re.search(r", valid until 20\d\d-", page)
    assert KEY not in page

    nas.key = "another"
    assert go().state == "failed"
    assert db.scalar(select(SourceWay)).refusals == 1
