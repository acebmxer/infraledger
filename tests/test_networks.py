"""The networks of a device, over every way it can be read."""

from __future__ import annotations

import pytest
from sqlalchemy import select

from app.collectors import device, snmp, ssh
from app.collectors.base import Observed
from app.collectors.networks import Port, networks
from app.models import Asset, Relationship
from tests.fake_snmp import COMMUNITY, FakeSnmp, oid
from tests.fake_ssh import SERVER, TRUENAS

LINKS = r"""1: lo: <LOOPBACK,UP> mtu 65536 qdisc noqueue state UNKNOWN \    link/loopback
2: eno1: <BROADCAST,UP> mtu 9000 qdisc mq state UP mode DEFAULT \    link/ether 3c:ec:ef:00:01:01
3: eno2: <BROADCAST,UP> mtu 1500 qdisc mq master br0 state UP \    link/ether 3c:ec:ef:00:01:02
4: v20@eno1: <UP> mtu 1500 state UP \    vlan protocol 802.1Q id 20 <REORDER_HDR> \    alias Phones
5: v30@eno1: <UP> mtu 1500 master br30 state UP \    vlan protocol 802.1Q id 30 <REORDER_HDR>
6: br30: <UP> mtu 1500 state UP \    link/ether 3c:ec:ef:00:01:01 \    bridge forward_delay 1500
7: eth0@if9: <UP> mtu 1500 state UP \    link/ether 3c:ec:ef:00:01:07
"""
ADDRESSES = r"""1: lo    inet 127.0.0.1/8 scope host lo
2: eno1    inet 192.0.2.20/24 brd 192.0.2.255 scope global eno1
2: eno1    inet 192.0.2.21/24 scope global secondary eno1
2: eno1    inet6 2001:db8::20/64 scope global
4: v20    inet 198.51.100.20/25 scope global v20
6: br30    inet 203.0.113.20/24 scope global br30
8: wg0    inet 203.0.113.99/32 scope global wg0
9: docker0    inet 172.17.0.1/16 scope global docker0
"""


def over_ssh(answers: dict, system: str = "Linux") -> list[Observed]:
    given = ssh._Answers("192.0.2.20", system)
    for key, words in answers.items():
        given.given[key] = ssh._Answer(str(words), 0)
    return ssh._Computer(given).networks()


def short(found: list[Observed]) -> list[tuple[str, str, str, str]]:
    return [
        (one.external_id.removeprefix("network:"), one.name, one.fields["vlan"])
        + (one.fields["subnet"],)
        for one in found
        if one.kind == "network"
    ]


def test_a_linux_computer():
    found = over_ssh(SERVER | {"links": LINKS, "addresses": ADDRESSES})
    assert short(found) == [
        ("eno1", "eno1", "", "192.0.2.0/24"),
        ("v20", "Phones", "20", "198.51.100.0/25"),
        ("v30", "v30", "30", ""),
        ("br30", "br30", "30", "203.0.113.0/24"),
    ]
    assert found[0].links == {("connected_to", "self")}
    assert dict(found[0].facts)["Address of the device"] == "192.0.2.20, 192.0.2.21"
    assert dict(found[1].facts)["On port"] == "eno1"
    # A small system whose "ip" knows less still has those with an address.
    assert short(over_ssh(SERVER | {"links": ""})) == [("eno1", "eno1", "", "192.0.2.0/24")]


def test_a_freebsd_computer():
    more = (
        "vlan20: flags=8843<UP> metric 0 mtu 1500\n\tdescription: Phones\n"
        "\tinet 198.51.100.5 netmask 0xffffff80 broadcast 198.51.100.127\n"
        "\tvlan: 20 vlanproto: 802.1q vlanpcp: 0 parent interface: ix0\n"
        "bridge1: flags=8843<UP> metric 0 mtu 1500\n\tinet6 2001:db8::5 prefixlen 64\n"
        "\tmember: vlan20 flags=143<LEARNING>\n"
    )
    assert short(over_ssh(TRUENAS | {"nics": str(TRUENAS["nics"]) + more}, "FreeBSD")) == [
        ("ix0", "ix0", "", "192.0.2.0/24"),
        ("vlan20", "Phones", "20", "198.51.100.0/25"),
        ("bridge1", "bridge1", "20", "2001:db8::/64"),
    ]


@pytest.fixture
def start():
    made = []

    def make(name: str, **masks: bytes) -> FakeSnmp:
        fake = FakeSnmp(name)
        made.append(fake)
        column = oid(snmp._TABLES["Addresses"]["ip_mask"])
        for key in [key for key in fake.rows if key[:-4] == oid("1.3.6.1.2.1.4.20.1.2")]:
            fake.rows[column + key[-4:]] = bytes((255, 255, 255, 0))
        return fake

    yield make
    for one in made:
        one.close()


def over_snmp(fake: FakeSnmp):
    return snmp.read(snmp.connect(fake.settings, {"community": COMMUNITY}))


def test_a_switch(start):
    fake = start("switch-cisco")
    fake.rows[oid("1.3.6.1.4.1.9.9.46.1.3.1.1.4.1.1002")] = b"fddi-default"
    found = short(over_snmp(fake).objects)
    assert ("vlan:2", "lan-2", "2", "") in found and ("vlan:10", "lan-10", "10", "") in found
    assert [one for one in found if one[2] == "1002"] == []
    # Its own addresses are in one too.
    assert any(subnet == "192.0.2.0/24" for _, _, _, subnet in found)
    assert len(short(over_snmp(start("switch-unifi")).objects)) >= 4


def test_any_other_device_over_snmp(start):
    (one,) = short(over_snmp(start("printer")).objects)
    assert one[3] == "192.0.2.0/24"
    nas = short(over_snmp(start("nas")).objects)
    assert nas and not any(key.startswith(("lo", "docker", "br-")) for key, *_ in nas)


def test_a_switch_that_breaks_off_tells_no_half_of_it(start, monkeypatch):
    monkeypatch.setattr("app.collectors.snmp_client._PAUSE", 0)
    fake = start("switch-cisco")
    fake.broken = {oid(snmp._TABLES["VLANs"]["vlan_name_cisco"])}
    listing = over_snmp(fake)
    assert not listing.complete and short(listing.objects) == []


def test_the_own_end_of_a_vlan_belongs_to_it():
    ports = [
        Port("Vlan10", ["192.0.2.1/24", "198.51.100.1/24"]),
        Port("Vlan30", ["203.0.113.1/24"]),
        Port("Ethernet1/1", ["10.0.0.1/30"], words="to the router"),
        Port("Ethernet1/2"),
        Port("odd", ["x", "192.0.2.1/None"]),
    ]
    assert short(networks("self", ports, {10: "office", 20: ""})) == [
        ("Vlan30", "Vlan30", "", "203.0.113.0/24"),
        ("Ethernet1/1", "to the router", "", "10.0.0.0/30"),
        ("vlan:10", "office", "10", "192.0.2.0/24"),
        ("vlan:10:198.51.100.0/24", "office", "10", "198.51.100.0/24"),
        ("vlan:20", "VLAN 20", "20", ""),
    ]


def test_two_ways_tell_of_one_network():
    (plain,) = networks("self", [Port("v20", ["192.0.2.5/24"])], {})
    (named,) = networks("self", [Port("v20", ["192.0.2.5/24"], vlan=20, words="Office")], {})
    for both in (device._more(plain, named), device._more(named, plain)):
        assert both.fields == {"name": "Office", "vlan": "20", "subnet": "192.0.2.0/24"}
        assert both.name == "Office"


def test_each_device_keeps_its_own(db, make, say, viewer):
    def box(name: str) -> Observed:
        return Observed("self", "device", name, fields={"name": name})

    for name in ("core-sw", "nas"):
        source = make(name)
        for _ in range(2):
            say(source, box(name), *networks("self", [Port("v20", vlan=20, words="Office")], {}))
    found = db.scalars(select(Asset).where(Asset.kind == "network")).all()
    assert [one.name for one in found] == ["Office", "Office"]
    assert len(db.scalars(select(Relationship)).all()) == 2
    first, second = viewer.get("/assets?kind=network").text.split("<h2")[1:]
    assert ">core-sw</a> (1)" in first and ">nas</a> (1)" in second
    page = viewer.get(f"/sources/{source.id}").text
    assert ">nas</a>" in page and ">Office</a>" not in page
