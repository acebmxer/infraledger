"""Reading network equipment over NETCONF and RESTCONF, which have the same data models."""

from __future__ import annotations

import pytest

from app.collectors import cli_systems, device, netconf, restconf, yang
from app.collectors.base import CollectorError, Observed, Refused
from app.collectors.tls import NotTrusted
from app.collectors.ways import WAYS
from tests import fake_api, fake_netconf
from tests.fake_api import Reply
from tests.fake_netconf import IETF, IOS_XE, OPENCONFIG, FakeNetconf


@pytest.fixture
def start(tmp_path):
    made = []

    def make(how: str, models=(), **more):
        models = dict(models)
        if how == "netconf":
            made.append(FakeNetconf(models, **more))
        else:
            made.append(fake_netconf.restconf(tmp_path / f"web{len(made)}", models, **more))
        return made[-1]

    yield make
    for one in made:
        one.close()


def listing(fake, **login: str):
    module = netconf if isinstance(fake, FakeNetconf) else restconf
    return module.read(module.connect(fake.settings, fake_api.LOGIN | login))


def read(fake) -> tuple[Observed, dict[str, list], list[Observed]]:
    found = listing(fake)
    assert found.complete, found.problems
    one, *others = found.objects
    return one, {table.title: table.rows for table in one.tables}, others


BOTH = pytest.mark.parametrize("how", ["netconf", "restconf"])


@BOTH
def test_the_models_of_cisco(start, how):
    one, tables, others = read(start(how, IOS_XE))
    assert one.kind == "device" and one.fields == {
        "name": "sw1",
        "device_type": "Switch",
        "manufacturer": "Cisco",
        "model": "C9300-24T",
        "serial_number": "FOC0000X001",
        "os": "IOS XE 17.9.4",
        "firmware": "17.9.4",
        "ip_address": "192.0.2.2",
        "mac_address": "3c:ec:ef:10:00:01, 3c:ec:ef:10:00:02",
    }
    parts = [(part.kind, part.serial_number) for part in one.parts if part.kind != "port"]
    assert parts == [("psu", "ART0000X001")]
    assert tables["Port status"] == [
        ("GigabitEthernet1/0/1", "Up", "1 Gb/s", "to the office", "3c:ec:ef:10:00:01"),
        ("GigabitEthernet1/0/2", "Down", "", "", "3c:ec:ef:10:00:02"),
    ]
    # LLDP and CDP tell of the same neighbour.
    assert tables["Neighbours"] == [("GigabitEthernet1/0/1", "core1.example.com", "Eth1/48")]
    assert tables["VLANs"] == [("10", "Office LAN")]
    assert tables["MAC addresses seen"] == [("10", "3c:ec:ef:30:00:01", "Gi1/0/1")]
    assert tables["IP addresses seen"] == [("192.0.2.77", "3c:ec:ef:30:00:01", "Vlan10")]
    assert [net.fields.get("subnet") for net in others] == ["192.0.2.0/24"]


@BOTH
def test_the_models_of_openconfig(start, how):
    fake = start(how, OPENCONFIG)
    one, tables, others = read(fake)
    assert one.fields == {
        "name": "leaf1",
        "device_type": "Switch",
        "manufacturer": "Arista",
        "model": "DCS-7050SX3-48YC8",
        "serial_number": "JPE0000X001",
        "os": "EOS 4.31.2F",
        "firmware": "4.31.2F",
        "ip_address": "198.51.100.1",
        "mac_address": "3c:ec:ef:a0:00:01",
    }
    assert ("serial", "arista:JPE0000X001") in one.identifiers
    assert ("psu", "PSU0000X001") in {(part.kind, part.serial_number) for part in one.parts}
    assert tables["Port status"][0][:4] == ("Ethernet1", "Up", "10 Gb/s", "to the server")
    assert tables["Neighbours"] == [("Ethernet1", "sw1", "Gi1/0/2")]
    assert one.neighbours[0].address == "192.0.2.2"
    assert tables["VLANs"] == [("30", "guests")]
    assert tables["MAC addresses seen"] == [("30", "3c:ec:ef:30:00:01", "Ethernet1")]
    assert tables["IP addresses seen"] == [("198.51.100.7", "3c:ec:ef:30:00:01", "Ethernet1.30")]
    # The one behind a port of its own, and the one of the switch.
    assert [net.fields["subnet"] for net in others] == ["198.51.100.0/24", ""]
    # Two details are in the same place, which is asked for once.
    asked = [str(one) for one in fake.asked if "network-instances" in str(one)]
    assert len(asked) == 1


@BOTH
def test_the_models_of_the_ietf(start, how):
    one, tables, _ = read(start(how, IETF))
    assert (one.fields["name"], one.fields["model"]) == ("tor1", "S5248F-ON")
    assert (one.fields["manufacturer"], one.fields["firmware"]) == ("Dell", "10.5.4")
    assert one.fields["ip_address"] == "192.0.2.8"
    assert ("psu", "PS0000X001") in {(part.kind, part.serial_number) for part in one.parts}
    # The state and the description come from two places.
    assert tables["Port status"] == [
        ("ethernet1/1/1", "Up", "25 Gb/s", "to the server", "3c:ec:ef:d0:00:01")
    ]
    assert tables["IP addresses seen"] == [("192.0.2.77", "3c:ec:ef:30:00:01", "vlan10")]


def test_the_oldest_way_to_end_an_answer(start):
    assert read(start("netconf", IOS_XE, chunked=False))[0].fields["name"] == "sw1"


def test_only_the_models_that_a_device_names_are_asked_for(start):
    says = tuple(f"http://example.com/{name}?module={name}&revision=x" for name, _ in OPENCONFIG)
    fake = start("netconf", OPENCONFIG, says=says)
    read(fake)
    assert "native" not in fake.asked and "hardware" not in fake.asked
    assert fake.asked[-1] == "close-session"
    # And without such a list, all of them.
    fake = start("restconf", OPENCONFIG, lists=False)
    assert read(fake)[0].fields["name"] == "leaf1"


def test_restconf_in_another_place(start):
    fake = start("restconf", IETF, root="/rests")
    assert read(fake)[0].fields["name"] == "tor1"
    assert not any(path.startswith("/restconf") for _, path in fake.asked)
    # The login is not taken to another server.
    fake = start("restconf", IETF)
    link = "<Link rel='restconf' href='//192.0.2.99/restconf'/>"
    fake.answers["/.well-known/host-meta"] = Reply(link)
    assert read(fake)[0].fields["name"] == "tor1"


def test_junos_takes_the_commands_of_its_command_line(start):
    says = ("http://xml.juniper.net/netconf/junos/1.0",)
    words = {
        "show version": fake_api.JUNOS["<get-software-information/>"],
        "show chassis hardware": fake_api.JUNOS["<get-chassis-inventory/>"],
        "show interfaces": fake_api.JUNOS["<get-interface-information/>"],
    }
    fake = start("netconf", says=says, commands=words)
    one, tables, _ = read(fake)
    assert one.fields["name"] == "ex1" and one.fields["os"] == "Junos 23.4R2.13"
    assert one.fields["serial_number"] == "NX0000X0001"
    assert tables["Port status"][0][0] == "ge-0/0/0"
    assert all(one.startswith("show ") for one in fake.asked[:-1])


def test_comware_takes_them_too(start):
    words = {
        "display version": "HPE Comware Software, Version 7.1.070, Release 6710\n"
        "HPE FF 5710 48SFP+ 6QS+ 2QS28 Switch uptime is 1 week",
        "display device manuinfo": " DEVICE_SERIAL_NUMBER : CN00X00002\n"
        " MAC_ADDRESS : 3CEC-EFE0-0000",
    }
    says = ("http://www.hp.com/netconf/base:1.0",)
    one, *_ = read(start("netconf", says=says, commands=words))
    assert one.fields["name"] == "agg1" and one.fields["os"] == "Comware 7.1.070"
    assert one.fields["serial_number"] == "CN00X00002"


# ---- what goes wrong ----


@BOTH
def test_a_refused_login_is_tried_once(start, how):
    fake = start(how, IOS_XE)
    with pytest.raises(Refused) as told:
        listing(fake, password="not-this-one")
    tries = fake.sign_ins if how == "netconf" else fake.refused
    assert tries == 1 and "not-this-one" not in str(told.value)


@BOTH
def test_nothing_is_sent_before_it_is_trusted(start, how):
    fake = start(how, IOS_XE)
    module = netconf if how == "netconf" else restconf
    with pytest.raises(NotTrusted):
        settings = fake.settings | {"host_key": None, "certificate": None}
        module.read(module.connect(settings, fake_api.LOGIN))
    assert fake.asked == []


@BOTH
def test_what_the_login_may_not_read(start, how):
    fake = start(how, IOS_XE)
    if how == "netconf":
        fake.errors = {"interfaces": ("access-denied", ""), "vlans": ("operation-failed", "Busy.")}
    else:
        root = "/restconf/data/Cisco-IOS-XE-"
        fake.answers[f"{root}interfaces-oper:interfaces"] = Reply("", 403)
        fake.answers[f"{root}vlan-oper:vlans"] = Reply("", 500)
    found = listing(fake)
    busy = "Busy" if how == "netconf" else "the device answered with error 500"
    assert found.problems == ["Network ports: the login may not read it.", f"VLANs: {busy}."]
    assert not found.complete and len(found.objects) == 1
    assert found.objects[0].fields["serial_number"] == "FOC0000X001"
    module = netconf if how == "netconf" else restconf
    rows, _ = module.check(module.connect(fake.settings, fake_api.LOGIN))
    assert rows[0][0] == "Data models used" and ("VLANs", None, busy) in rows


@BOTH
def test_a_device_without_any_of_the_models(start, how):
    with pytest.raises(CollectorError, match="tells nothing over (NETCONF|RESTCONF)") as told:
        listing(start(how, {}))
    assert not isinstance(told.value, Refused)


def test_an_ssh_server_without_netconf(start):
    fake = start("netconf", IOS_XE)
    fake.greets = False
    with pytest.raises(CollectorError, match="Check that NETCONF is turned on|was lost"):
        listing(fake)


def test_an_answer_that_is_too_large(start, monkeypatch):
    monkeypatch.setattr(netconf, "_LARGEST", 600)
    with pytest.raises(CollectorError, match="does not speak NETCONF"):
        listing(start("netconf", IOS_XE))


# ---- the lists ----


def test_nothing_it_sends_changes_anything():
    for detail in yang.DETAILS:
        for place in detail.places:
            question = netconf._question(place)
            assert question.startswith("<get><filter ") and place.namespace in question
    for name, how in netconf._TYPED.values():
        (system,) = [one for one in cli_systems.SYSTEMS if one.name == name]
        assert how.count("{}") == 1
        assert all(one.startswith(("show ", "display ")) for one in system.commands)


def test_the_form_offers_them_where_they_fit():
    def one(kind: str = "device", **fields: str) -> Observed:
        return Observed("self", kind, "x", fields=fields)

    for key in ("netconf", "restconf"):
        way = WAYS[key]
        assert device.fits(way, None)
        assert device.fits(way, one(device_type="Switch", manufacturer="Arista Networks"))
        assert device.fits(way, one("vm", os="IOS XE 17.9.4"))
        for other in (
            one(device_type="Switch", manufacturer="Netgear"),
            one(device_type="NAS"),
            one(device_type="Firewall", os="OPNsense 25.7"),
            one("vm", os="Debian 13"),
            one("vm"),
        ):
            assert not device.fits(way, other)
