"""Reading switches, routers and firewalls with the commands of their own systems."""

from __future__ import annotations

import time

import pytest

from app.collectors import cli, cli_systems, device, equipment, ssh
from app.collectors.base import CollectorError, Observed, Refused
from app.collectors.tls import NotTrusted
from app.collectors.values import maker_key
from app.collectors.ways import WAYS
from tests.fake_cli import FORTIOS, IOS, ROUTEROS, FakeCli


@pytest.fixture
def start():
    made = []

    def make(*given, **more) -> FakeCli:
        made.append(FakeCli(*given, **more))
        return made[-1]

    yield make
    for one in made:
        one.close()


def listing(fake: FakeCli, **login: str):
    return cli.read(cli.connect(fake.settings, fake.login | login))


def read(fake: FakeCli) -> Observed:
    found = listing(fake)
    assert found.complete, found.problems
    return found.objects[0]


def table(found: Observed, title: str) -> list[tuple[str, ...]]:
    return next((one.rows for one in found.tables if one.title == title), [])


# With pages of a few lines, the answers must come out the same as in one piece.
@pytest.mark.parametrize("page", [0, 4])
def test_a_switch(start, page):
    fake = start(IOS, page=page)
    found = listing(fake)
    assert found.complete, found.problems
    one, *nets = found.objects
    assert one.fields == {
        "name": "sw1",
        "device_type": "Switch",
        "manufacturer": "Cisco",
        "model": "C9300-24T",
        "serial_number": "FOC0000X001",
        "os": "IOS XE 17.9.4",
        "firmware": "17.9.4",
        "ip_address": "192.0.2.2",
        "mac_address": "3c:ec:ef:10:00:00",
    }
    assert ("serial", "cisco:FOC0000X001") in one.identifiers
    parts = [(p.kind, p.name, p.serial_number) for p in one.parts if p.kind != "port"]
    assert parts == [
        ("psu", "Switch 1 - Power Supply A", "ART0000X001"),
        ("transceiver", "Te1/1/1", "AVD0000X001"),
    ]
    ports = [p.name for p in one.parts if p.kind == "port"]
    assert ports == ["GigabitEthernet1/0/1", "GigabitEthernet1/0/2", "TenGigabitEthernet1/1/1"]
    assert one.quiet_ports == {"GigabitEthernet1/0/2"}
    office = ("GigabitEthernet1/0/1", "Up", "1 Gb/s", "to the office", "3c:ec:ef:10:00:01")
    assert office in table(one, "Port status")
    # Both protocols tell of the same neighbour: it is there once, with all that says who it is.
    lines = {line.port: line for line in one.neighbours}
    assert len(one.neighbours) == 2
    core = lines["TenGigabitEthernet1/1/1"]
    assert (core.name, core.remote_port) == ("core1.example.com", "Eth1/48")
    assert core.identifiers == {("mac", "3c:ec:ef:20:00:00"), ("serial", "cisco:FDO0000X009")}
    assert core.address == "192.0.2.3" and not lines["GigabitEthernet1/0/1"].address
    assert table(one, "VLANs") == [("1", "default"), ("10", "Office LAN")]
    seen = [("10", "3c:ec:ef:30:00:01", "GigabitEthernet1/0/1")]
    assert table(one, "MAC addresses seen") == seen
    assert table(one, "IP addresses seen") == [("192.0.2.77", "3c:ec:ef:30:00:01", "Vlan10")]
    assert table(one, "DHCP leases") == [
        ("192.0.2.77", "3c:ec:ef:30:00:01", ""),
        ("192.0.2.78", "3c:ec:ef:30:00:02", ""),
    ]
    office_net = next(net for net in nets if net.fields["vlan"] == "10")
    assert (office_net.name, office_net.fields["subnet"]) == ("Office LAN", "192.0.2.0/24")
    # One sign-in, and nothing asked that is not on the list.
    assert fake.sign_ins == 1
    assert fake.asked == list(next(s for s in cli_systems.SYSTEMS if s.name == "IOS").commands)


def test_a_router_that_takes_commands_without_a_command_line(start):
    fake = start(ROUTEROS, version="ROSSSH", refusal="bad command name")
    found = listing(fake)
    one, *nets = found.objects
    fields = one.fields
    assert (fields["name"], fields["model"]) == ("edge router", "RB5009UG+S+")
    assert (fields["device_type"], fields["os"]) == ("Router", "RouterOS 7.15.3")
    assert fields["ip_address"] == "198.51.100.1"  # not the one that is turned off
    assert [(p.name, p.details) for p in one.parts] == [
        ("ether1", "3c:ec:ef:40:00:01, to the provider"),
        ("ether2", "3c:ec:ef:40:00:02"),
    ]
    assert [(n.port, n.name, n.remote_port, n.address) for n in one.neighbours] == [
        ("ether2", "sw1", "GigabitEthernet1/0/2", "192.0.2.2")
    ]
    assert table(one, "DHCP leases") == [("198.51.100.7", "3c:ec:ef:30:00:01", "phone")]
    assert [(n.name, n.fields["vlan"], n.fields["subnet"]) for n in nets] == [
        ("guests", "30", "198.51.100.0/24")
    ]


def test_a_firewall_is_found_with_its_own_question(start):
    fake = start(FORTIOS, "fw1 $ ", refusal="Unknown action 0\nCommand fail. Return code -1")
    one = read(fake)
    assert (one.fields["device_type"], one.fields["model"]) == ("Firewall", "FortiGate 60F")
    assert one.fields["os"] == "FortiOS 7.4.4" and one.fields["ip_address"] == "203.0.113.2"
    assert [p.name for p in one.parts] == ["wan1"]
    assert fake.asked[:2] == ["show version", "get system status"]


def test_a_greeting_that_waits_for_a_key(start):
    assert read(start(IOS, greeting="Welcome\r\nPress any key to continue")).fields["name"] == "sw1"


def test_a_greeting_without_an_end_is_cut_off(start, monkeypatch):
    monkeypatch.setattr(cli, "_LARGEST", 100_000)
    fake = start(IOS, greeting="Welcome\r\n" * 50_000)
    with pytest.raises(CollectorError, match="does not stop writing"):
        cli.connect(fake.settings, fake.login).fetch()


@pytest.mark.parametrize(
    ("raw", "left"),
    [
        ("abc\b\bxy", "axy"),
        ("\b\bab\b\b\b\bc", "c"),
        ("--More--\b\b\b\b\b\b\b\b        \b\b\b\b\b\b\b\bnext", "next"),
        ("one\r\n\x1b[1mtwo\x1b[0m\b!\r\n", "one\ntw!\n"),
    ],
)
def test_what_a_cursor_wiped_out_is_gone(raw, left):
    assert cli.clean(raw) == left


def test_a_cursor_that_wipes_out_a_lot_takes_no_long_time():
    before = time.process_time()
    assert cli.clean("a\b" * 500_000 + "end") == "end"
    assert cli.clean("a" * 500_000 + "\b" * 500_000 + "end") == "end"
    assert time.process_time() - before < 5


def test_a_command_that_is_not_allowed_leaves_the_rest(start):
    fake = start({key: value for key, value in IOS.items() if "neighbors" not in key})
    one = read(fake)
    assert one.neighbours == [] and one.fields["model"] == "C9300-24T"


def test_a_command_without_an_end_keeps_what_is_recorded(start, monkeypatch):
    monkeypatch.setattr(cli, "_ANSWER", 1)
    fake = start(IOS)
    fake.stuck = "show vlan brief"
    found = listing(fake)
    assert not found.complete and "show vlan brief" in found.problems[0]
    # No half list of networks, and what was not reached is kept.
    assert len(found.objects) == 1 and "connected_to" in found.objects[0].keep_links
    assert found.objects[0].fields["model"] == "C9300-24T"


def test_what_can_go_wrong(start):
    fake = start(IOS)
    with pytest.raises(Refused, match="does not accept the login of reader") as told:
        listing(fake, password="wrong")
    assert "wrong" not in str(told.value) and fake.sign_ins == 1
    with pytest.raises(NotTrusted):
        cli.read(cli.connect(fake.settings | {"host_key": None}, fake.login))
    strange = start({}, "box>")
    with pytest.raises(CollectorError, match="system whose commands are not known"):
        listing(strange)
    assert strange.asked == list(cli_systems.QUESTIONS)


def test_no_command_changes_anything():
    for system in cli_systems.SYSTEMS:
        for command in system.commands:
            looks = command.startswith(("show ", "display ", "get ")) or " print" in command
            assert looks and not {";", ">", "\n"} & set(command), command


def test_the_form_offers_it_where_it_fits():
    def one(kind: str, **fields: str) -> Observed:
        return Observed("self", "device", "x", fields={"device_type": kind} | fields)

    way = WAYS["cli"]
    assert device.fits(way, None) and device.fits(way, one("Switch")) and device.fits(way, one(""))
    assert not device.fits(way, one("NAS")) and not device.fits(way, one("Server"))
    assert device.fits(way, one("Switch", manufacturer="Cisco Systems, Inc."))
    assert not device.fits(way, one("Switch", manufacturer="Ubiquiti"))
    assert not device.fits(way, one("Printer", manufacturer="HP"))
    # A closed box is not missing its disks; software on a computer is.
    assert "Disks" not in {gap.label for gap in device._missing(one("Firewall", os="FortiOS 7"))}
    assert "Disks" in {gap.label for gap in device._missing(one("Firewall", os="pfSense 2.7"))}


def test_it_is_advised_only_where_it_can_help():
    def advice(kind: str, maker: str) -> str:
        fields = {"device_type": kind, "manufacturer": maker}
        told = Observed("self", "device", "x", fields=fields)
        return str([origin.how for origin in device.origins([("snmp", told, True)])])

    assert "SSH command line" in advice("Switch", "Cisco")
    assert "SSH command line" not in advice("Switch", "Netgear")
    assert "SSH command line" not in advice("Printer", "HP")


def test_every_system_belongs_to_a_known_maker():
    for system in cli_systems.SYSTEMS:
        told = system.read(cli.Answers("192.0.2.2"))
        assert maker_key(told.maker) in cli.MAKERS, system.name


def test_the_way_for_computers_points_to_this_one(start):
    fake = start(IOS, refusal="Syntax error while parsing 'sh -c'")
    with pytest.raises(CollectorError, match="use SSH command line instead") as told:
        ssh.connect(fake.settings, fake.login).fetch()
    assert "Syntax error" not in str(told.value)


def test_an_address_is_not_the_name_of_a_port():
    card = "3cec.ef30.0001"
    assert equipment.neighbour("Eth1/1", "", card, card).remote_port == ""
    assert equipment.neighbour("Eth1/1", "sw2", "Eth1/48", card).remote_port == "Eth1/48"
