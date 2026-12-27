"""Reading a device over SNMP, with the answers of real ones."""

from __future__ import annotations

import datetime as dt

import pytest

from app.collectors import snmp, snmp_client
from app.collectors.base import CollectorError, Listing, Observed
from tests.fake_snmp import COMMUNITY, PRIVACY, FakeSnmp, oid

COLUMN = {name: oid(column) for group in snmp._TABLES.values() for name, column in group.items()}


@pytest.fixture
def start():
    made = []

    def make(name: str, **user: str) -> FakeSnmp:
        made.append(FakeSnmp(name, **user))
        return made[-1]

    yield make
    for one in made:
        one.close()


def listing(fake: FakeSnmp, **login: str) -> Listing:
    return snmp.read(snmp.connect(fake.settings, login or {"community": COMMUNITY}))


def read(fake: FakeSnmp, **login: str) -> Observed:
    found = listing(fake, **login)
    assert found.complete, found.problems
    return found.objects[0]


def parts(found: Observed, kind: str) -> list[tuple[str, str, str]]:
    return [(p.name, p.model, p.serial_number) for p in found.parts if p.kind == kind]


def table(found: Observed, title: str) -> list[tuple[str, ...]]:
    return next((table.rows for table in found.tables if table.title == title), [])


def test_a_switch_with_its_modules_and_neighbours(start):
    fake = start("switch-cisco")
    found = read(fake)
    assert found.kind == "device" and found.external_id == "self"
    fields = found.fields
    assert (fields["device_type"], fields["model"]) == ("Switch", "N9K-C92160YC-X")
    assert (fields["os"], fields["serial_number"]) == ("NX-OS 9.3(16)", "LEN233725BC")
    assert ("serial", "cisco:LEN233725BC") in found.identifiers
    assert [name for name, _, _ in parts(found, "psu")] == ["PowerSupply-1", "PowerSupply-2"]
    assert all(serial for _, _, serial in parts(found, "psu"))
    assert parts(found, "transceiver")[1][:2] == ("in port 1/47", "UC-DAC-SFP+")
    assert "Ethernet1/48" in [name for name, _, _ in parts(found, "port")]
    assert not any(name.startswith("Vlan") for name, _, _ in parts(found, "port"))

    lines = {line.port: line for line in found.neighbours}
    assert (lines["Ethernet1/47"].name, lines["Ethernet1/47"].remote_port) == (
        "device-1",
        "Port 25",
    )
    assert ("mac", "3c:ec:ef:00:00:0a") in lines["Ethernet1/47"].identifiers
    assert "Ethernet1/1" in found.quiet_ports and "Ethernet1/47" not in found.quiet_ports
    assert ("10", "lan-10") in table(found, "VLANs")
    assert ("1", "3c:ec:ef:00:00:0a", "Ethernet1/47") in table(found, "MAC addresses seen")
    # It is only ever asked.
    assert {what for what, _ in fake.asked} == {"get", "next"}


def test_ports_that_a_switch_leaves_out_of_its_table_of_numbers(start):
    fake = start("switch-cisco")
    seen = (1, 0x3C, 0xEC, 0xEF, 0, 0, 0x21)
    # Ethernet1/33 and 1/48 are not in it, and nor is what has no such port.
    for last, number in ((0x21, 129), (0x22, 189), (0x23, 133), (0x24, 4136)):
        fake.rows[(*COLUMN["seen_vlan"], *seen[:-1], last)] = number
    fake.rows[(*COLUMN["bridge_port"], 4136)] = 369098792
    assert not {(*COLUMN["bridge_port"], n) for n in (129, 189, 133)} & set(fake.rows)

    def ports() -> list[str]:
        rows = {mac: port for _, mac, port in table(read(fake), "MAC addresses seen")}
        return [rows[f"3c:ec:ef:00:00:{last}"] for last in (21, 22, 23, 24)]

    assert ports() == ["Ethernet1/33", "Ethernet1/48", "133", "369098792"]
    # Without the same steps everywhere, nothing is made up.
    fake.rows[(*COLUMN["bridge_port"], 9)], fake.rows[(*COLUMN["bridge_port"], 13)] = (
        fake.rows[(*COLUMN["bridge_port"], 13)],
        fake.rows[(*COLUMN["bridge_port"], 9)],
    )
    assert ports() == ["129", "189", "133", "369098792"]


def test_where_a_neighbour_can_be_managed(start):
    fake = start("switch-cisco")
    row = "1.0.8802.1.1.2.1.4.2.1.3.0.436231168.1"
    # An address of IPv4, one of IPv6, and one that makes no sense.
    fake.rows[oid(f"{row}.1.4.192.0.2.3")] = 2
    fake.rows[oid(f"{row}.2.16.{'.'.join(['32'] * 16)}")] = 2
    fake.rows[oid(f"{row.replace('436231168', '436224000')}.1.4.192.0.2.300")] = 2
    lines = {line.port: line.address for line in read(fake).neighbours}
    assert lines["Ethernet1/47"] == "192.0.2.3"
    assert sum(map(bool, lines.values())) == 1


def test_ipv6(start):
    fake = start("switch-cisco")
    seen = oid("1.3.6.1.2.1.4.35.1.4.83886080")
    address = (0x20, 1, 0x0D, 0xB8, *[0] * 11, 9)
    fake.rows[(*seen, 2, 16, *address)] = bytes.fromhex("3cecef000021")
    # On one cable only, and one of IPv4 that the older table has as well.
    fake.rows[(*seen, 2, 16, 0xFE, 0x80, *[0] * 13, 1)] = bytes.fromhex("3cecef000022")
    fake.rows[(*seen, 1, 4, 192, 0, 2, 10)] = bytes.fromhex("3cecef000001")
    # The management address of a neighbour that has only this one.
    row = oid("1.0.8802.1.1.2.1.4.2.1.3.0.436231168.1")
    fake.rows[(*row, 2, 16, *address)] = 2
    found = read(fake)
    (table,) = [one for one in found.tables if one.title == "IP addresses seen"]
    assert [(ip, card) for ip, card, _ in table.rows if ":" in ip] == [
        ("2001:db8::9", "3c:ec:ef:00:00:21")
    ]
    assert len([ip for ip, *_ in table.rows if ip == "192.0.2.10"]) == 1
    assert [line.address for line in found.neighbours if line.address] == ["2001:db8::9"]


def test_two_switches_name_each_other_by_something_both_have(start):
    cisco, unifi = read(start("switch-cisco")), read(start("switch-unifi"))
    assert (unifi.fields["manufacturer"], unifi.fields["firmware"]) == ("Ubiquiti", "8.0.8.17876")
    for one, other in ((cisco, unifi), (unifi, cisco)):
        assert any(line.identifiers & other.identifiers for line in one.neighbours)


def test_a_nas(start):
    found = read(start("nas"))
    assert (found.fields["device_type"], found.fields["os"]) == ("NAS", "TrueNAS 27.0.1")
    assert found.fields["memory"] == "46.3 GiB"
    assert parts(found, "cpu") == [("1", "AMD Ryzen 5 5600G with Radeon Graphics", "")]
    # Not the bridges of its containers.
    assert [name for name, _, _ in parts(found, "port")] == [
        "enp7s0",
        "enp8s0",
        "enp1s0f0np0",
        "enp1s0f1np1",
    ]
    assert ("Pool pool-1", "ONLINE") in found.facts
    # "unknown" was never filled in.
    assert dict(found.facts)["Location set there"] == ""


def test_a_printer(start):
    found = read(start("printer"))
    assert (found.fields["device_type"], found.fields["manufacturer"]) == ("Printer", "HP")
    assert found.fields["serial_number"] == "HNH5T97226"
    assert ("Pages printed", "224") in found.facts
    assert ("Black Cartridge HP W1410A", "83%") in found.facts


def test_a_computer_runs_as_long_as_it_says_and_not_as_its_snmp_service(start):
    fake = start("nas")
    service, computer = oid("1.3.6.1.2.1.1.3.0"), oid("1.3.6.1.2.1.25.1.1.0")

    def since() -> dt.datetime | None:
        told = dict(read(fake).facts).get("Running since")
        return told and dt.datetime.strptime(told, "%Y-%m-%d %H:%M UTC").replace(tzinfo=dt.UTC)

    day = 24 * 60 * 60 * 100
    fake.rows[service], fake.rows[computer] = day, 9 * day
    assert round((dt.datetime.now(dt.UTC) - since()) / dt.timedelta(days=1)) == 9
    # The usual service of Linux, when it may not tell that of the computer.
    del fake.rows[computer]
    fake.rows[oid("1.3.6.1.2.1.1.2.0")] = "1.3.6.1.4.1.8072.3.2.10"
    assert since() is None
    # Of any other device the first value is all there is.
    fake.rows[oid("1.3.6.1.2.1.1.2.0")] = "1.3.6.1.4.1.9.1.1"
    assert round((dt.datetime.now(dt.UTC) - since()) / dt.timedelta(days=1)) == 1


def test_a_table_that_fails_leaves_the_rest_and_says_so(start, monkeypatch):
    monkeypatch.setattr(snmp_client, "_PAUSE", 0)
    fake = start("switch-cisco")
    fake.broken = {COLUMN["part_serial"], COLUMN["lldp_id"]}
    found = listing(fake)
    assert not found.complete
    assert [line.partition(":")[0] for line in found.problems] == ["Hardware parts", "Neighbours"]
    device = found.objects[0]
    assert device.fields["name"] == "device-2" and len(parts(device, "port")) > 4
    # What could not be told stays as it was.
    assert {"psu", "transceiver"} <= device.keep_parts and "connected_to" in device.keep_links
    assert "serial_number" in device.keep_fields
    checked, _ = snmp.check(snmp.connect(fake.settings, {"community": COMMUNITY}))
    problems = {what: problem for what, _, problem in checked}
    assert problems["Hardware parts"] and not problems["Network ports"]


@pytest.mark.parametrize("privacy", PRIVACY)
@pytest.mark.parametrize("sign_in", ["MD5", "SHA-1", "SHA-256", "SHA-512"])
def test_every_way_to_sign_in_with_snmpv3(start, sign_in, privacy):
    fake = start("printer", auth_protocol=sign_in, privacy_protocol=privacy)
    login = fake.login | {"privacy_protocol": privacy.removesuffix(" (Cisco)")}
    assert read(fake, **login).fields["device_type"] == "Printer"


@pytest.mark.parametrize(
    ("wrong", "words"),
    [
        ({"username": "nobody"}, "does not know this SNMPv3 user"),
        ({"auth_password": "not this one"}, "sign-in password or method"),
        ({"auth_protocol": "MD5"}, "sign-in password or method"),
        ({"privacy_password": "not this one"}, "encryption password or method"),
        ({"privacy_protocol": "DES"}, "encryption password or method"),
    ],
)
def test_what_is_wrong_with_an_snmpv3_login(start, wrong, words):
    fake = start("printer")
    with pytest.raises(CollectorError, match=words) as told:
        listing(fake, **fake.login | wrong)
    assert "S3cret" not in str(told.value)


def test_silence_and_a_name_that_does_not_exist(start, monkeypatch):
    monkeypatch.setattr(snmp_client, "_TIMEOUT", 0.2)
    monkeypatch.setattr(snmp_client, "_RETRIES", 0)
    fake = start("printer")
    with pytest.raises(CollectorError, match="did not answer over SNMP. It may be off"):
        listing(fake, community="wrong")
    settings = fake.settings | {"host": "nowhere.invalid"}
    with pytest.raises(CollectorError, match="was not found"):
        snmp.read(snmp.connect(settings, {"community": COMMUNITY}))


def test_a_device_that_shows_nothing_is_no_device(start):
    fake = start("printer")
    fake.rows = {oid("1.3.6.1.2.1.1.5.0"): b"x"}
    with pytest.raises(CollectorError, match="Allow it to read the standard tables"):
        listing(fake)


# As each maker writes them, with made-up numbers: (number, description, its own values), then
# the type, maker, model, serial number and system that must come out.
MAKERS = {
    "FortiGate": (
        "12356.101.1.644",
        "",
        {"12356.101.4.1.1.0": "v7.2.6,build1575,230926 (GA.F)"},
        ("Firewall", "Fortinet", "", "", "FortiOS 7.2.6"),
    ),
    "Palo Alto": (
        "25461.2.3.54",
        "Palo Alto Networks PA-400 series firewall",
        {"25461.2.1.2.1.1.0": "10.1.14-h6", "25461.2.1.2.1.3.0": "0123000001"},
        ("Firewall", "Palo Alto Networks", "PA-400 series", "0123000001", "PAN-OS 10.1.14-h6"),
    ),
    "SonicWall without a number": (
        "",
        "SonicWALL TZ 570 (SonicOS 7.0.1-R1456)",
        {"8741.2.1.1.1.0": "TZ 570", "8741.2.1.1.2.0": "3CECEF000001"}
        | {"8741.2.1.1.3.0": "SonicOS 7.0.1-R1456"},
        ("Firewall", "SonicWall", "TZ 570", "3CECEF000001", "SonicOS 7.0.1-R1456"),
    ),
    "MikroTik": (
        "14988.1",
        "RouterOS CRS328-24P-4S+",
        {"14988.1.1.4.4.0": "7.15.3", "14988.1.1.7.3.0": "ABC1230001"},
        ("Switch", "MikroTik", "CRS328-24P-4S+", "ABC1230001", "RouterOS 7.15.3"),
    ),
    "Juniper": (
        "2636.1.1.1.2.135",
        "Juniper Networks, Inc. srx340 internet router, kernel JUNOS 15.1X49-D120.3, Build",
        {"2636.3.1.2.0": "Juniper SRX340 Internet Router", "2636.3.1.3.0": "CZ0000AF0001"},
        ("Firewall", "Juniper", "SRX340", "CZ0000AF0001", "Junos 15.1X49-D120.3"),
    ),
    "HPE Comware": (
        "25506.11.1.120",
        "HPE Comware Platform Software, Software Version 7.1.045, Release 2422P01\r\n"
        "HPE 5900AF-48G-4XG-2QSFP+ Switch\r\nCopyright (c) 2010-2015",
        {},
        ("", "HP", "5900AF-48G-4XG-2QSFP+", "", "Comware 7.1.045"),
    ),
    "Huawei": (
        "2011.2.23.291",
        "S5720-56C-PWR-EI-AC\nHuawei Versatile Routing Platform Software \r\n "
        "VRP (R) software,Version 5.170 (S5720 V200R010C00SPC600)",
        {},
        ("Switch", "Huawei", "S5720-56C-PWR-EI-AC", "", "VRP 5.170"),
    ),
    "Extreme": (
        "1916.2.199",
        "ExtremeXOS (X460G2-24x-10G4) version 30.7.2.1 30.7.2.1-patch1-58 by release-manager",
        {},
        ("Switch", "Extreme Networks", "X460G2-24x-10G4", "", "ExtremeXOS 30.7.2.1"),
    ),
    "Aruba CX": (
        "47196.4.1.1.1.100",
        "HPE ANW JL658A 6300M 24SFP+ 4SFP56 Swch FL.10.16.1006",
        {},
        ("Switch", "Aruba", "JL658A 6300M 24SFP+ 4SFP56", "", "AOS-CX 10.16.1006"),
    ),
    "pfSense": (
        "12325.1.1.2.1.1",
        "pfSense fw.example.com 2.7.2-RELEASE pfSense FreeBSD 14.0-CURRENT amd64",
        {},
        ("Firewall", "", "", "", "pfSense 2.7.2"),
    ),
    "IOS XE that does not say so": (
        "9.1.2494",
        "Cisco IOS Software [Everest], Catalyst L3 Switch Software (CAT9K_IOSXE), Version 16.6.7,",
        {},
        ("", "Cisco", "", "", "IOS XE 16.6.7"),
    ),
}


@pytest.mark.parametrize("name", MAKERS)
def test_what_each_maker_tells(start, name):
    number, about, own, wanted = MAKERS[name]
    fake = start("printer")
    fake.rows = {oid("1.3.6.1.2.1.1.1.0"): about.encode(), oid("1.3.6.1.2.1.1.5.0"): b"box"}
    if number:
        fake.rows[oid("1.3.6.1.2.1.1.2.0")] = f"1.3.6.1.4.1.{number}"
    fake.rows[oid("1.3.6.1.2.1.2.2.1.3.1")] = 6
    fake.rows[oid("1.3.6.1.2.1.2.2.1.2.1")] = b"port1"
    fake.rows |= {oid(f"1.3.6.1.4.1.{key}"): value.encode() for key, value in own.items()}
    fields = read(fake).fields
    keys = ("device_type", "manufacturer", "model", "serial_number", "os")
    assert tuple(fields[key] for key in keys) == wanted


def test_a_device_is_not_asked_for_the_values_of_other_makers(start):
    fake = start("switch-cisco")
    read(fake)
    asked = {
        name[6] for what, name in fake.asked if what == "get" and name[:6] == oid("1.3.6.1.4.1")
    }
    assert not asked & {14988, 2636, 12356, 25461, 11863, 890}
