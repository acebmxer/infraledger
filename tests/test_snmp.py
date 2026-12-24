"""Reading a device over SNMP, with the answers of real ones."""

from __future__ import annotations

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
