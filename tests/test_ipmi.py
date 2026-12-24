"""Reading servers over IPMI."""

from __future__ import annotations

import pytest

from app.collectors import device, ipmi, ipmi_client
from app.collectors.base import CollectorError, Observed, Refused
from app.collectors.ways import WAYS
from tests.fake_ipmi import LOGIN, FakeIpmi, sensor


@pytest.fixture
def start(monkeypatch):
    monkeypatch.setattr(ipmi_client, "_WAIT", 0.1)
    made = []

    def make(**more) -> FakeIpmi:
        made.append(FakeIpmi(**more))
        return made[-1]

    yield make
    for one in made:
        one.close()


def read(fake: FakeIpmi, **login: str) -> Observed:
    found = ipmi.read(ipmi.connect(fake.settings, LOGIN | login))
    assert found.complete, found.problems
    return found.objects[0]


@pytest.mark.parametrize("suites", [(17, 3), (3,)])
def test_everything_of_a_server(start, suites):
    fake = start(suites=suites)
    one = read(fake)
    assert {key: value for key, value in one.fields.items() if value} == {
        "name": "db01.example.com",
        "os": "Debian GNU/Linux 13",
        "device_type": "Server",
        "manufacturer": "DELL",
        "model": "PowerEdge R640",
        "serial_number": "7ABC123",
        "asset_tag": "RACK-7",
        "firmware": "2.21.2",
    }
    assert one.identifiers == {("serial", "dell:7ABC123"), ("board", "3c:ec:ef:00:00:01")}
    assert [(p.kind, p.name, p.model, p.serial_number, p.details) for p in one.parts] == [
        ("other", "Mainboard", "DELL PowerEdge R640", "CNFCP0000X0001", "made 2020-09-18"),
        ("psu", "Power supply 1", "DELL PWR SPLY,750W,RDNT,DELTA", "CNDED0000X0001", ""),
        ("other", "PERC1", "DELL PERC H740P", "CNBRC0000X0002", ""),
        ("other", "Management board", "", "", "firmware 6.10"),
    ]
    # One sensor is asleep.
    assert {table.title: table.rows for table in one.tables} == {
        "Temperatures": [("Inlet Temp", "23 °C")],
        "Fans": [("Fan1 RPM", "7200 RPM", "")],
    }
    facts = dict(one.facts)
    assert (facts["Power"], facts["Power use"]) == ("On", "168 W")
    assert facts["Address of the management board"] == "192.0.2.60"
    # It cannot list the other kinds of part, so what another way told of them stays.
    assert (fake.signed_in, fake.closed) == (1, 1)
    assert device.unpack(device.pack([one])) == [one]


def test_it_only_reads(start):
    fake = start()
    read(fake)
    reading = {(6, n) for n in (1, 0x37, 0x38, 0x3C, 0x42, 0x59)} | {(0, 1), (4, 0x2D), (12, 2)}
    reading |= {(10, n) for n in (0x10, 0x11, 0x22, 0x23)} | {(0x2C, 2)}
    assert {asked[:2] for asked in fake.asked} <= reading


def test_a_board_that_gives_little_at_once(start):
    fake = start()
    whole = read(fake)
    fake.most = 16
    assert read(fake) == whole


def test_lost_packets_are_asked_for_again(start):
    fake = start()
    fake.lose = 2
    assert read(fake).fields["serial_number"] == "7ABC123"


def test_a_server_that_is_off_loses_nothing(start):
    fake = start()
    fake.on, fake.texts = False, {}
    one = read(fake)
    assert {"cpu", "memory", "disk", "port"} <= one.keep_parts and "psu" not in one.keep_parts
    assert "os" in one.keep_fields and dict(one.facts)["Power"] == "Off"


def test_a_command_without_an_answer_does_not_end_it(start):
    fake = start()
    fake.silent = {(0x2C, 2), (12, 2)}
    one = read(fake)
    assert one.fields["serial_number"] == "7ABC123"
    assert dict(one.facts)["Power use"] == "168 W"  # the sensor tells it too


def test_a_board_that_goes_silent(start):
    fake = start()
    fake.silent = {(10, 0x10), (10, 0x11), (4, 0x2D), (6, 0x59), (0x2C, 2)}
    with pytest.raises(CollectorError, match="stopped answering"):
        read(fake)


# ---- signing in ----


def test_a_wrong_password_is_noticed_before_the_board_counts_it(start):
    fake = start()
    with pytest.raises(Refused, match="does not accept the login"):
        read(fake, password="wrong")
    assert (fake.signed_in, fake.failed) == (0, 0)


@pytest.mark.parametrize("silent", [False, True])
def test_an_unknown_user(start, silent):
    fake = start()
    fake.unknown_is_silent = silent
    with pytest.raises(Refused):
        read(fake, username="nobody")


def test_only_encrypted_sessions(start):
    with pytest.raises(CollectorError, match="no session over IPMI that is signed and encrypted"):
        read(start(suites=()))


def test_too_long_a_password(start):
    with pytest.raises(CollectorError, match="20 for a password"):
        read(start(), password="x" * 21)


def test_nothing_answers(start):
    fake = start()
    fake.lose = 100
    with pytest.raises(CollectorError, match="does not answer over IPMI"):
        read(fake)
    fake.close()
    with pytest.raises(CollectorError, match="IPMI over LAN is turned on"):
        read(fake)


# ---- what a reading means ----


@pytest.mark.parametrize(
    ("raw", "more", "value"),
    [
        (23, {}, 23),
        (60, {"factor": 120}, 7200),
        (201, {"factor": 5, "power": -1}, 100.5),
        (3, {"factor": -2}, -6),
    ],
)
def test_the_formula_of_a_sensor(raw, more, value):
    assert ipmi.measured(b"\1\0" + sensor(1, "x", 1, 1, **more), raw) == pytest.approx(value)


def test_the_form_offers_it_for_what_can_have_one():
    def fits(**fields: str) -> bool:
        kind = fields.pop("kind", "device")
        return device.fits(WAYS["ipmi"], Observed("self", kind, "x", fields=fields))

    assert device.fits(WAYS["ipmi"], None)
    assert fits(device_type="Server", os="Debian 13") and fits(device_type="NAS")
    assert not fits(device_type="Switch") and not fits(device_type="Printer")
    assert not fits(kind="vm", os="Debian 13")
