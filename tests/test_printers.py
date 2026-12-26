"""Reading printers over IPP."""

from __future__ import annotations

import struct
import time
from http.server import BaseHTTPRequestHandler

import pytest
from sqlalchemy import select

from app.collectors import device, ipp
from app.collectors.base import CollectorError, Observed
from app.collectors.ways import WAYS
from app.models import Asset
from tests.fake_web import FakeWeb
from tests.test_devices import work  # noqa: F401

NUMBER, YES, ENUM, TEXT, NAME, KEYWORD, OCTETS = 0x21, 0x22, 0x23, 0x41, 0x42, 0x44, 0x30

PRINTER: dict[str, tuple[int, list[object]]] = {
    "printer-name": (NAME, ["Printer_1"]),
    "printer-info": (TEXT, ["Hallway"]),
    "printer-location": (TEXT, ["First floor"]),
    "printer-make-and-model": (TEXT, ["HP LaserJet M507, driverless, cups-filters 2.0"]),
    "printer-device-id": (TEXT, ["MFG:HP;MDL:HP LaserJet M507;CMD:PCL;SN:PHB0000001;"]),
    "printer-firmware-string-version": (TEXT, ["2411", "2411"]),
    "printer-state": (ENUM, [3]),
    "printer-state-reasons": (KEYWORD, ["toner-low-warning"]),
    "printer-impressions-completed": (NUMBER, [12345]),
    "color-supported": (YES, [False]),
    "sides-supported": (KEYWORD, ["one-sided", "two-sided-long-edge"]),
    "media-ready": (KEYWORD, ["iso_a4_210x297mm", "na_letter_8.5x11in"]),
    "marker-names": (NAME, ["Black Cartridge", "Maintenance Kit"]),
    "marker-levels": (NUMBER, [12, -2]),
}


def _packed(tag: int, value: object) -> bytes:
    if tag in (NUMBER, ENUM):
        return struct.pack(">i", value)
    return bytes([value]) if tag == YES else str(value).encode()


def answer(values: dict, status: int = 0) -> bytes:
    raw = struct.pack(">BBHI", 2, 0, status, 1) + b"\x04"
    for name, (tag, rows) in values.items():
        for number, row in enumerate(rows):
            called, value = b"" if number else name.encode(), _packed(tag, row)
            raw += struct.pack(">BH", tag, len(called)) + called
            raw += struct.pack(">H", len(value)) + value
    # What is made of several values is passed over: "media-size" {"x-dimension": 21000}.
    raw += b"\x34\x00\x0dmedia-default\x00\x00" + b"\x4a\x00\x00\x00\x0bx-dimension"
    raw += b"\x21\x00\x00\x00\x04" + struct.pack(">i", 21000) + b"\x37\x00\x00\x00\x00"
    return raw + b"\x03"


class FakePrinter(FakeWeb):
    def __init__(self, tls_dir=None) -> None:
        super().__init__(tls_dir)
        self.values, self.place, self.newest = dict(PRINTER), "/ipp/print", (2, 0)
        self.status, self.headers, self.bodies = 200, {}, []

    def _post(self, handler: BaseHTTPRequestHandler) -> None:
        body = handler.rfile.read(int(handler.headers["Content-Length"]))
        self.asked.append(("POST", handler.path))
        self.bodies.append(body)
        if self.status != 200:
            return self._send(handler, self.status, "", **self.headers)
        if handler.path != self.place:
            return self._send(handler, 404, "")
        old = tuple(body[:2]) > self.newest
        content = answer({}, 0x0503) if old else answer(self.values)
        handler.send_response(200)
        handler.send_header("Content-Type", "application/ipp")
        handler.send_header("Content-Length", str(len(content)))
        handler.end_headers()
        handler.wfile.write(content)


@pytest.fixture
def start(tmp_path):
    made = []

    def make(with_tls: bool = False) -> FakePrinter:
        made.append(FakePrinter(tmp_path / "printer" if with_tls else None))
        return made[-1]

    yield make
    for one in made:
        one.close()


def read(fake: FakePrinter) -> Observed:
    client = ipp.connect({"host": "127.0.0.1", "port": fake.server.server_port}, {})
    (one,) = ipp.read(client).objects
    return one


def test_everything(start):
    fake = start()
    one = read(fake)
    assert one.fields == {
        "name": "Hallway",
        "device_type": "Printer",
        "manufacturer": "HP",
        "model": "LaserJet M507",
        "serial_number": "PHB0000001",
        "firmware": "2411",
        "ip_address": "127.0.0.1",
    }
    assert {kind for kind, _ in one.identifiers} == {"serial"}
    assert {key: value for key, value in one.facts if value} == {
        "State": "Ready",
        "Needs attention": "toner low",
        "Location set there": "First floor",
        "Pages printed": "12345",
        "Colour": "No",
        "Prints on both sides": "Yes",
        "Paper in it": "A4, Letter",
        "Black Cartridge": "12%",
        "Maintenance Kit": "Not told",
    }
    # Get-Printer-Attributes, and nothing that prints.
    assert [body[2:4] for body in fake.bodies] == [b"\x00\x0b"]
    assert device.unpack(device.pack([one])) == [one]


def test_supplies_in_the_newer_form(start):
    fake = start()
    del fake.values["marker-names"], fake.values["marker-levels"]
    fake.values["printer-supply-description"] = (TEXT, ["Cyan", "Waste"])
    fake.values["printer-supply"] = (
        OCTETS,
        ["index=1;type=toner;maxcapacity=8000;level=2000;", "index=2;maxcapacity=-2;level=-3;"],
    )
    facts = dict(read(fake).facts)
    assert (facts["Cyan"], facts["Waste"]) == ("25%", "Not told")


def test_a_supply_that_makes_no_sense_takes_no_long_time():
    rows = {
        "printer-supply-description": ["Cyan"],
        "printer-supply": ["type=toner; maxcapacity=80;level=20;" + "a" * 65_000] * 5_000,
    }
    before = time.process_time()
    assert ipp._supplies(rows) == [("Cyan", "25%")]
    assert time.process_time() - before < 5


@pytest.mark.parametrize(
    ("told", "model"),
    [
        ("HP LaserJet M507, driverless", "LaserJet M507"),
        ("HP LaserJet M507, driverless, cups-filters 1.28", "LaserJet M507"),
        ("HP LaserJet M507 Driverless driverless", "LaserJet M507"),
        ("HP driverless box", "driverless box"),
    ],
)
def test_the_kind_of_driver_is_no_part_of_the_model(told, model):
    assert ipp._made({"printer-make-and-model": [told]})[1] == model


def test_an_answer_that_is_too_large(start, monkeypatch):
    monkeypatch.setattr(ipp, "_LARGEST", 100)
    with pytest.raises(CollectorError, match="too large"):
        read(start())


def test_older_printers(start):
    """Another place, and an older version of the protocol."""
    fake = start()
    fake.place, fake.newest = "/ipp", (1, 1)
    assert read(fake).fields["model"] == "LaserJet M507"
    assert [path for _, path in fake.asked] == ["/ipp/print", "/ipp/printer", "/ipp", "/ipp"]


def test_only_encrypted(start):
    fake = start(with_tls=True)
    # Without a login, there is no certificate to look at.
    assert read(fake).fields["manufacturer"] == "HP"


@pytest.mark.parametrize(
    ("status", "why"), [(401, "Allow IPP without a login"), (404, "does not answer as a printer")]
)
def test_what_cannot_be_read(start, status, why):
    fake = start()
    fake.status = status
    with pytest.raises(CollectorError, match=why):
        read(fake)


def test_an_answer_that_is_cut_off():
    whole = answer(PRINTER)
    for size in range(len(whole) - 1):
        with pytest.raises(ipp.Unavailable):
            ipp.answer(whole[:size])


def test_on_the_pages(admin, db, work, start):  # noqa: F811
    def fits(**fields: str) -> bool:
        return device.fits(WAYS["ipp"], Observed("self", "device", "x", fields=fields))

    assert fits(device_type="Printer") and fits()
    assert not fits(device_type="Switch") and not fits(device_type="Server")

    fake = start()
    page = admin.get("/sources/new?kind=device").text
    assert "Read it this way" in page and "docs/printers.md" in page
    given = {"kind": "device", "name": "printer", "address": "127.0.0.1"}
    given |= {"interval_minutes": "1440", "ipp_port": str(fake.server.server_port)}
    assert admin.submit("/sources/new", **given, ipp_credential_id="none").status_code == 303
    admin.submit("/sources/1/sync")
    work()
    one = db.scalar(select(Asset))
    assert (one.name, one.shown["model"]) == ("Hallway", "LaserJet M507")
    assert "Black Cartridge" in admin.get(f"/assets/{one.id}").text
    # Not used any more: what it told stays.
    del given["ipp_port"]
    refused = admin.submit("/sources/1/edit", **given)
    assert refused.status_code == 400
