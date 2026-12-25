"""Reading UPS units from a server with Network UPS Tools."""

from __future__ import annotations

import socketserver
import threading

import pytest
from sqlalchemy import select

from app.collectors import nut
from app.collectors.base import CollectorError, Listing
from app.models import Asset
from tests.test_devices import work  # noqa: F401

ANSWERS = {
    "LIST UPS": ['UPS rack "Rack \\"A\\""', 'UPS desk "Description unavailable"'],
    "LIST VAR rack": [
        'VAR rack device.mfr "American Power Conversion"',
        'VAR rack device.model "Smart-UPS 1500"',
        'VAR rack device.serial "AS0000000001"',
        'VAR rack battery.charge "100"',
        'VAR rack battery.runtime "2520"',
        'VAR rack battery.type "PbAc"',
        'VAR rack battery.voltage.nominal "24.0"',
        'VAR rack battery.date "2026-01-10"',
        'VAR rack ups.firmware "UPS 09.3"',
        'VAR rack ups.load "23"',
        'VAR rack ups.status "OL CHRG"',
        'VAR rack ups.realpower.nominal "1000"',
        'VAR rack input.voltage "231.8"',
    ],
    "LIST VAR desk": ['VAR desk ups.status "OB LB"', 'VAR desk battery.runtime "61"'],
    "VER": "Network UPS Tools upsd 2.8.1 - https://www.networkupstools.org/",
}


class FakeNut:
    def __init__(self) -> None:
        self.answers: dict[str, object] = dict(ANSWERS)
        self.asked: list[str] = []
        fake = self

        class Handler(socketserver.StreamRequestHandler):
            def handle(self) -> None:
                for raw in self.rfile:
                    words = raw.decode().strip()
                    fake.asked.append(words)
                    answer = fake.answers.get(words, "ERR UNKNOWN-COMMAND")
                    if isinstance(answer, list):
                        answer = "\n".join([f"BEGIN {words}", *answer, f"END {words}"])
                    self.wfile.write(f"{answer}\n".encode())

        self.server = socketserver.ThreadingTCPServer(("127.0.0.1", 0), Handler)
        self.server.daemon_threads = True
        self.port = self.server.server_address[1]
        threading.Thread(target=self.server.serve_forever, args=(0.02,), daemon=True).start()

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()


@pytest.fixture
def fake():
    one = FakeNut()
    yield one
    one.close()


def read(fake: FakeNut) -> Listing:
    with nut.connect({"host": "127.0.0.1", "port": fake.port}, {}) as client:
        return nut.read(client)


def test_everything(fake):
    listing = read(fake)
    assert listing.complete and listing.problems == [] and listing.status == {"version": "2.8.1"}
    rack, desk = listing.objects
    assert {key: value for key, value in rack.fields.items() if value} == {
        "name": 'Rack "A"',
        "device_type": "UPS",
        "manufacturer": "American Power Conversion",
        "model": "Smart-UPS 1500",
        "serial_number": "AS0000000001",
        "firmware": "UPS 09.3",
    }
    assert {kind for kind, _ in rack.identifiers} == {"serial"}
    (battery,) = rack.parts
    assert (battery.name, battery.model, battery.details) == (
        "Battery",
        "PbAc 24.0 V",
        "2026-01-10",
    )
    facts = {key: value for key, value in rack.facts if value}
    assert facts == {
        "Name in NUT": "rack",
        "State": "On mains power, Charging",
        "Battery charge": "100%",
        "Time left on battery": "42 minutes",
        "Load": "23%",
        "Power it can give": "1000 W",
        "Input voltage": "231.8 V",
    }
    assert (desk.name, dict(desk.facts)["State"]) == ("desk", "On battery, Battery low")
    assert dict(desk.facts)["Time left on battery"] == "1 minute"


def test_it_only_asks_for_lists_and_signs_in_nowhere(fake):
    read(fake)
    assert fake.asked == ["LIST UPS", "LIST VAR rack", "LIST VAR desk", "VER"]


def test_a_ups_that_is_not_connected_now_is_not_missing(fake):
    fake.answers["LIST VAR desk"] = "ERR DATA-STALE"
    listing = read(fake)
    assert [one.external_id for one in listing.objects] == ["rack"]
    assert listing.also_present == {"desk"}
    assert listing.problems == ["desk: it has lost the connection to the UPS."]
    with nut.connect({"host": "127.0.0.1", "port": fake.port}, {}) as client:
        rows = nut.check(client)[0]
    assert rows[1] == ("desk", None, "it has lost the connection to the UPS")


@pytest.mark.parametrize(
    ("answer", "why"),
    [
        ("ERR ACCESS-DENIED", "this address may not read it"),
        ("SSH-2.0-OpenSSH_10.0", "does not answer as Network UPS Tools does"),
        (['UPS rack;x "What it says goes into the next question"'], "does not answer as Network"),
    ],
)
def test_something_else_answers(fake, answer, why):
    fake.answers["LIST UPS"] = answer
    with pytest.raises(CollectorError, match=why):
        read(fake)
    assert fake.asked == ["LIST UPS"]


def test_nothing_answers(fake):
    fake.close()
    with pytest.raises(CollectorError, match="cannot be reached"):
        read(fake)


def test_from_the_form_to_what_is_recorded(admin, db, work, fake):  # noqa: F811
    page = admin.get("/sources/new?kind=nut").text
    assert "docs/ups.md" in page and "if that is not 3493" in page and "credential_id" not in page
    given = {"kind": "nut", "name": "UPS units", "interval_minutes": "240"}
    given |= {"address": f"127.0.0.1:{fake.port}"}
    assert admin.submit("/sources/new", **given).status_code == 303
    assert "Everything can be read." in admin.get("/sources/1/test").text
    admin.submit("/sources/1/sync")
    work()
    assert set(db.scalars(select(Asset.name))) == {'Rack "A"', "desk"}
    page = admin.get("/sources/1").text
    assert "2.8.1" in page and f"127.0.0.1:{fake.port}" in page
