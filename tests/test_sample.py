"""The sample of what a device answers: nothing in it tells whose device it is."""

from __future__ import annotations

import json
import re
import time

import pytest
from sqlalchemy import select

from app import sample
from app.collectors import recorder, snmp, ssh, synology
from app.collectors.base import Observed
from app.collectors.recorder import Exchange
from app.models import AuditEvent, SourceWay
from tests.fake_snmp import COMMUNITY, FakeSnmp
from tests.fake_ssh import PASSWORD, SERVER, FakeSsh
from tests.fake_synology import LOGIN, SESSION, FakeSynology
from tests.test_devices import add_login


def clean(answered: object, asked: str = "GET /x", **more: object) -> str:
    """Only what stands under the question."""
    given = {"objects": [], "about": None, "logins": [], "names": []} | more
    words = sample.make("Device", [Exchange(asked, answered)], **given)
    return words.partition("===== 1. ")[2].partition("\n\n")[2].rstrip("\n")


# ---- each thing that is taken out ----


@pytest.mark.parametrize(
    ("given", "expected"),
    [
        ("up 192.0.2.7/24 and 192.0.2.7", "up 198.18.0.1/24 and 198.18.0.1"),
        ("mask 255.255.255.0, none 0.0.0.0", "mask 255.255.255.0, none 0.0.0.0"),
        ("on 127.0.0.1 and ::1", "on 127.0.0.1 and ::1"),
        ("at 2001:db8:5::7, fe80::a:1", "at 2001:db8::1, fe80::2"),
        ("Version 15.2.4.7", "Version 15.2.4.7"),
        ("is 3c:ec:ef:12:34:56", "is 3c:ec:ef:00:00:01"),
        ("is 3cec.ef12.3456 or 3C-EC-EF-12-34-56", "is 3cec.ef00.0001 or 3c-ec-ef-00-00-01"),
        ("is 3CECEF123456 of 960197124096", "is 3cecef000001 of 960197124096"),
        ("to ff:ff:ff:ff:ff:ff", "to ff:ff:ff:ff:ff:ff"),
        ("id 4c4c4544-0041-4210-8043-b7c04f313233", "id 00000000-0000-4000-8000-000000000001"),
        ("disk naa.5000c500a1b2c3d4", "disk WWN0001"),
        ("mail jo.doe@example.org", "mail someone@example.com"),
        ("in /home/jodoe/x", "in /home/someone/x"),
        ("see vault.home.lan", "see name-1"),
        ("onvif://www.onvif.org/location/North%20gate", "onvif://www.onvif.org/location/(removed)"),
        ("$ run --password=Pudding now", "$ run --password=(removed) now"),
        ("PID: X1 , SN: AB12CD34", "PID: X1 , SN: SERIAL0001"),
        ("Device ID: core(FDO1234X0AB)", "Device ID: core(SERIAL0001)"),
        ("client 01:3c:ec:ef:12:34:56", "client (removed)"),
        ("client 013c.ecef.1234.56 on", "client (removed) on"),
        ("client 0063.6973.636f.2d33.\n          6365.31", "client (removed)\n          (removed)"),
        ("-----BEGIN RSA PRIVATE KEY-----\nabc\n-----END RSA PRIVATE KEY-----", "(removed)"),
        ("-----BEGIN CERTIFICATE-----\nabc cut off", "(removed)"),
        ("Serial Number: 7ABC123", "Serial Number: SERIAL0001"),
        ("hostname attic-switch", "hostname name-1"),
        ("snmp-server community Pudding", "snmp-server community (removed)"),
        ("<hostname>attic</hostname>", "<hostname>name-1</hostname>"),
        ('NAME="sda" MODEL="X 1" SERIAL="S4EMNX0M1"', 'NAME="sda" MODEL="X 1" SERIAL="SERIAL0001"'),
    ],
)
def test_what_is_taken_out_of_a_text(given, expected):
    assert clean(given) == expected


def test_what_is_taken_out_of_json():
    given = {
        "hostname": "attic",
        "serialNumber": 123456789,
        "apiToken": "Pudding",
        "note": "ask attic first",
        "interfaces": [{"name": "eth0", "ip": "192.0.2.7"}, {"name": "LAN 2", "up": True}],
        "model_name": "Example 5",
        "version": "1.2.3.4",
        "Members@odata.count": 2,
        "networks": {"attic": 5},
        "log": "Port 1\nSystem Name: cellar-box",
        "size": 960197124096,
    }
    found = json.loads(clean(json.dumps(given)))
    name = found["hostname"]
    assert re.fullmatch(r"name-\d+", name)
    assert found["serialNumber"] == "SERIAL0001" and found["apiToken"] == "(removed)"
    assert found["interfaces"] == [
        {"name": "eth0", "ip": "198.18.0.1"},
        {"name": "LAN 2", "up": True},
    ]
    # The same name everywhere, also where it is the name of a field.
    assert found["networks"] == {name: 5}
    assert "cellar" not in found["log"] and "attic" not in str(found)
    for kept in ("model_name", "version", "Members@odata.count", "size"):
        assert found[kept] == given[kept]


def test_what_one_answer_tells_is_taken_out_of_all():
    kept = [
        Exchange("GET /of/attic", "attic is up, ATTIC.example.org too"),
        Exchange("GET /name", '{"hostname": "attic.example.org"}'),
    ]
    words = sample.make("Device", kept, [], None, [], [], "attic did not answer")
    assert "attic" not in words.lower() and "example.org" not in words


def test_what_the_reading_understood_and_what_it_is_called_here():
    about = Observed("self", "device", "attic", fields={"serial_number": "ZZ99", "model": "Box 5"})
    words = clean(
        "attic ZZ99 Box 5 cellar Pudding jodoe",
        objects=[about],
        about=about,
        logins=[{"username": "jodoe", "password": "Pudding", "auth_protocol": "Box"}],
        names=["cellar"],
    )
    assert re.fullmatch(r"name-\d SERIAL0001 Box 5 name-\d \(removed\) name-\d", words)


def test_a_long_answer_is_cut_off():
    words = clean("x y\n" * 300_000)
    assert len(words) < 210_000 and words.endswith("(the rest is left out)")


@pytest.mark.parametrize(
    "piece",
    ["a", " ", "\n", " \n", "a:", "a-", "a.b", "0a:", '"', "<a ", "name ", "-----BEGIN A-----"],
)
def test_an_answer_that_makes_no_sense_takes_no_long_time(piece):
    before = time.process_time()
    clean(piece * 100_000)
    assert time.process_time() - before < 5


# ---- of whole devices ----


def recorded(module, client) -> str:
    with recorder.recording() as kept:
        listing = module.read(client)
    about = listing.objects[0]
    return sample.make("x", kept, listing.objects, about, [], [])


def test_a_synology(tmp_path):
    nas = FakeSynology(tmp_path / "tls")
    try:
        words = recorded(synology, synology.connect(nas.settings, LOGIN))
    finally:
        nas.close()
    for mine in ("attic", "192.0.2.", "1920PDN", "VAHG", '"family"', "Holiday", "00-59", "backups"):
        assert mine not in words
    assert SESSION not in words and LOGIN["password"] not in words and "made-up-token" not in words
    # What the reading of it is written from is all there.
    for kept in ("DS918+", "WD80EFAX", "shr_with_1_disk_protect", "File Station", "workgroup"):
        assert kept in words
    assert '"pool_path": "reuse_1"' in words


def test_a_computer_over_ssh():
    computer = FakeSsh(SERVER)
    try:
        words = recorded(ssh, ssh.connect(computer.settings, computer.login))
    finally:
        computer.close()
    theirs = ("db01", "192.0.2.", "7ABC123", "S4EMNX0M1", "1234ABCD", "ef:00:01:01", "4c4c4544")
    for mine in (*theirs, "marieke"):
        assert mine not in words
    assert PASSWORD not in words and "PRIVATE KEY" not in words
    for kept in ('PRETTY_NAME="Debian GNU/Linux 13 (trixie)"', 'NAME="sda" TYPE="disk"', "R640"):
        assert kept in words


def test_a_switch_over_snmp():
    switch = FakeSnmp("switch-cisco")
    try:
        client = snmp.connect({"host": "127.0.0.1", "port": switch.port}, {"community": COMMUNITY})
        words = recorded(snmp, client)
    finally:
        switch.close()
    assert COMMUNITY not in words and "left out because they are addresses" in words
    assert "N9K-C92160YC-X" in words and "if_descr" in words
    serials = {
        value.decode()
        for oid, value in switch.rows.items()
        if oid[:12] == (1, 3, 6, 1, 2, 1, 47, 1, 1, 1, 1, 11) and value
    }
    assert serials and not [one for one in serials if one in words]


def test_an_ordinary_reading_keeps_nothing():
    recorder.note("GET /", "attic")
    with recorder.recording() as kept:
        recorder.note("GET /", "attic")
    recorder.note("GET /", "attic")
    assert kept == [Exchange("GET /", "attic")]


# ---- the button ----


def add_computer(admin, db, computer) -> None:
    login = add_login(admin, db, "password", username="reader", password=PASSWORD)
    given = {"kind": "device", "name": "cellar", "address": "127.0.0.1", "interval_minutes": "60"}
    given |= {"ssh_credential_id": login, "ssh_port": str(computer.port)}
    assert admin.submit("/sources/new", **given).status_code == 303
    shown = re.search(r'name="fingerprint" value="([^"]+)"', admin.get("/sources/1/test").text)[1]
    admin.submit("/sources/1/trust", way="ssh", fingerprint=shown)


@pytest.fixture
def computer():
    fake = FakeSsh(SERVER)
    yield fake
    fake.close()


def test_saving_one(admin, viewer, editor, db, computer):
    add_computer(admin, db, computer)
    assert "Save a sample" in admin.get("/sources/1/test").text
    found = admin.submit("/sources/1/sample")
    assert found.status_code == 200
    assert found.headers["content-type"] == "text/plain; charset=utf-8"
    assert 'filename="infraledger-sample.txt"' in found.headers["content-disposition"]
    assert "READ THIS THROUGH" in found.text and "PowerEdge R640" in found.text
    for mine in ("db01", "cellar", "7ABC123", PASSWORD):
        assert mine not in found.text
    assert "sample of a device saved" in db.scalars(select(AuditEvent.event)).all()
    for other in (viewer, editor):
        assert other.submit("/sources/1/sample").status_code == 403


def test_one_of_a_device_that_does_not_let_in(admin, db, computer):
    add_computer(admin, db, computer)
    way = db.scalar(select(SourceWay))
    admin.submit(f"/logins/{way.credential_id}", name="x", username="reader", password="no")
    found = admin.submit("/sources/1/sample")
    assert found.status_code == 400 and "text/html" in found.headers["content-type"]
    db.expire_all()
    assert db.scalar(select(SourceWay)).refusals == 1


def test_only_of_a_device(admin, source):
    assert admin.submit(f"/sources/{source.id}/sample").status_code == 404
    assert admin.submit("/sources/99/sample").status_code == 404
