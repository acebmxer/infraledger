"""A source is read in a process of its own, which is stopped when it takes too long. So it is
for a connection test and a sample."""

from __future__ import annotations

import os
import pickle
import threading
import time
import uuid
from functools import partial
from types import SimpleNamespace

import pytest
from sqlalchemy import select

from app import reading, sample, sources, sync
from app.collectors import device
from app.collectors.base import CollectorError, Refused, remembered
from app.collectors.tls import NotTrusted
from app.collectors.ways import WAYS
from app.models import Source, SourceWay, SyncRun
from tests import fake_readers as fake
from tests.fake_ssh import PASSWORD, SERVER, FakeSsh
from tests.test_devices import add_login


@pytest.fixture(autouse=True)
def read_here() -> None:
    """In place of the one for all other tests: here it is the real process."""


@pytest.fixture
def go(engine, settings, db):
    def run(source) -> SyncRun:
        sync.request(db, source.id, "request", "someone")
        db.commit()
        (run_id,) = sync.claim(db)
        sync.run(engine, settings, run_id)
        db.expire_all()
        return db.get(SyncRun, run_id)

    return run


@pytest.fixture
def known():
    before = dict(remembered)
    remembered.clear()
    yield remembered
    remembered.clear()
    remembered.update(before)


def test_it_is_stopped_after_a_quarter_of_an_hour():
    assert reading.LONGEST == 15 * 60


def test_a_source_is_read_in_a_process_of_its_own(go, source, xo):
    run = go(source)
    assert run.state == "ok" and run.counts["added"] > 5, run.error
    xo.token = "revoked"
    run = go(source)
    assert run.state == "failed" and "token" in run.error


def test_so_is_a_device():
    computer = FakeSsh(SERVER)
    login = {"username": "reader", "password": PASSWORD}
    try:
        lines = [device.Line("ssh", partial(WAYS["ssh"].module.connect, computer.settings, login))]
        found = reading.read(partial(device.Client, lines), device.read)
        assert found.objects[0].fields["os"] and found.ways["ssh"].said
    finally:
        computer.close()


def test_one_that_is_busy_holds_up_no_other_and_is_stopped(monkeypatch, tmp_path):
    monkeypatch.setattr(reading, "LONGEST", 8)
    errors = []

    def slow() -> None:
        try:
            reading.read(partial(fake.opened, tmp_path / "pid"), fake.busy)
        except CollectorError as exc:
            errors.append(str(exc))

    thread = threading.Thread(target=slow)
    thread.start()
    while not (tmp_path / "pid").exists() or not (tmp_path / "pid").read_text():
        assert thread.is_alive()
        time.sleep(0.05)
    assert reading.read(fake.opened, fake.fine).objects[0].name == "box"
    assert thread.is_alive() and not errors
    thread.join(20)
    assert len(errors) == 1 and "so it was stopped" in errors[0]
    with pytest.raises(ProcessLookupError):
        os.kill(int((tmp_path / "pid").read_text()), 0)


def test_a_refused_login_counts_when_the_rest_is_stopped(db, go, admin, make, monkeypatch):
    """Otherwise every new try would send it again, and lock the account."""
    source = make("box")
    source.ways = [SourceWay(way=way, settings={}) for way in ("ssh", "snmp")]
    db.commit()
    lines = [device.Line("ssh", fake.refusing), device.Line("snmp", fake.busy)]
    monkeypatch.setattr(sources, "opening", lambda *_: partial(device.Client, lines))
    monkeypatch.setattr(reading, "LONGEST", 5)
    run = go(source)
    assert run.state == "failed" and run.error.startswith("SNMP: Reading took longer than")
    ways = {way.way: way for way in source.ways}
    assert ways["ssh"].refusals == 1 and "does not accept" in ways["ssh"].error
    assert ways["snmp"].refusals == 0 and "so it was stopped" in ways["snmp"].error
    assert "so it was stopped" in admin.get(f"/sources/{source.id}").text


@pytest.mark.parametrize("reader", [fake.broken, fake.killed])
def test_one_that_breaks_off_is_reported_without_details(reader, capfd):
    with pytest.raises(CollectorError) as caught:
        reading.read(fake.opened, reader)
    assert str(caught.value) == reading.UNEXPECTED
    # The log of the worker has them.
    assert ("RuntimeError: inside" in capfd.readouterr().err) == (reader is fake.broken)


def test_the_kind_of_failure_is_kept():
    with pytest.raises(Refused, match="^no$"):
        reading.read(fake.opened, fake.refused)
    with pytest.raises(NotTrusted, match="^unknown certificate$"):
        reading.read(fake.opened, fake.not_trusted)
    with pytest.raises(CollectorError, match="^error 0x07$") as caught:
        reading.read(fake.opened, fake.odd)
    assert type(caught.value) is CollectorError


def test_it_gets_no_settings_and_may_print(monkeypatch):
    monkeypatch.setenv("INFRALEDGER_SECRET_KEY", "not-for-it")
    status = reading.read(fake.opened, fake.talkative).status
    assert status == {"settings": [], "path": True}


def test_what_a_reader_learned_is_there_the_next_time(known):
    known["192.0.2.9", 161, "old"] = (1, 2)
    first = reading.read(fake.opened, fake.learning).status["before"]
    second = reading.read(fake.opened, fake.learning).status["before"]
    assert first == {("192.0.2.9", 161, "old"): (1, 2)}
    assert second == first | {("192.0.2.1", 161, "new"): (1, 3, 6)}


def test_every_kind_can_be_sent_to_the_other_process():
    modules = {kind.collector for kind in sources.KINDS.values()} - {device}
    for module in modules | {way.module for way in WAYS.values()}:
        given = (partial(module.connect, {}, {}), module.read, module.check)
        connect, reader, check = pickle.loads(pickle.dumps(given))
        assert connect.func is module.connect
        assert reader is module.read and check is module.check
    given = (device.Client, device.read, device.check, sample.take)
    assert pickle.loads(pickle.dumps(given)) == given


# ---- the connection test and the sample ----


@pytest.fixture
def stuck(db, make, monkeypatch) -> Source:
    """A device that refuses the login of one way, and answers another without an end."""
    source = make("box")
    source.ways = [SourceWay(way=way, settings={}) for way in ("ssh", "snmp", "ipp")]
    source.status = {"refused": {"times": 1, "at": "2026-01-01T00:00:00+00:00", "error": "no"}}
    db.commit()
    lines = [
        device.Line("ssh", fake.refusing),
        device.Line("snmp", fake.busy),
        device.Line("ipp", fake.opened),
    ]
    monkeypatch.setattr(sources, "opening", lambda *_: partial(device.Client, lines))
    monkeypatch.setattr(reading, "LONGEST", 5)
    return source


def refusals(db) -> dict[str, int]:
    db.expire_all()
    return {way.way: way.refusals for way in db.scalars(select(SourceWay))}


def test_the_test_and_the_sample_of_a_real_device(db, admin, make):
    computer = FakeSsh(SERVER)
    try:
        source = make("cellar", host="127.0.0.1")
        login = add_login(admin, db, "password", username="reader", password=PASSWORD)
        given = {key: computer.settings[key] for key in ("port", "host_key")}
        source.ways = [SourceWay(way="ssh", settings=given, credential_id=uuid.UUID(login))]
        db.commit()
        page = admin.get(f"/sources/{source.id}/test").text
        assert "Over SSH" in page and "Together" in page
        found = admin.submit(f"/sources/{source.id}/sample")
        assert found.status_code == 200 and "PowerEdge R640" in found.text
        assert PASSWORD not in found.text and "cellar" not in found.text
    finally:
        computer.close()


def test_the_test_of_another_kind_of_source(db, admin, source, monkeypatch):
    url = f"/sources/{source.id}/test"
    assert "Everything can be read." in admin.get(url).text
    monkeypatch.setattr(sources, "opening", lambda *_: fake.opened)
    monkeypatch.setattr(sources, "collector", lambda _: SimpleNamespace(check=fake.refused))
    assert "Everything can be read." not in admin.get(url).text
    db.expire_all()
    assert source.status["refused"]["times"] == 1


def test_an_unknown_certificate_is_still_offered(admin, source, monkeypatch):
    monkeypatch.setattr(sources, "opening", lambda *_: fake.opened)
    monkeypatch.setattr(sources, "collector", lambda _: SimpleNamespace(check=fake.not_trusted))
    offered = SimpleNamespace(key="certificate", about=[], fingerprint="AA:BB")
    monkeypatch.setattr(sources, "offer", lambda *_: offered)
    page = admin.get(f"/sources/{source.id}/test").text
    assert "Unknown certificate" in page and "AA:BB" in page


@pytest.mark.parametrize("what", ["test", "sample"])
def test_a_slow_one_holds_up_no_page_and_is_stopped(what, db, admin, viewer, stuck):
    answers = []
    url = f"/sources/{stuck.id}/{what}"
    thread = threading.Thread(target=lambda: answers.append(admin.submit(url)))
    thread.start()
    time.sleep(3)
    began = time.monotonic()
    assert viewer.get("/sources").status_code == 200
    # Nor does it keep the worker from writing to this source.
    db.execute(select(Source.id).with_for_update(nowait=True))
    db.rollback()
    assert thread.is_alive() and time.monotonic() - began < 2
    thread.join(20)
    (answer,) = answers
    assert answer.status_code == (200 if what == "test" else 400)
    assert "SNMP: Reading took longer than" in answer.text
    if what == "test":
        assert "It does not accept the login of u." in answer.text
        assert "Not tried, because the test ended before." in answer.text
        assert "Everything can be read." not in answer.text
    # Otherwise the next sync would send that login again.
    assert refusals(db) == {"ssh": 1, "snmp": 0, "ipp": 0}


def test_a_test_that_breaks_off_says_so(admin, stuck, monkeypatch):
    def ended(opening, reader):
        raise CollectorError(reading.UNEXPECTED)

    monkeypatch.setattr(reading, "read", ended)
    page = admin.get(f"/sources/{stuck.id}/test").text
    assert page.count(reading.UNEXPECTED) == 3


def test_one_that_ends_after_the_last_way_is_not_called_whole():
    lines = [device.Line("ssh", fake.opened), device.Line("snmp", None)]
    done = CollectorError("It ended.")
    done.ways = {"ssh": device.WayCheck("ssh", "SSH", found=[("Disks", 2, "")])}
    (one,) = device.broken_off(lines, done)
    assert one.found and one.error == "It ended."


def test_a_source_that_is_deleted_meanwhile(db, admin, source, monkeypatch):
    def gone(opening, reader):
        db.delete(db.get(Source, source.id))
        db.commit()
        return [("Hosts", 1, "")], None

    url = f"/sources/{source.id}/test"
    monkeypatch.setattr(reading, "read", gone)
    answer = admin.get(url)
    assert answer.status_code == 404 and "It was deleted while" in answer.text
