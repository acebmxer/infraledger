"""A source is read in a process of its own, which is stopped when it takes too long."""

from __future__ import annotations

import os
import pickle
import threading
import time
from functools import partial

import pytest

from app import reading, sources, sync
from app.collectors import device
from app.collectors.base import CollectorError, Refused, remembered
from app.collectors.ways import WAYS
from app.models import SourceWay, SyncRun
from tests import fake_readers as fake
from tests.fake_ssh import PASSWORD, SERVER, FakeSsh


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
    with pytest.raises(CollectorError, match="^error 0x07$") as caught:
        reading.read(fake.opened, fake.odd)
    assert not isinstance(caught.value, Refused)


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
        connect, reader = pickle.loads(pickle.dumps((partial(module.connect, {}, {}), module.read)))
        assert connect.func is module.connect and reader is module.read
    assert pickle.loads(pickle.dumps((device.Client, device.read))) == (device.Client, device.read)
