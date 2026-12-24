"""One device read in several ways: what they tell together, what happens when one fails, and
that no device takes it for an attack."""

from __future__ import annotations

import datetime as dt
import json
from dataclasses import replace

import pytest
from asyncssh.connection import SSHServerConnection
from sqlalchemy import select, text

from app import credentials, sources, sync
from app.collectors import device, snmp, snmp_client, ssh
from app.collectors.base import CollectorError, Listing, Neighbour, Observed, Part, Refused, Table
from app.collectors.ways import SELF, WAYS
from app.db import make_engine, upgrade_schema
from app.models import Asset, Change, Component, Credential, Source, SyncRun
from tests.fake_snmp import COMMUNITY, FakeSnmp
from tests.fake_ssh import PASSWORD, SERVER, FakeSsh

CARD = ("mac", "3c:ec:ef:00:00:01")
OTHER = ("mac", "3c:ec:ef:00:00:02")


def box(*parts: Part, ids=(CARD,), **fields) -> Observed:
    more = {key: fields.pop(key) for key in list(fields) if key in vars(Observed("", "", ""))}
    name = fields["name"] = more.pop("name", "box")
    return Observed(SELF, "device", name, fields=fields, parts=[*parts], identifiers={*ids}, **more)


class Pretend:
    """Stands in for the module of a way."""

    def __init__(self, *objects: Observed, error: Exception | None = None) -> None:
        self.objects, self.error, self.opened = list(objects), error, 0

    def connect(self, settings, login):
        self.opened += 1
        return self

    def __enter__(self):
        return self

    def __exit__(self, *_):
        pass

    def read(self, client) -> Listing:
        if self.error:
            raise self.error
        return Listing(self.objects, scopes={""})

    def check(self, client):
        self.read(client)
        return [("Things", 1, "")], None


@pytest.fixture
def pretend(monkeypatch):
    def put(**ways: Pretend) -> None:
        for key, module in ways.items():
            monkeypatch.setitem(WAYS, key, replace(WAYS[key], module=module))

    return put


@pytest.fixture
def two(db, settings, pretend):
    """A device with a login for SSH and one for SNMP, both pretended."""
    given = {"name": "box", "address": "192.0.2.10", "interval_minutes": "60"}
    for way, kind, secret in (
        ("ssh", "password", {"username": "u", "password": "p"}),
        ("snmp", "snmp_v2c", {"community": "c"}),
    ):
        login = credentials.create(
            db, kind, way, secret, secret_key=settings.secret_key, by="admin"
        )
        given[f"{way}_credential_id"] = str(login.id)
    source = sources.create(db, "device", given)
    db.commit()
    return source, given


@pytest.fixture
def go(engine, settings, db):
    def run(source: Source, cause: str = "schedule") -> SyncRun:
        sync.request(db, source.id, cause)
        db.commit()
        (run_id,) = sync.claim(db)
        sync.run(engine, settings, run_id)
        db.expire_all()
        return db.get(SyncRun, run_id)

    return run


def shown(db) -> Asset:
    return db.scalar(select(Asset).where(Asset.status != "joined"))


# ---- combining ----


def test_each_detail_comes_from_the_best_way_that_has_it():
    first = box(
        Part("disk:1", "disk", "SSD", serial_number="S1"),
        Part("port:a", "port", "eth0"),
        Part("board", "other", "Mainboard"),
        model="R640",
        os="Debian 13",
        serial_number="",
        device_type="Computer",
        memory="64 GiB",
        sizes={"memory": 1},
        keep_fields={"serial_number"},
        keep_parts={"memory", "psu"},
        tables=[Table("Port status", ("Port", "State"), [("eth0", "Up")])],
        facts=[("Kernel", "6.1")],
    )
    second = box(
        Part("port:x", "port", "eth0", details="uplink"),
        Part("port:y", "port", "ifb0"),
        Part("psu", "psu", "PSU 1"),
        Part("fan", "other", "Fan tray"),
        model="something else",
        os="Linux",
        serial_number="ABC1",
        device_type="NAS",
        memory="60 GiB",
        sizes={"memory": 2},
        ids=(CARD, ("serial", "dell:ABC1")),
        neighbours=[Neighbour("eth0", "switch")],
        tables=[Table("Port status", ("Port", "State", "Note"), [("eth0", "Up", "n")])],
        facts=[("Kernel", ""), ("Contact", "it")],
    )
    found = device.combine([first, second])
    assert found.fields == {
        "name": "box",
        "model": "R640",
        "os": "Debian 13",
        "memory": "64 GiB",
        "serial_number": "ABC1",
        # "Computer" says less than what the other knows.
        "device_type": "NAS",
    }
    assert found.sizes == {"memory": 1} and found.keep_fields == set()
    assert [(part.key, part.details) for part in found.parts] == [
        ("disk:1", ""),
        ("port:a", "uplink"),
        ("board", ""),
        ("fan", ""),
        ("psu", ""),
    ]
    assert found.keep_parts == {"memory"}
    assert found.identifiers == {CARD, ("serial", "dell:ABC1")}
    assert found.neighbours == [Neighbour("eth0", "switch")]
    assert [len(table.columns) for table in found.tables] == [3]
    facts = dict(found.facts)
    assert (facts["Kernel"], facts["Contact"]) == ("6.1", "it")
    assert facts["Not told by the device"].startswith("Processors, Memory modules, Health of disks")
    # The other way round, a vague word still gives way to a better one.
    assert device.combine([second, first]).fields["os"] == "Debian 13"


def test_what_is_missing_comes_with_the_ways_to_get_it():
    rows = {one.label: one for one in device.origins([("snmp", box(device_type="NAS"), True)])}
    words = [how for how, _ in rows["Memory modules"].how]
    assert words[0].startswith("reading it over SSH too, with the rights")
    assert words[1] == "reading it over Redfish too, if it has a management board"
    assert words[2].startswith("typing it in")
    assert rows["Disks"].how[0] == ("reading it over SSH too", "ssh")
    # Without the rights it says so, and with them it does not ask for them again.
    lacks = box(device_type="NAS", keep_fields={"serial_number"}, keep_parts={"memory"})
    for one, rights in ((lacks, True), (box(device_type="NAS"), False)):
        rows = {each.label: each for each in device.origins([("ssh", one, True)])}
        for label in ("Serial number", "Memory modules"):
            assert rows[label].how[0][0].startswith("SSH with the rights") == rights
            assert rows[label].how[-1][0].startswith("typing it in")
    assert "Neighbours" not in rows  # nobody expects them of a NAS
    assert rows["Packages"].how == (("this device does not offer it", ""),)
    switch = box(device_type="Switch", serial_number="1", model="m")
    rows = {one.label: one for one in device.origins([("snmp", switch, False)])}
    assert rows["Serial number"].way == "SNMP" and rows["Serial number"].old
    assert "Disks" not in rows and "Memory modules" not in rows and rows["Neighbours"].how
    assert device.origins([]) == []


def test_every_way_names_details_that_exist():
    for way in WAYS.values():
        assert way.tells.keys() <= device.DETAILS.keys()


def test_what_was_told_survives_being_kept():
    whole = box(
        Part("a", "disk", "SSD"),
        os="Linux",
        installed=dt.date(2026, 1, 2),
        links={("runs_on", "x")},
        tables=[Table("T", ("a", "b"), [("1", "2")])],
        neighbours=[Neighbour("1", "n", "2", frozenset({CARD}))],
        facts=[("a", "b")],
        quiet_ports={"3"},
        keep_parts={"memory"},
        sizes={"memory": 5},
    )
    assert device.unpack(json.loads(json.dumps(device.pack([whole])))) == [whole]
    assert device.unpack(None) == []
    older = device.pack([whole])
    del older["objects"][0]["exact_sizes"]
    assert device.unpack(older) == [whole]


# ---- syncing ----


def test_the_size_of_the_modules_replaces_what_the_system_counts(two, db, go, pretend):
    source, _ = two
    gib = 2**30

    def memory(size: float, words: str, exact: bool) -> str:
        found = box(memory=words, sizes={"memory": int(size * gib)})
        found.exact_sizes = {"memory"} if exact else set()
        pretend(ssh=Pretend(found), snmp=Pretend(box()))
        go(source)
        db.expire_all()
        return shown(db).shown["memory"]

    assert memory(46.3, "46.3 GiB", False) == "46.3 GiB"
    assert memory(46.5, "46.5 GiB", False) == "46.3 GiB"  # it moves a little by itself
    assert memory(48, "48 GiB", True) == "48 GiB"
    assert memory(46.3, "46.3 GiB", False) == "48 GiB"  # an estimate does not undo it


def test_two_ways_make_one_record(two, db, go, pretend, viewer):
    source, _ = two
    storage = Observed("pool:tank", "storage", "tank", fields={"name": "tank"})
    pretend(
        ssh=Pretend(box(Part("d", "disk", "SSD", serial_number="S1"), os="Debian 13"), storage),
        snmp=Pretend(box(Part("p", "psu", "PSU 1"), serial_number="ABC1")),
    )
    assert go(source).state == "ok"
    assets = {asset.kind: asset for asset in db.scalars(select(Asset))}
    assert sorted(assets) == ["device", "storage"]
    asset = assets["device"]
    assert (asset.shown["os"], asset.shown["serial_number"]) == ("Debian 13", "ABC1")
    assert sorted(part.kind for part in asset.components) == ["disk", "psu"]
    page = viewer.get("/sources/1").text
    assert "Device (SNMP, SSH)" in page and "Where each detail comes from" in page
    assert "/logins" not in page
    assert "Device (SNMP, SSH)" in viewer.get("/sources").text


def test_a_way_that_fails_takes_nothing_with_it(two, db, go, pretend):
    source, _ = two
    storage = Observed("pool:tank", "storage", "tank", fields={"name": "tank"})
    ssh_way = Pretend(box(Part("d", "disk", "SSD"), os="Debian 13", memory="8 GiB"), storage)
    snmp_way = Pretend(box(os="Linux", memory="7 GiB", serial_number="A1"))
    pretend(ssh=ssh_way, snmp=snmp_way)
    go(source)
    before = db.scalars(select(Change.id)).all()
    ssh_way.error = CollectorError("It did not answer.")
    for _ in range(3):
        run = go(source)
    assert (run.state, run.complete, run.error) == ("partial", False, "SSH: It did not answer.")
    asset = db.scalar(select(Asset).where(Asset.kind == "device"))
    assert (asset.shown["os"], asset.shown["memory"]) == ("Debian 13", "8 GiB")
    assert db.scalars(select(Change.id)).all() == before
    assert db.scalar(select(Asset.status).where(Asset.kind == "storage")) == "active"
    assert [one.old for one in sources.origins(source) if one.way == "SSH"].count(False) == 0
    # A fault in the program is no different.
    ssh_way.error = ZeroDivisionError()
    assert "unexpected" in go(source).error
    # Without any answer the sync has failed, and still nothing changes.
    snmp_way.error = CollectorError("Nor did it here.")
    run = go(source)
    assert run.state == "failed" and "SNMP: Nor did it here." in run.error
    assert {way.way for way in source.ways if way.error} == {"ssh", "snmp"}
    assert db.scalars(select(Change.id)).all() == before


def test_a_way_can_be_added_and_taken_away(two, db, go, pretend, admin):
    source, given = two
    ssh_way = Pretend(box(Part("d", "disk", "SSD"), os="Debian 13"))
    pretend(ssh=ssh_way, snmp=Pretend(box(os="Linux", serial_number="A1")))
    only = {key: value for key, value in given.items() if not key.startswith("ssh")}
    assert admin.submit("/sources/1/edit", **only).status_code == 303
    db.expire_all()
    # It never told anything, so nothing of it is left.
    assert [way.way for way in source.ways] == ["snmp"] and source.rank == 300
    go(source)
    assert shown(db).shown["os"] == "Linux"
    admin.submit("/sources/1/edit", **given)
    db.expire_all()
    assert source.rank == 200
    go(source)
    assert shown(db).shown["os"] == "Debian 13"
    # Taken away, what it told stays, and it is not asked any more.
    admin.submit("/sources/1/edit", **only)
    opened = ssh_way.opened
    assert go(source).state == "ok"
    assert db.scalar(select(Component)).removed_on is None and ssh_way.opened == opened
    assert "Not read any more" in admin.get("/sources/1").text
    # What still answers wins from it.
    assert shown(db).shown["os"] == "Debian 13"  # "Linux" says less
    # At another address there may be another device.
    admin.submit("/sources/1/edit", **only | {"address": "192.0.2.11"})
    db.expire_all()
    assert [(way.way, way.said) for way in source.ways] == [("snmp", None)]


def test_two_devices_behind_one_address_are_not_mixed(two, db, go, pretend, admin):
    source, _ = two
    snmp_way = Pretend(box(ids=(OTHER,), serial_number="WRONG"))
    pretend(ssh=Pretend(box(os="Debian 13")), snmp=snmp_way)
    run = go(source)
    assert run.state == "partial" and "SNMP: another device answers here than over SSH" in run.error
    assert "serial_number" not in shown(db).shown
    assert "Another device answers here" in admin.get("/sources/1/test").text


def test_what_a_replaced_device_told_is_dropped(two, db, go, pretend):
    source, _ = two
    ssh_way, snmp_way = Pretend(box(os="Debian 13", ids=(CARD,))), Pretend(box(ids=(CARD,)))
    pretend(ssh=ssh_way, snmp=snmp_way)
    go(source)
    ssh_way.error = CollectorError("no")
    snmp_way.objects = [box(name="new", ids=(OTHER,))]
    go(source)
    names = {asset.name: asset for asset in db.scalars(select(Asset))}
    assert set(names) == {"box", "new"} and "os" not in names["new"].shown
    assert {way.way: way.said is None for way in source.ways} == {"ssh": True, "snmp": False}
    assert next(way for way in source.ways if way.way == "ssh").error == "no"


# ---- not looking like an attack ----


def test_a_refused_login_is_not_tried_without_end(two, db, go, pretend, admin, settings):
    source, _ = two
    ssh_way = Pretend(error=Refused("It does not accept the login of u."))
    login = db.scalar(select(Credential).where(Credential.name == "ssh"))
    login.changed_at -= dt.timedelta(days=1000)
    db.commit()
    pretend(ssh=ssh_way, snmp=Pretend(box(os="Linux")))
    for _ in range(5):
        run = go(source)
    assert ssh_way.opened == 1 and "tried again only a day later" in run.error
    way = next(way for way in source.ways if way.way == "ssh")
    way.refused_at -= dt.timedelta(days=1, minutes=1)
    db.commit()
    for _ in range(3):
        go(source)
    assert ssh_way.opened == 2
    way.refused_at -= dt.timedelta(days=400)
    db.commit()
    assert "not tried again by itself" in go(source).error and ssh_way.opened == 2
    assert "not tried again by itself" in admin.get("/sources/1").text
    # A person who asks for it gets one more try each time.
    admin.submit("/sources/1/sync")
    (run_id,) = sync.claim(db)
    sync.run(db.get_bind(), settings, run_id)
    db.expire_all()
    go(source)
    assert ssh_way.opened == 3
    admin.get("/sources/1/test")
    db.expire_all()
    go(source)
    assert ssh_way.opened == 4
    # So does another password.
    admin.submit(f"/logins/{login.id}", name="ssh", username="u", password="better")
    ssh_way.error, ssh_way.objects = None, [box(os="Debian 13")]
    db.expire_all()
    assert go(source).state == "ok" and ssh_way.opened == 5 and way.refusals == 0


def test_a_wrong_password_is_sent_once(monkeypatch):
    tried = []
    real = SSHServerConnection.validate_password

    async def count(self, username, password):
        tried.append(password)
        return await real(self, username, password)

    monkeypatch.setattr(SSHServerConnection, "validate_password", count)
    fake = FakeSsh(SERVER)
    try:
        with pytest.raises(Refused):
            ssh.read(ssh.connect(fake.settings, {"username": "reader", "password": "wrong"}))
        assert tried == ["wrong"]
    finally:
        fake.close()


def test_a_wrong_snmp_user_is_tried_with_one_key_only(monkeypatch):
    fake = FakeSnmp("switch-cisco", privacy_protocol="AES-256")
    snmp_client._worked.clear()
    tried = []
    real = snmp_client.Session.get

    async def count(self, *names):
        tried.append(self._login)
        return await real(self, *names)

    monkeypatch.setattr(snmp_client.Session, "get", count)
    try:
        wrong = fake.login | {"username": "nobody"}
        with pytest.raises(Refused):
            snmp.read(snmp.connect(fake.settings, wrong))
        assert len(tried) == 1
        # The key that worked goes first the next time.
        snmp.read(snmp.connect(fake.settings, fake.login))
        tried.clear()
        snmp.read(snmp.connect(fake.settings, fake.login))
        assert len(set(map(id, tried))) == 1
    finally:
        fake.close()
        snmp_client._worked.clear()


def test_testing_a_connection_signs_in_once_per_way(db, admin, settings):
    computer, switch = FakeSsh(SERVER), FakeSnmp("nas")
    try:
        ids = {}
        for kind, secret in (
            ("password", {"username": "reader", "password": PASSWORD}),
            ("snmp_v2c", {"community": COMMUNITY}),
        ):
            login = credentials.create(
                db, kind, kind, secret, secret_key=settings.secret_key, by="admin"
            )
            ids[kind] = str(login.id)
        db.commit()
        given = {"kind": "device", "name": "db01", "address": "127.0.0.1"}
        given |= {"ssh_credential_id": ids["password"], "ssh_port": str(computer.port)}
        given |= {"snmp_credential_id": ids["snmp_v2c"], "snmp_port": str(switch.port)}
        admin.submit("/sources/new", **given | {"interval_minutes": "60"})
        way = next(way for way in db.scalar(select(Source)).ways if way.way == "ssh")
        way.settings = way.settings | {"host_key": computer.settings["host_key"]}
        db.commit()
        page = admin.get("/sources/1/test").text
        assert computer.asked.count("system") == 1
        # These two are really different devices.
        assert "Over SSH" in page and "Another device answers here" in page
    finally:
        computer.close()
        switch.close()


# ---- the upgrade ----


def test_computers_and_devices_of_before_become_devices(make_database):
    engine = make_engine(make_database())
    upgrade_schema(engine, "0005")
    with engine.begin() as conn:
        conn.execute(
            text(
                "INSERT INTO credentials (id, name, kind, public, secret, changed_by) VALUES "
                "('00000000-0000-0000-0000-000000000001', 'k', 'ssh_key', '{}', 's', 'admin')"
            )
        )
        for name, kind, more in (
            ("nas", "ssh", '"port": 22, "host_key": "a key"'),
            ("core", "snmp", '"port": 1161'),
            ("dir", "ad", '"port": 389'),
        ):
            conn.execute(
                text(
                    "INSERT INTO sources (name, kind, rank, settings, credential_id) VALUES "
                    "(:name, :kind, 200, cast(:given AS jsonb), "
                    "'00000000-0000-0000-0000-000000000001')"
                ),
                {
                    "name": name,
                    "kind": kind,
                    "given": f'{{"host": "h", "interval_minutes": 60, {more}}}',
                },
            )
    upgrade_schema(engine)
    with engine.connect() as conn:
        rows = conn.execute(
            text(
                "SELECT s.name, s.kind, s.settings, s.credential_id IS NULL, w.way, w.settings, "
                "w.credential_id IS NOT NULL FROM sources s "
                "LEFT JOIN source_ways w ON w.source_id = s.id ORDER BY s.id"
            )
        ).all()
    plain = {"host": "h", "interval_minutes": 60}
    assert rows == [
        ("nas", "device", plain, True, "ssh", {"port": 22, "host_key": "a key"}, True),
        ("core", "device", plain, True, "snmp", {"port": 1161}, True),
        ("dir", "ad", plain | {"port": 389}, False, None, None, False),
    ]
    engine.dispose()


def test_a_neighbour_with_two_addresses_is_listed_once():
    first, second, other = (("mac", f"3c:ec:ef:30:00:0{n}") for n in (1, 2, 3))
    snmp, cli = box(), box()
    snmp.neighbours = [Neighbour("Eth1/48", first[1], "SFP", frozenset({first, second}))]
    cli.neighbours = [
        Neighbour("Eth1/48", second[1], "", frozenset({second})),
        Neighbour("Eth1/48", other[1], "", frozenset({other})),
        Neighbour("Eth1/47", second[1], "", frozenset({second})),
    ]
    found = [(one.port, one.name) for one in device.combine([snmp, cli]).neighbours]
    assert found == [("Eth1/48", first[1]), ("Eth1/48", other[1]), ("Eth1/47", second[1])]
