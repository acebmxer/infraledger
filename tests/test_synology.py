"""A Synology over the API of its own pages."""

from __future__ import annotations

import re

import pytest
from sqlalchemy import select

from app import sync
from app.collectors import device, synology
from app.collectors.base import CollectorError, Observed, Refused
from app.collectors.tls import NotTrusted
from app.models import Asset, SourceWay, SyncRun
from tests.fake_synology import CARD, LOGIN, SESSION, FakeSynology
from tests.fake_web import FakeWeb
from tests.test_devices import add_login


@pytest.fixture
def nas(tmp_path):
    fake = FakeSynology(tmp_path / "tls")
    yield fake
    fake.close()


def client(nas, **login: str) -> synology.Client:
    return synology.connect(nas.settings, LOGIN | login)


def read(nas):
    listing = synology.read(client(nas))
    return listing.objects[0], listing


def table(one: Observed, title: str) -> list[tuple[str, ...]]:
    return next((each.rows for each in one.tables if each.title == title), [])


# ---- what it tells ----


def test_all_of_it(nas):
    one, listing = read(nas)
    assert listing.complete and listing.problems == []
    assert one.fields == {
        "name": "attic",
        "os": "DSM 7.2.2-72806 Update 3",
        "ip_address": "192.0.2.40, 198.51.100.7",
        "mac_address": f"{CARD}, 00:11:32:00:00:5a",
        "memory": "4 GiB",
        "device_type": "NAS",
        "manufacturer": "Synology",
        "model": "DS918+",
        "serial_number": "1920PDN000001",
    }
    assert ("serial", "synology:1920PDN000001") in one.identifiers
    assert ("mac", CARD) in one.identifiers
    parts = {part.key: part for part in one.parts}
    assert parts["cpu:1"].model == "Intel Celeron J3455" and parts["cpu:1"].details == "4 cores"
    first = parts["disk:VAHG0001"]
    assert (first.name, first.model, first.details) == ("HDD", "WD80EFAX-68KNBN0", "7.3 TiB SATA")
    assert parts["disk:NV00004"].name == "NVMe"
    # What is not a port of the box is none.
    assert [part.name for part in one.parts if part.kind == "port"] == ["eth0", "eth1"]
    assert table(one, "Disks now")[2][-2:] == ("41 °C", "Warning")
    assert table(one, "Shared folders")[1] == ("family", "/volume1", "Yes", "Holiday pictures")
    assert table(one, "Virtual machines") == [("lab", "Running", "2", "1 GiB")]
    assert table(one, "USB devices") == [("Smart-UPS", "American Power Conversion", "UPS")]
    assert table(one, "Temperatures") == [("System", "41 °C")]
    assert table(one, "Packages") == [("File Station", "1.4.2-1575")]


def test_its_volumes_and_a_pool_without_one(nas):
    _, listing = read(nas)
    volume, pool = (one for one in listing.objects if one.kind == "storage")
    assert volume.external_id == "volume:/volume1" and volume.links == {("part_of", "self")}
    assert volume.fields["storage_type"] == "Volume (Btrfs)"
    facts = dict(volume.facts)
    assert facts["State"] == "Has not run yet"
    assert facts["Layout"] == "SHR of 2 disks" and facts["Storage pool"] == "1"
    assert facts["Free"] == "4.5 TiB"
    assert [row[2] for row in volume.tables[0].rows] == ["Data", "Data", "Spare"]
    assert pool.name == "Storage Pool 2" and dict(pool.facts)["Layout"] == "Basic"


def test_the_networks_it_is_in(nas):
    _, listing = read(nas)
    found = [one for one in listing.objects if one.kind == "network"]
    assert [(one.name, one.fields["subnet"]) for one in found] == [("ovs_eth0", "192.0.2.0/24")]


def test_dsm_as_a_virtual_machine(nas):
    for name in ("SYNO.DSM.Info getinfo", "SYNO.Core.System info"):
        nas.answers[name]["model"] = "VirtualDSM"
    one, _ = read(nas)
    assert one.kind == "vm" and one.fields["cpus"] == "4" and "model" not in one.fields


def test_answers_that_make_no_sense(nas):
    storage = nas.answers["SYNO.Storage.CGI.Storage load_info"]
    storage["disks"] = [None, {"id": 5}, {"id": "sda", "size_total": "much", "temp": "x"}]
    storage["volumes"] = [{"id": "volume_9", "size": None, "pool_path": None}]
    nas.answers["SYNO.DSM.Network list"] = {"interfaces": [{"id": "eth0", "ip": "none"}, 3]}
    nas.answers["SYNO.Core.Share list"] = None
    one, listing = read(nas)
    assert listing.complete and one.name == "127.0.0.1"
    assert [part.key for part in one.parts if part.kind == "disk"] == ["disk:sda"]
    assert any(each.name == "/volume9" for each in listing.objects)


# ---- how it asks ----


def test_one_sign_in_that_is_ended_and_nothing_secret_in_an_address(nas):
    one = client(nas)
    synology.check(one)
    synology.read(one)
    assert nas.logins == 1 and nas.open == 0
    assert nas.questions[-1] == "SYNO.API.Auth logout"
    assert set(nas.addresses) == {"/webapi/query.cgi", "/webapi/entry.cgi"}
    # It only ever reads.
    assert {name.split()[1] for name in nas.questions} == {
        "query",
        "login",
        "logout",
        "getinfo",
        "info",
        "list",
        "load_info",
    }


@pytest.mark.parametrize(
    ("code", "words"),
    [
        (400, "username or password is wrong"),
        (403, "second step"),
        (407, "blocked the address"),
        (411, "locked"),
    ],
)
def test_a_login_that_is_refused_is_not_tried_again(nas, code, words):
    nas.errors["SYNO.API.Auth login"] = code
    with pytest.raises(Refused, match=words):
        read(nas)
    assert nas.logins == 1 and nas.questions[-1] == "SYNO.API.Auth login"


def test_a_user_without_the_rights(nas):
    nas.errors["SYNO.Storage.CGI.Storage load_info"] = 105
    nas.errors["SYNO.DSM.Network list"] = 105
    nas.errors["SYNO.Virtualization.Guest list"] = 103
    one, listing = read(nas)
    assert not listing.complete
    assert listing.problems == [
        "Network ports: only a user in the group administrators may read it.",
        "Disks and volumes: only a user in the group administrators may read it.",
    ]
    assert one.keep_parts == {"disk", "port"} and "name" in one.fill_fields
    found = {what: (count, why) for what, count, why in synology.check(client(nas))[0]}
    assert found["Disks and volumes"][0] is None and found["Packages"] == (1, "")
    # What comes with a package is not missed where that is not installed.
    assert "Virtual machines" not in found
    assert nas.open == 0


def test_without_the_system_itself_nothing_is_known(nas):
    nas.errors |= {"SYNO.Core.System info": 105, "SYNO.DSM.Info getinfo": 105}
    with pytest.raises(CollectorError, match="System: only a user in the group administrators"):
        read(nas)
    assert nas.open == 0


def test_a_session_that_ends_too_early(nas):
    nas.errors["SYNO.DSM.Network list"] = 107
    with pytest.raises(CollectorError, match="ended the session"):
        read(nas)


def test_no_login_goes_to_what_is_no_synology(tmp_path):
    class Other(FakeWeb):
        bodies: list[bytes] = []

        def _post(self, handler):
            size = int(handler.headers.get("Content-Length", 0))
            self.bodies.append(handler.rfile.read(size))
            self._send(handler, 200, "<html>hello</html>")

    other = Other(tmp_path / "tls")
    try:
        settings = FakeSynology.settings.fget(other)
        with pytest.raises(CollectorError, match="does not answer as a Synology does"):
            synology.read(synology.connect(settings, LOGIN))
        assert len(other.bodies) == 1 and b"passwd" not in other.bodies[0]
        with pytest.raises(NotTrusted):
            synology.read(synology.connect(settings | {"certificate": None}, LOGIN))
        assert len(other.bodies) == 1
    finally:
        other.close()


# ---- together with the rest ----


def test_it_is_offered_only_where_it_fits():
    def fits(**fields: str) -> bool:
        return device.fits(device.WAYS["synology"], Observed("self", "device", "n", fields=fields))

    assert fits() and fits(os="DSM 7.2.2") and fits(device_type="NAS", manufacturer="Synology")
    assert not fits(os="TrueNAS 25.10") and not fits(os="Debian GNU/Linux 13")
    assert not fits(device_type="Server", manufacturer="Dell Inc.")
    assert not fits(device_type="Switch")


def test_from_adding_it_to_its_asset(admin, db, engine, settings, nas):
    login = add_login(admin, db, "password", **LOGIN)
    assert "docs/synology.md" in admin.get("/sources/new?kind=device").text
    given = {"kind": "device", "name": "attic", "address": "127.0.0.1", "interval_minutes": "60"}
    port = str(nas.server.server_port)
    given |= {"synology_credential_id": login, "synology_port": port}
    assert admin.submit("/sources/new", **given).headers["location"] == "/sources/1/test"
    page = admin.get("/sources/1/test").text
    assert "Unknown certificate" in page and nas.logins == 0
    shown = re.search(r'name="fingerprint" value="([^"]+)"', page)[1]
    assert admin.submit("/sources/1/trust", way="synology", fingerprint=shown).status_code == 303
    page = admin.get("/sources/1/test").text
    assert "Over Synology API" in page and "Shared folders" in page

    def read_it() -> str:
        admin.submit("/sources/1/sync")
        (run_id,) = sync.claim(db)
        sync.run(engine, settings, run_id)
        db.expire_all()
        return db.get(SyncRun, run_id).state

    assert read_it() == "ok"
    asset = db.scalar(select(Asset).where(Asset.kind == "device"))
    page = admin.get(f"/assets/{asset.id}").text
    for words in ("DS918+", "1920PDN000001", "VAHG0001", "/volume1", "Holiday pictures"):
        assert words in page
    assert SESSION not in page

    nas.errors["SYNO.API.Auth login"] = 400
    assert read_it() == "failed"
    assert db.scalar(select(SourceWay)).refusals == 1
