"""Reading servers over the Redfish of their management board."""

from __future__ import annotations

import logging
import re

import pytest
from sqlalchemy import select

from app.collectors import device, redfish
from app.collectors.base import CollectorError, Observed, Part, Refused, Table
from app.logging_conf import configure_logging
from app.models import Asset, Identifier, Source
from tests.fake_api import LOGIN
from tests.fake_redfish import CASE, DELL, HPE, SYSTEM, V1, FakeRedfish, at
from tests.test_devices import add_login, work  # noqa: F401

BOARD = ("board", "3c:ec:ef:00:01:ff")


@pytest.fixture
def start(tmp_path):
    made = []

    def make(pages=DELL, **more) -> FakeRedfish:
        made.append(FakeRedfish(tmp_path / f"board{len(made)}", pages, **more))
        return made[-1]

    yield make
    for one in made:
        one.close()


def read(fake: FakeRedfish, complete: bool = True) -> Observed:
    found = redfish.read(redfish.connect(fake.settings, LOGIN))
    assert found.complete is complete, found.problems
    return found.objects[0]


def tables(one: Observed) -> dict[str, list]:
    return {table.title: table.rows for table in one.tables}


def parts(one: Observed, kind: str) -> list[tuple[str, ...]]:
    return [(p.name, p.model, p.serial_number, p.details) for p in one.parts if p.kind == kind]


def test_its_token_is_not_in_the_log_at_debug_level(start, caplog):
    with caplog.at_level(logging.DEBUG):
        configure_logging("DEBUG")
        fake = start()
        read(fake)
        logging.getLogger("infraledger.device").debug("the log is on")
    assert fake.signed_in == 1 and ("/redfish/v1/Systems", "token") in fake.signed
    assert "the log is on" in caplog.text
    assert "session-1" not in caplog.text and LOGIN["password"] not in caplog.text


# ---- what it tells ----


def test_everything_of_a_server(start):
    one = read(start())
    assert {key: value for key, value in one.fields.items() if value} == {
        "name": "db01.example.com",
        "ip_address": "192.0.2.20",
        "mac_address": "3c:ec:ef:00:01:01, 3c:ec:ef:00:01:02",
        "memory": "32 GiB",
        "device_type": "Server",
        "manufacturer": "Dell Inc.",
        "model": "PowerEdge R640",
        # The service tag. The serial number that it tells is that of the mainboard.
        "serial_number": "7ABC123",
        "asset_tag": "RACK-7",
        "firmware": "2.21.2",
    }
    assert {("serial", "dell:7ABC123"), ("mac", "3c:ec:ef:00:01:01"), BOARD} <= one.identifiers
    assert ("mac", BOARD[1]) not in one.identifiers
    # Systems tell the first half of the ID in another order of bytes than some boards.
    assert ("smbios", "44454c4c-4100-1010-8042-b7c04f313233") in one.identifiers
    cpu = ("1", "Intel(R) Xeon(R) Gold 6126 CPU @ 2.60GHz", "", "24 threads")
    assert parts(one, "cpu") == [cpu]
    module = ("DIMM A1", "Samsung M393A4K40BB2-CTD", "00MEM001", "32 GiB DDR4 2666 MT/s")
    assert parts(one, "memory") == [module] and one.exact_sizes == {"memory"}
    assert [part[2] for part in parts(one, "disk")] == ["WAF00001", "WAF00002"]
    supply = ("Power supply 1", "DELL PWR SPLY,750W,RDNT,DELTA", "CNDED0000X0001", "750 W")
    assert parts(one, "psu") == [supply]
    assert {part[0]: part[2] for part in parts(one, "other")} == {
        "Mainboard": "CNFCP0000X0001",
        "Storage controller": "00RAID01",
        "Network card": "00NIC001",
        "Management board": "",
    }
    (line,) = one.neighbours
    assert (line.port, line.remote_port) == ("NIC.Integrated.1-1-1", "Ethernet1/7")
    assert line.identifiers == {("mac", "3c:ec:ef:10:00:00")}
    assert one.quiet_ports == {"NIC.Integrated.1-2-1"}
    rows = tables(one)
    assert [row[4] for row in rows["Drives"]] == ["OK, 20,100 hours on", "Expected to fail soon"]
    assert rows["RAID volumes"] == [("system", "PERC H740P", "RAID 1", "558.4 GiB", "OK")]
    assert rows["Temperatures"] == [("Inlet Temp", "23 °C")]
    assert rows["Fans"] == [("Fan1", "7200 RPM", "OK")]
    assert rows["Firmware"] == [("BIOS", "2.21.2")]
    facts = dict(one.facts)
    assert (facts["Power"], facts["Health"], facts["Power use"]) == ("On", "Warning", "168 W")
    assert facts["Address of the management board"] == "192.0.2.60"
    assert device.unpack(device.pack([one])) == [one]


def test_where_an_older_ilo_keeps_it(start):
    one = read(start(HPE))
    assert one.fields["os"] == "Debian GNU/Linux 13" and one.fields["memory"] == "64 GiB"
    assert ("serial", "hp:CZJ0000001") in one.identifiers
    # Only how many there are, not each of them.
    assert [part[0] for part in parts(one, "cpu")] == ["1", "2"]
    assert parts(one, "disk") == [("HDD", "MB2000GFEML", "ZC100001", "1.8 TiB SATA")]
    assert tables(one)["RAID volumes"][0][:3] == (
        "data",
        "HPE Smart Array P408i-a SR Gen10",
        "RAID 1",
    )
    assert dict(one.facts)["Product number"] == "867959-B21"


def test_newer_boards_that_put_a_list_in_one_answer(start):
    fake = start()
    fake.pages[V1]["ProtocolFeaturesSupported"] = {"ExpandQuery": {"NoLinks": True, "Levels": True}}
    listed = f"{SYSTEM}/Memory"
    fake.pages[listed]["Members"] = [
        fake.pages.pop(link["@odata.id"]) for link in fake.pages[listed]["Members"]
    ]
    assert len(parts(read(fake), "memory")) == 1
    assert any("expand" in path for _, path in fake.asked)


def test_a_long_list_comes_in_pages(start):
    fake = start()
    listed = fake.pages[f"{SYSTEM}/Memory"]
    first, second = listed["Members"]
    fake.pages[second["@odata.id"]] |= {
        "CapacityMiB": 32768,
        "SerialNumber": "00MEM002",
        "Status": {"State": "Enabled"},
    }
    # The next page is the same place with a question behind it.
    answers = [{"Members": [second]}, {"Members": [first]}]
    listed |= {"Members": [first], "Members@odata.nextLink": f"{SYSTEM}/Memory/More?$skip=1"}
    fake.pages[f"{SYSTEM}/Memory/More"] = answers[0]
    assert [part[2] for part in parts(read(fake), "memory")] == ["00MEM001", "00MEM002"]


def test_the_neighbour_that_a_card_heard(start):
    fake = start()
    port = f"{CASE}/NetworkAdapters/NIC.Integrated.1/NetworkPorts/1"
    fake.pages[port]["Ethernet"] = {
        "AssociatedMACAddresses": ["3C:EC:EF:00:01:01"],
        "LLDPReceive": {
            "ChassisId": "3c:ec:ef:20:00:00",
            "PortId": "45:74:68:31:2F:39",
            "SystemName": "sw2",
        },
    }
    (line,) = read(fake).neighbours
    assert (line.name, line.remote_port) == ("sw2", "Eth1/9")


def test_other_servers_on_one_board_are_listed_and_not_mixed(start):
    fake = start()
    other = {"Id": "2", "Name": "Node 2", "SerialNumber": "7ABC999", "BiosVersion": "1"}
    fake.pages[f"{V1}/Systems/2"] = other
    fake.pages[f"{V1}/Systems"]["Members"].append(at("Systems/2"))
    one = read(fake)
    assert one.fields["serial_number"] == "7ABC123"
    assert tables(one)["Other servers on this board"] == [("Node 2", "", "7ABC999", "")]


# ---- what it leaves alone ----


def test_a_server_that_is_off_loses_nothing(start):
    fake = start()
    fake.pages[SYSTEM] |= {"PowerState": "Off", "HostName": ""}
    fake.pages[f"{SYSTEM}/Memory"]["Members"] = []
    one = read(fake)
    assert "memory" in one.keep_parts and "disk" not in one.keep_parts
    assert "memory" in one.keep_fields and one.keep_links == {"connected_to"}


@pytest.mark.parametrize("code", [403, 500])
def test_what_it_may_not_or_cannot_tell_stays(start, code):
    fake = start()
    fake.errors[f"{SYSTEM}/Memory"] = code
    one = read(fake, complete=False)
    assert one.keep_parts == {"memory"} and parts(one, "disk")
    rows, _ = redfish.check(redfish.connect(fake.settings, LOGIN))
    assert ("Memory modules", None) in [row[:2] for row in rows]


def test_it_only_reads_and_goes_nowhere_else(start):
    fake = start()
    for place in ("//192.0.2.99/x", "https://192.0.2.99/redfish/v1/x", f"{V1}/../secret", 5):
        fake.pages[f"{SYSTEM}/Memory"]["Members"].append({"@odata.id": place})
    read(fake)
    assert {how for how, _ in fake.asked} == {"GET", "POST", "DELETE"}
    assert [path for how, path in fake.asked if how == "POST"] == [f"{V1}/SessionService/Sessions"]
    assert not [path for _, path in fake.asked if "secret" in path or "192.0.2.99" in path]
    gets = [path for how, path in fake.asked if how == "GET"]
    assert len(gets) == len(set(gets))


# ---- signing in ----


def test_one_session_that_is_ended(start):
    fake = start()
    client = redfish.connect(fake.settings, LOGIN)
    redfish.check(client)
    redfish.read(client)
    assert fake.signed_in == 1 and not fake.open
    assert (V1, "token") not in fake.signed and {how for _, how in fake.signed} == {"token"}
    # Also when nothing can be read.
    fake.errors[f"{V1}/Systems"] = 500
    with pytest.raises(CollectorError):
        read(fake)
    assert fake.signed_in == 2 and not fake.open


def test_a_board_without_sessions(start):
    fake = start(sessions=False)
    assert read(fake).fields["serial_number"] == "7ABC123"
    assert (V1, "basic") not in fake.signed and {how for _, how in fake.signed} == {"basic"}


@pytest.mark.parametrize("sessions", [True, False])
def test_a_wrong_password_is_sent_once(start, sessions):
    fake = start(sessions=sessions)
    with pytest.raises(Refused, match="does not accept the login"):
        redfish.read(redfish.connect(fake.settings, LOGIN | {"password": "wrong"}))
    assert len(fake.signed) == (0 if sessions else 1)
    assert [how for how, _ in fake.asked].count("POST") == 1


@pytest.mark.parametrize(
    ("answer", "kind", "words"),
    [
        ((400, "iLO.2.14.UnauthorizedLoginAttempt"), Refused, "does not accept"),
        ((403, "Base.1.8.PasswordChangeRequired"), CollectorError, "to be changed first"),
        ((503, "SessionLimitExceeded"), CollectorError, "only a few sessions"),
        ((200, "{}"), CollectorError, "gave no session"),
    ],
)
def test_other_answers_to_a_sign_in(start, answer, kind, words):
    fake = start()
    fake.refusal = answer
    with pytest.raises(CollectorError, match=words) as raised:
        read(fake)
    assert type(raised.value) is kind


def test_something_else_answers_there(start):
    fake = start({V1: {"hello": "world"}})
    with pytest.raises(CollectorError, match="does not answer over Redfish"):
        read(fake)
    assert [how for how, _ in fake.asked] == ["GET"]


# ---- together with what the system itself tells ----


def test_disks_behind_a_raid_controller_join_those_of_the_system(start):
    over_ssh = Observed("self", "device", "db01", fields={"os": "Debian 13"})
    over_ssh.identifiers = {("mac", "3c:ec:ef:00:01:01")}
    over_ssh.parts = [
        Part("disk:SEAGATE-WAF00001", "disk", "HDD", serial_number="SEAGATE-WAF00001"),
        Part("disk:USB1", "disk", "USB", serial_number="USB1"),
    ]
    found = device.combine([over_ssh, read(start())])
    disks = {part.serial_number for part in found.parts if part.kind == "disk"}
    assert disks == {"SEAGATE-WAF00001", "USB1", "WAF00002"}
    assert found.fields["os"] == "Debian 13" and found.fields["serial_number"] == "7ABC123"


def test_the_drives_of_a_board_are_one_list_with_those_of_the_system(start):
    over_ssh = Observed("self", "device", "db01", identifiers={("mac", "3c:ec:ef:00:01:01")})
    columns = ("Device", "Model", "Serial number", "Size", "Health")
    seen = [("sda", "", "SEAGATE-WAF00001", "1 TiB", ""), ("sdb", "Stick", "USB1", "8 GiB", "")]
    volumes = Table("Volumes", ("Drive", "Name"), [("C:", "System")])
    over_ssh.tables = [Table("Disks now", columns, seen), volumes]
    board = read(start())
    both = tables(device.combine([over_ssh, board]))
    first, second, third = both["Disks now"]
    assert first[0] == "sda" and first[1] and first[4] == "OK, 20,100 hours on"
    assert second == seen[1] and third[2] == "WAF00002" and "Drives" not in both
    # Two things with nearly the same name are both there.
    assert both["Volumes"] == [("C:", "System")] and both["RAID volumes"][0][0] == "system"


# ---- the pages ----


def test_a_board_with_an_address_of_its_own(admin, db, work, start):  # noqa: F811
    fake = start()
    login = add_login(admin, db, "password", **LOGIN)
    page = admin.get("/sources/new?kind=device").text
    assert "Address of the management board" in page and "docs/management-boards.md" in page
    given = {"kind": "device", "name": "db01", "address": "192.0.2.20", "interval_minutes": "1440"}
    port = str(fake.settings["port"])
    given |= {"redfish_credential_id": login, "redfish_port": port}
    answer = admin.submit("/sources/new", **given, redfish_address="127.0.0.1:444")
    assert answer.status_code == 400 and "port for Redfish in its own field" in answer.text
    admin.submit("/sources/new", **given, redfish_address="127.0.0.1")
    source = db.scalar(select(Source))
    assert source.settings["host"] == "192.0.2.20"
    assert source.ways[0].settings == {"port": int(port), "host": "127.0.0.1"}

    page = admin.get("/sources/1/test").text
    assert "Unknown certificate" in page and "127.0.0.1 shows" in page and not fake.asked
    fingerprint = re.search(r'name="fingerprint" value="([^"]+)"', page)[1]
    admin.submit("/sources/1/trust", way="redfish", fingerprint=fingerprint)
    page = admin.get("/sources/1/test").text
    assert "Over Redfish" in page and fake.signed_in == 1
    admin.submit("/sources/1/sync")
    work()
    asset = db.scalar(select(Asset))
    assert (asset.name, asset.shown["serial_number"]) == ("db01.example.com", "7ABC123")
    assert db.scalar(select(Identifier.value).where(Identifier.kind == "board")) == BOARD[1]
    assert f"{port} at 127.0.0.1" in admin.get("/sources/1").text

    # Saved as it is, it stays trusted.
    page = admin.get("/sources/1/edit").text
    assert 'name="redfish_address" type="text" value="127.0.0.1"' in page
    admin.submit("/sources/1/edit", **given, redfish_address="127.0.0.1")
    db.expire_all()
    assert source.ways[0].settings["certificate"] and source.ways[0].said
    # Another address can be another board.
    admin.submit("/sources/1/edit", **given, redfish_address="192.0.2.61")
    db.expire_all()
    assert source.ways[0].settings == {"port": int(port), "host": "192.0.2.61"}
    assert source.ways[0].said is None
    # The same address as the device is no address of its own.
    admin.submit("/sources/1/edit", **given, redfish_address="192.0.2.20")
    db.expire_all()
    assert source.ways[0].settings == {"port": int(port)}
