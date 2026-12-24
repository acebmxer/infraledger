"""Reading Windows computers over WinRM."""

from __future__ import annotations

import re

import pytest
from sqlalchemy import select

from app.collectors import device, winrm, winrm_client
from app.collectors.base import CollectorError, Listing, Observed, Refused
from app.collectors.tls import NotTrusted
from app.collectors.ways import WAYS
from app.models import Asset, Source, SourceRecord
from tests.fake_winrm import HYPERV, LOGIN, OLD01, SERVER, WEB01, FakeWinrm
from tests.test_devices import add_login, work  # noqa: F401

DENIED = "2150859012"


@pytest.fixture
def start(tmp_path, monkeypatch):
    made = []

    def make(with_tls: bool = False, **answers) -> FakeWinrm:
        folder = tmp_path / f"win{len(made)}"
        folder.mkdir()
        fake = FakeWinrm(folder, monkeypatch, SERVER | answers, with_tls)
        if not with_tls:
            # HTTPS is told by the port.
            for module in (winrm, winrm_client):
                monkeypatch.setattr(module, "PLAIN", fake.server.server_port)
        made.append(fake)
        return fake

    yield make
    for one in made:
        one.close()


def listing(fake: FakeWinrm, **login: str) -> Listing:
    return winrm.read(winrm.connect(fake.settings, LOGIN | login))


def tables(one: Observed) -> dict[str, list]:
    return {table.title: table.rows for table in one.tables}


@pytest.mark.parametrize("with_tls", [False, True])
def test_everything_of_a_server(start, with_tls):
    fake = start(with_tls)
    found = listing(fake)
    assert found.complete, found.problems
    one, network = found.objects
    assert {key: value for key, value in one.fields.items() if value} == {
        "name": "files01.ad.example.test",
        "os": "Windows Server 2022 Standard",
        "ip_address": "192.0.2.31",
        "mac_address": "3c:ec:ef:00:03:01, 3c:ec:ef:00:03:02",
        "memory": "64 GiB",
        "device_type": "Server",
        "manufacturer": "Dell Inc.",
        "model": "PowerEdge R640",
        "serial_number": "7ABC123",
        "asset_tag": "RACK-7",
        "firmware": "2.21.2",
    }
    # The first half of the ID can be in another order of bytes elsewhere.
    assert one.identifiers == {
        ("serial", "dell:7ABC123"),
        ("smbios", "4c4c4544-0041-1010-8042-b7c04f313233"),
        ("smbios", "44454c4c-4100-1010-8042-b7c04f313233"),
        ("mac", "3c:ec:ef:00:03:01"),
        ("mac", "3c:ec:ef:00:03:02"),
    }
    assert [(p.kind, p.name, p.model, p.serial_number, p.details) for p in one.parts] == [
        ("memory", "A1", "Samsung M393A4K40BB2-CTD", "00MEM001", "32 GiB DDR4 2666 MT/s"),
        ("memory", "A2", "Samsung M393A4K40BB2-CTD", "00MEM002", "32 GiB DDR4 2666 MT/s"),
        ("disk", "NVMe", "Dell Ent NVMe P5600", "NVME0001", "1.5 TiB NVME"),
        ("disk", "HDD", "ST600MM0069", "WAF00001", "558.9 GiB SAS"),
        ("cpu", "1", "Intel(R) Xeon(R) Gold 6126 CPU @ 2.60GHz", "", "24 threads"),
        ("other", "Graphics 1", "Matrox G200eW3", "", ""),
        ("other", "Mainboard", "Dell Inc. 0X45NX", ".7ABC123.CNFCP00001.", ""),
        ("port", "Ethernet", "", "", "3c:ec:ef:00:03:01"),
        ("port", "Ethernet 2", "", "", "3c:ec:ef:00:03:02"),
    ]
    rows = tables(one)
    assert rows["Port status"][0] == ("Ethernet", "Up", "10 Gb/s", "3c:ec:ef:00:03:01")
    assert [row[-1] for row in rows["Disks now"]] == ["Healthy", "Warning"]
    assert rows["Volumes"] == [("C:", "Windows", "NTFS", "1.5 TiB", "1 TiB")]
    assert rows["Packages"] == [("Agent <1>", "1.2", "Example"), ("backup", "1.2", "Example")]
    assert rows["Shared folders"] == [("Projects", "D:\\Projects", "")]
    facts = dict(one.facts)
    assert (facts["Domain"], facts["Windows licence"]) == ("ad.example.test", "Activated")
    assert (facts["System installed"], facts["Last started"]) == ("2025-03-04", "2026-12-20 03:10")
    # Not the network that its containers have inside it.
    assert network.fields["subnet"] == "192.0.2.0/24"
    assert device.unpack(device.pack(found.objects)) == found.objects


def test_it_only_asks_and_says_nothing_in_the_open(start):
    fake = start()
    listing(fake)
    assert all(words.startswith("SELECT ") for words in fake.queries)
    # This one would repair every installed program.
    assert not [words for words in fake.queries if "Win32_Product" in words]
    sent = b"".join(fake.plain)
    assert b"SELECT" not in sent and LOGIN["password"].encode() not in sent
    assert fake.signed_in == 1


def test_a_virtual_machine(start):
    about = SERVER["Win32_ComputerSystem"][0]
    fake = start(
        Win32_ComputerSystem=[
            about | {"Manufacturer": "Xen", "Model": "HVM domU", "PartOfDomain": "false"}
        ]
    )
    one = listing(fake).objects[0]
    assert (one.kind, one.fields["cpus"], one.name) == ("vm", "24", "FILES01")
    assert "serial_number" not in one.fields
    assert ("uuid", "4c4c4544-0041-1010-8042-b7c04f313233") in one.identifiers
    assert {part.kind for part in one.parts} == {"disk", "port"}


def test_a_user_without_administrator_rights(start):
    fake = start(MSFT_PhysicalDisk=[], Win32_QuickFixEngineering=[])
    fake.errors = {"Win32_InstalledWin32Program": DENIED, "Win32_Service": DENIED}
    found = listing(fake)
    assert found.complete and found.objects[0].fields["serial_number"] == "7ABC123"
    rows = {row[0]: row[1:] for row in winrm.check(winrm.connect(fake.settings, LOGIN))[0]}
    needs = (None, "needs administrator rights")
    for what in ("Health of disks", "Installed programs", "Updates"):
        assert rows[what] == needs
    assert rows["Memory modules"] == (2, "")


def test_what_could_not_be_read_stays(start):
    fake = start()
    fake.errors = {"Win32_PhysicalMemory": "1", "Win32_BIOS": DENIED}
    found = listing(fake)
    assert not found.complete and found.problems == [
        "Memory modules: Windows answered with error 1."
    ]
    one = found.objects[0]
    assert one.keep_parts == {"memory"} and "serial_number" in one.keep_fields


def test_an_older_windows(start):
    fake = start(
        Win32_NetworkAdapter=[
            {
                "InterfaceIndex": "4",
                "MACAddress": "3C:EC:EF:00:03:01",
                "NetConnectionID": "Local Area Connection",
                "NetConnectionStatus": "2",
                "Speed": "1000000000",
            }
        ]
    )
    for kind in ("MSFT_NetAdapter", "MSFT_PhysicalDisk", "Win32_InstalledWin32Program"):
        del fake.answers[kind]
    found = listing(fake)
    assert found.complete, found.problems
    one, network = found.objects
    assert tables(one)["Port status"] == [
        ("Local Area Connection", "Up", "1 Gb/s", "3c:ec:ef:00:03:01")
    ]
    assert network.name == "Local Area Connection"


# ---- the virtual machines of Hyper-V ----


def test_virtual_machines(start):
    found = listing(start(**HYPERV))
    assert found.complete, found.problems
    host, web, old = [one for one in found.objects if one.kind != "network"]
    assert host.external_id == "self"
    assert web.links == old.links == {("runs_on", "self")}
    assert {key: value for key, value in web.fields.items() if value} == {
        "name": "web01",
        "os": "Windows Server 2025 Standard",
        "cpus": "4",
        "memory": "8 GiB",
        "ip_address": "192.0.2.80",
        "mac_address": "00:15:5d:01:02:03",
        "uuid": "0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0",
        "description": "The web shop",
    }
    # Half of the ID can be written in either order.
    assert web.identifiers == {
        ("uuid", "0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0"),
        ("uuid", "3c2d1e0f-5a4b-7869-8796-a5b4c3d2e1f0"),
        ("mac", "00:15:5d:01:02:03"),
    }
    assert [(part.kind, part.name, part.model, part.details) for part in web.parts] == [
        ("port", "Network Adapter", "", "00:15:5d:01:02:03 on Office, VLAN 30"),
        ("disk", "Disk 1", "D:\\VMs\\web01.vhdx", ""),
    ]
    facts = dict(web.facts)
    assert facts["All addresses"] == "192.0.2.80, 2001:db8::80"
    assert (facts["Power"], facts["Boot"]) == ("Running", "UEFI, secure boot")
    assert (facts["Starts with the host"], facts["Checkpoints"]) == ("Yes", "1")
    assert str(web.installed) == "2026-02-03"

    # What only a running system tells stays as it was.
    assert (old.fields["name"], old.fields["mac_address"]) == ("old01", "")
    assert old.keep_fields == {"os", "ip_address"}
    assert dict(old.facts)["Power"] == "Off" and dict(old.facts)["Boot"] == "BIOS"


def test_virtual_machines_need_their_own_rights(start):
    fake = start(Win32_ServerFeature=[{"ID": "20", "Name": "Hyper-V", "ParentID": "0"}])
    fake.errors = {"Msvm_ComputerSystem": DENIED}
    found = listing(fake)
    # Nothing failed, but it says nothing about which there are.
    assert found.complete and found.unread == {"vm"}
    rows = {row[0]: row[1:] for row in winrm.check(winrm.connect(fake.settings, LOGIN))[0]}
    assert rows["Virtual machines"] == (None, "needs the group Hyper-V Administrators")
    assert not [words for words in fake.queries if "Msvm_Memory" in words]

    # The same answer where there is no Hyper-V means nothing.
    fake = start()
    fake.errors = {"Msvm_ComputerSystem": DENIED}
    assert listing(fake).unread == set()


def test_virtual_machines_are_recorded_and_stay(admin, db, work, start):  # noqa: F811
    fake = start(True, **HYPERV | {"Win32_ServerFeature": [{"ID": "20", "Name": "Hyper-V"}]})
    login = add_login(admin, db, "password", **LOGIN)
    given = {"kind": "device", "name": "files01", "address": "127.0.0.1"}
    given |= {"winrm_credential_id": login, "winrm_port": str(fake.settings["port"])}
    admin.submit("/sources/new", **given | {"interval_minutes": "1440"})
    fingerprint = re.search(
        r'name="fingerprint" value="([^"]+)"', admin.get("/sources/1/test").text
    )[1]
    admin.submit("/sources/1/trust", way="winrm", fingerprint=fingerprint)

    def virtual() -> dict[str, str]:
        rows = db.scalars(select(Asset).where(Asset.kind == "vm"))
        return {one.name: one.status for one in rows}

    def read_again() -> None:
        admin.submit("/sources/1/sync")
        work()

    read_again()
    assert virtual() == {"web01": "active", "old01": "active"}
    # The page of the source is about the computer, and not about what runs on it.
    page = admin.get("/sources/1").text
    assert "files01.ad.example.test" in page

    # The rights are taken away again.
    fake.errors = {"Msvm_ComputerSystem": DENIED}
    read_again()
    read_again()
    assert virtual() == {"web01": "active", "old01": "active"}

    # One is deleted.
    fake.errors = {}
    fake.answers["Msvm_ComputerSystem"] = [
        row for row in HYPERV["Msvm_ComputerSystem"] if row["Name"] != OLD01
    ]
    read_again()
    read_again()
    assert virtual() == {"web01": "active", "old01": "retired"}
    assert WEB01.lower() in {
        row.external_id.removeprefix("vm:") for row in db.scalars(select(SourceRecord))
    }


# ---- signing in ----


def test_a_wrong_password_is_sent_once(start):
    fake = start()
    with pytest.raises(Refused, match="does not accept the login"):
        listing(fake, password="wrong")
    assert (fake.signed_in, fake.refused, fake.queries) == (0, 1, [])


def test_a_user_who_may_ask_nothing(start):
    fake = start()
    fake.errors = {"Win32_ComputerSystem": "5"}
    with pytest.raises(CollectorError, match="no rights to read it"):
        listing(fake)
    assert len(fake.queries) == 1


def test_an_unknown_certificate(start):
    fake = start(with_tls=True)
    how = {key: value for key, value in fake.settings.items() if key != "certificate"}
    with pytest.raises(NotTrusted):
        winrm.read(winrm.connect(how, LOGIN))
    assert not fake.asked


# ---- the pages ----


def test_which_devices_it_is_offered_for():
    def fits(way: str, **fields: str) -> bool:
        return device.fits(WAYS[way], Observed("self", "device", "x", fields=fields))

    assert fits("winrm", os="Windows 11 Pro") and fits("winrm")
    assert not fits("winrm", os="Debian GNU/Linux 13") and not fits("winrm", device_type="Switch")
    assert fits("truenas", os="Debian GNU/Linux 13")


def test_from_the_form_to_what_is_recorded(admin, db, work, start):  # noqa: F811
    fake = start(with_tls=True)
    login = add_login(admin, db, "password", **LOGIN)
    page = admin.get("/sources/new?kind=device").text
    assert "WinRM" in page and "docs/windows.md" in page
    given = {"kind": "device", "name": "files01", "address": "127.0.0.1"}
    given |= {"winrm_credential_id": login, "winrm_port": str(fake.settings["port"])}
    admin.submit("/sources/new", **given | {"interval_minutes": "1440"})
    page = admin.get("/sources/1/test").text
    assert "Unknown certificate" in page and not fake.asked
    fingerprint = re.search(r'name="fingerprint" value="([^"]+)"', page)[1]
    admin.submit("/sources/1/trust", way="winrm", fingerprint=fingerprint)
    assert "Installed programs" in admin.get("/sources/1/test").text
    admin.submit("/sources/1/sync")
    work()
    asset = db.scalar(select(Asset).where(Asset.kind == "device"))
    assert (asset.name, asset.shown["os"]) == (
        "files01.ad.example.test",
        "Windows Server 2022 Standard",
    )
    assert db.scalar(select(Source)).ways[0].error == ""
