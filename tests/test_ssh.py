"""Reading a computer over SSH: what each kind of system says, and what goes wrong."""

from __future__ import annotations

import asyncio
import re
from pathlib import Path

import pytest

from app.collectors import security, ssh
from app.collectors.base import CollectorError, Observed
from app.collectors.tls import NotTrusted
from tests.fake_ssh import PASSWORD, SERVER, SYNOLOGY, TRUENAS, VM, XCP, FakeSsh


@pytest.fixture
def start():
    made = []

    def make(answers, system: str = "Linux") -> FakeSsh:
        made.append(FakeSsh(answers, system))
        return made[-1]

    yield make
    for one in made:
        one.close()


def read(fake: FakeSsh, **login: str) -> Observed:
    listing = ssh.read(ssh.connect(fake.settings, login or fake.login))
    assert listing.complete, listing.problems
    (found,) = [one for one in listing.objects if one.external_id == "self"]
    return found


def parts(found: Observed, kind: str) -> list[tuple[str, str, str, str]]:
    return [(p.name, p.model, p.serial_number, p.details) for p in found.parts if p.kind == kind]


def test_a_server_with_all_its_hardware(start):
    fake = start(SERVER)
    found = read(fake)
    assert found.kind == "device" and found.external_id == "self"
    assert found.fields == {
        "name": "db01",
        "device_type": "Server",
        "manufacturer": "Dell Inc.",
        "model": "PowerEdge R640",
        "serial_number": "7ABC123",
        "os": "Debian GNU/Linux 13 (trixie)",
        "firmware": "2.21.2",
        "ip_address": "192.0.2.20",
        "mac_address": "3c:ec:ef:00:01:01, 3c:ec:ef:00:01:02",
        "memory": "64 GiB",
    }
    assert found.identifiers == {
        ("smbios", "4c4c4544-0041-4210-8043-b7c04f313233"),
        ("serial", "dell:7ABC123"),
        ("mac", "3c:ec:ef:00:01:01"),
        ("mac", "3c:ec:ef:00:01:02"),
    }
    assert found.exact_sizes == {"memory"}
    cpu = "Intel(R) Xeon(R) Gold 6130 CPU @ 2.10GHz"
    assert parts(found, "cpu") == [("1", cpu, "", "2 threads"), ("2", cpu, "", "2 threads")]
    module = "Hynix Semiconductor HMA84GR7CJR4N-XN"
    assert parts(found, "memory") == [
        ("A1", module, "1234ABCD", "32 GiB DDR4 2666 MT/s"),
        ("A2", module, "1234ABCE", "32 GiB DDR4 3200 MT/s"),
    ]
    assert [row[1:3] for row in parts(found, "disk")] == [
        ("MZ7LH960HAJR0D3", "S4EMNX0M1"),
        ("ST4000NM0035", "ZC1AB2CD"),
        ("SAMSUNG MZVL21T0", "S676NX0R2"),
    ]
    assert [row[0] for row in parts(found, "disk")] == ["SSD", "HDD", "NVMe"]
    assert [row[0] for row in parts(found, "port")] == ["eno1", "eno2"]
    tables = {table.title: table.rows for table in found.tables}
    assert [row[4] for row in tables["Disks now"]] == [
        "passed its own check, 31,245 hours on, 31 °C",
        "FAILS its own check, 50,110 hours on",
        "passed its own check, 44 °C, 3% worn",
    ]
    assert ("bash", "5.2.37-2") in tables["Packages"]
    assert not any(name.startswith("UNKNOWN") for name in fake.asked)


def test_a_computer_that_gives_out_addresses(start):
    words = """== /etc/pihole/dhcp.leases
4102444800 3c:ec:ef:30:00:01 192.0.2.77 phone 01:3c:ec:ef:30:00:01
"""
    fake = start(SERVER | {"leases": words})
    tables = {table.title: table.rows for table in read(fake).tables}
    assert tables["DHCP leases"] == [("192.0.2.77", "3c:ec:ef:30:00:01", "phone")]


def test_a_self_built_computer_goes_by_its_mainboard(start):
    dmi = (
        "sys_vendor=ASUS\nproduct_name=System Product Name\nboard_vendor=ASUSTeK COMPUTER INC.\n"
        "board_name=ROG STRIX X570-E GAMING\nchassis_type=3\n"
    )
    dmidecode = (
        "Handle 0x0001, DMI type 1, 27 bytes\nSystem Information\n"
        "\tSerial Number: System Serial Number\n\n"
        "Handle 0x0002, DMI type 2, 15 bytes\nBase Board Information\n"
        "\tSerial Number: BOARD-0001\n\n"
    )
    found = read(start(SERVER | {"dmi": dmi, "dmidecode": dmidecode}))
    assert found.fields["model"] == "ROG STRIX X570-E GAMING"
    assert found.fields["serial_number"] == "BOARD-0001"
    # A number of the mainboard is not what tells the computer apart.
    assert not any(kind == "serial" for kind, _ in found.identifiers)
    # The model of a maker with an empty number does not borrow one.
    dmi = dmi.replace("System Product Name", "ESC4000")
    assert read(start(SERVER | {"dmi": dmi, "dmidecode": dmidecode})).fields["serial_number"] == ""


def test_without_the_rights_for_it_the_rest_is_still_read(start):
    fake = start(SERVER)
    fake.root = False
    found = read(fake)
    assert found.fields["serial_number"] == "" and "serial_number" in found.keep_fields
    assert "memory" in found.keep_parts and parts(found, "memory") == []
    assert found.sizes and not found.exact_sizes
    assert found.fields["memory"] == "62.6 GiB" and len(parts(found, "disk")) == 3
    checked, _ = ssh.check(ssh.connect(fake.settings, fake.login))
    wrong = [what for what, _, problem in checked if problem]
    assert "Serial numbers and memory modules" in wrong and "Health of disks" in wrong
    assert "SSH, firewall and sudo settings" in wrong


def test_a_virtual_machine_goes_by_the_id_its_host_gave_it(start):
    found = read(start(VM))
    assert found.kind == "vm" and found.fields["cpus"] == "2"
    assert ("uuid", "11111111-2222-4333-8444-555555555555") in found.identifiers
    assert ("mac", "00:16:3e:00:00:12") in found.identifiers
    assert "manufacturer" not in found.fields and parts(found, "cpu") == []
    assert parts(found, "disk") == [("xvda", "", "", "10 GiB")]
    packages = next(table.rows for table in found.tables if table.title == "Packages")
    assert packages == [("busybox", "1.37.0-r19"), ("py3-attrs", "25.3.0-r1")]


def test_an_xcp_ng_host_is_no_virtual_machine(start):
    found = read(start(XCP))
    assert found.kind == "device" and found.fields["device_type"] == "Server"
    # What Xen Orchestra calls it, and what the hardware does.
    assert ("uuid", "aaaaaaaa-2222-4333-8444-555555555555") in found.identifiers
    assert ("serial", "dell:7ABC123") in found.identifiers
    # The modules, not the few GiB that the host keeps for itself.
    assert found.fields["memory"] == "64 GiB"


def test_truenas_on_freebsd(start):
    found = read(start(TRUENAS, "FreeBSD"))
    assert found.kind == "device"
    assert found.fields["os"].startswith("TrueNAS-13.3") and found.fields["device_type"] == "NAS"
    assert (found.fields["ip_address"], found.fields["memory"]) == ("192.0.2.30", "31.9 GiB")
    assert found.fields["mac_address"] == "3c:ec:ef:00:02:01"
    assert ("serial", "supermicro:A1234567") in found.identifiers
    disk = ("HDD", "WDC WD40EFRX-68N32N0", "WD-WCC7K1234567", "3.6 TiB")
    assert parts(found, "disk") == [disk]


def test_a_synology(start):
    found = read(start(SYNOLOGY))
    assert (found.fields["manufacturer"], found.fields["model"]) == ("Synology", "DS1821+")
    assert (found.fields["os"], found.fields["device_type"]) == ("DSM 7.2.2", "NAS")
    assert ("serial", "synology:2150ABC123456") in found.identifiers


def test_a_container_does_not_pass_for_the_computer_it_runs_on(start):
    fake = start(SERVER | {"inside": "lxc\ncontainer\n", "nics": "eth0|no|bc:24:11:00:00:01|up|\n"})
    found = read(fake)
    assert found.kind == "vm" and parts(found, "disk") == []
    assert found.identifiers == {("mac", "bc:24:11:00:00:01")}


def test_a_small_board(start):
    board = "Raspberry Pi 5 Model B Rev 1.0\n10000000abcdef01"
    card = 'NAME="mmcblk0" TYPE="disk" SIZE="31914983424" MODEL="" SERIAL="" ROTA="0" TRAN=""\n'
    nics = "eth0|yes|3c:ec:ef:00:04:01|up|1000\n"
    found = read(start({"host": "pi\n", "board": board, "nics": nics, "disks": card}))
    assert parts(found, "disk") == [("mmcblk0", "", "", "29.7 GiB")]
    assert found.fields["manufacturer"] == "Raspberry Pi"
    assert found.fields["model"] == "Raspberry Pi 5 Model B Rev 1.0"
    assert found.fields["serial_number"] == "10000000abcdef01"


def test_a_disk_that_is_asleep_is_left_asleep(start):
    answers = SERVER | {"smart sda": '{"messages":[{"string":"Device is in STANDBY mode"}]}'}
    tables = {table.title: table.rows for table in read(start(answers)).tables}
    assert tables["Disks now"][0][4] == "asleep, so not asked"


def test_a_command_that_fails_keeps_what_was_known(start):
    listing_of = start(SERVER | {"disks": ("", 1)})
    listing = ssh.read(ssh.connect(listing_of.settings, listing_of.login))
    assert not listing.complete and listing.problems == ["Disks: the command failed."]
    assert "disk" in listing.objects[0].keep_parts


def test_a_card_goes_by_the_address_it_was_made_with(start):
    """A wifi card uses made-up addresses, and another one every few minutes."""
    seen = []
    for now in ("ca:95:27:00:00:01", "82:26:3b:00:00:02"):
        nics = f"eno1|yes|3c:ec:ef:00:01:01|up|1000\nwlp1s0|yes|{now}|up|\n"
        links = (
            "2: eno1: <UP> mtu 1500 state UP \\    link/ether 3c:ec:ef:00:01:01 brd ff\n"
            f"3: wlp1s0: <UP> mtu 1500 state UP \\    link/ether {now} brd ff:ff:ff:ff:ff:ff "
            "permaddr 3c:ec:ef:00:01:09 promiscuity 0 \\    altname wlx3cecef000109\n"
        )
        seen.append(read(start(SERVER | {"nics": nics, "links": links})))
        assert dict(seen[-1].facts)["MAC address in use now"] == f"{now} on wlp1s0"
    first, second = seen
    assert first.fields == second.fields and first.parts == second.parts
    assert first.fields["mac_address"] == "3c:ec:ef:00:01:01, 3c:ec:ef:00:01:09"
    assert ("wlp1s0", "", "", "3c:ec:ef:00:01:09") in parts(first, "port")
    assert ("mac", "3c:ec:ef:00:01:09") in first.identifiers


def test_a_card_that_uses_its_own_address_says_nothing_of_another(start):
    assert dict(read(start(SERVER)).facts)["MAC address in use now"] == ""


# ---- accounts ----


def test_the_accounts_and_who_of_them_is_an_administrator(start):
    fake = start(SERVER)
    assert parts(read(fake), "account") == [
        ("root", "Administrator", "", "ID 0, shell /bin/bash"),
        ("daemon", "System", "", "ID 1, shell /usr/sbin/nologin"),
        ("nobody", "System", "", "ID 65534, shell /usr/sbin/nologin, groups nogroup"),
        ("reader", "Normal", "", "ID 1000, shell /bin/sh, groups docker"),
        ("marieke", "Administrator", "", "ID 1001, shell /bin/bash, groups docker, sudo"),
    ]
    checked, _ = ssh.check(ssh.connect(fake.settings, fake.login))
    assert ("Local accounts", 5, "") in checked


def test_an_administrator_by_a_second_account_with_number_0_or_by_the_own_group(start):
    words = (
        "root:*:0:0:Charlie:/root:/bin/sh\ntoor:*:0:0::/root:\n"
        "# a remark\n+::::::\nshort:x:5\nanna:*:1001:10::/home/anna:/bin/sh\n"
        "sync:x:5:0:sync:/sbin:/bin/sync\n==\nroot:*:0:\nwheel:*:10:\n"
    )
    found = parts(read(start(TRUENAS | {"accounts": words}, "FreeBSD")), "account")
    assert found == [
        ("root", "Administrator", "", "ID 0, shell /bin/sh"),
        ("toor", "Administrator", "", "ID 0, groups root"),
        ("anna", "Administrator", "", "ID 1001, shell /bin/sh, groups wheel"),
        ("sync", "System", "", "ID 5, shell /bin/sync, groups root"),
    ]


@pytest.mark.parametrize("answer", [("", 1), "root:x:0:0::/root:/bin/sh\n", "a:x:1:1::/:\n==\n"])
def test_accounts_that_were_not_all_read_stay_as_they_were(start, answer):
    found = read(start(SERVER | {"accounts": answer}))
    assert parts(found, "account") == [] and "account" in found.keep_parts


# ---- its last start ----


def test_when_it_started(start):
    found = read(start(SERVER))
    assert found.started.isoformat() == "2025-12-17T19:33:20+00:00"
    assert found.boot_id == "5f0c1d2e-0000-4000-8000-000000000001"
    assert dict(found.facts)["Last started"] == "2025-12-17 20:33"
    assert found.noted == {"Kernel": "6.12.48+deb13-amd64"}
    # Without an ID of the start, only the moment counts.
    found = read(start(TRUENAS | {"boot": "\n1766000000\n2025-12-17 20:33\n"}, "FreeBSD"))
    assert found.started and found.boot_id == ""
    # A container knows only that of the computer it runs on.
    inside = read(start(SERVER | {"inside": "lxc\ncontainer\n"}))
    assert not (inside.started or inside.boot_id or inside.noted)


# ---- signing in ----


def test_a_key_with_a_passphrase_and_a_password_both_work(start):
    fake = start(VM)
    locked = fake.user_key.export_private_key(passphrase="open sesame").decode()
    assert read(fake, username="reader", private_key=locked, passphrase="open sesame")
    assert read(fake, username="reader", password=PASSWORD)
    for wrong in ({}, {"passphrase": "shut"}):
        with pytest.raises(CollectorError, match="passphrase is missing or wrong"):
            ssh.connect(fake.settings, {"username": "reader", "private_key": locked} | wrong)


def test_a_wrong_login_is_told_apart(start):
    fake = start(VM)
    with pytest.raises(CollectorError, match="does not accept the login of reader"):
        read(fake, username="reader", password="wrong")


def test_nothing_is_sent_to_a_computer_nobody_vouched_for(start):
    fake = start(VM)
    unknown = {key: value for key, value in fake.settings.items() if key != "host_key"}
    with pytest.raises(NotTrusted, match="not known yet"):
        ssh.read(ssh.connect(unknown, fake.login))
    known = fake.settings
    shown = ssh.fetch_key("127.0.0.1", fake.port)
    assert shown.line == known["host_key"] and shown.fingerprint.startswith("SHA256:")
    fake.install_again()
    with pytest.raises(NotTrusted, match="another host key"):
        ssh.read(ssh.connect(known, fake.login))
    assert fake.asked == []


def test_nobody_there(start):
    fake = start(VM)
    settings, login = fake.settings, fake.login
    fake.close()
    with pytest.raises(CollectorError, match="cannot be reached"):
        ssh.read(ssh.connect(settings, login))
    with pytest.raises(CollectorError, match="No host key"):
        ssh.fetch_key("127.0.0.1", settings["port"])


def test_another_system_is_refused(start):
    fake = start({}, "Linux")
    fake.system = "Darwin"
    with pytest.raises(CollectorError, match="runs Darwin"):
        ssh.read(ssh.connect(fake.settings, fake.login))


def test_a_command_that_hangs_or_floods_is_cut_off(start, monkeypatch):
    monkeypatch.setattr(ssh, "_COMMAND", 0.3)
    monkeypatch.setattr(ssh, "_LARGEST", 100_000)

    async def hang(process):
        await asyncio.sleep(5)
        return ""

    found = read(start(VM | {"packages": hang, "cpu": "x" * 500_000}))
    assert found.fields["name"] == "mail" and found.fields["cpus"] == "0"


# ---- the rule for sudo ----


def test_the_guide_allows_exactly_what_is_run():
    guide = (Path(__file__).parents[1] / "docs" / "ssh.md").read_text()
    rule = re.search(r"Cmnd_Alias INFRALEDGER = (.*?)\n\S", guide, re.DOTALL)[1]
    lines = re.sub(r"\s*\\\n\s*", " ", rule).split(",")
    allowed = [line.strip().replace("\\=", "=") for line in lines]
    # A folder in it opens all that is below, and the private keys are in this one.
    assert allowed.pop() == f"/usr/bin/{security.COMMAND}"
    assert "/etc/ssh" not in security.COMMAND.split()
    # sudo would read these as a pattern, or as the end of the command.
    assert not re.search(r"[*?\[\]\\,:=!]", security.COMMAND)
    assert allowed[0] == f'/usr/sbin/{ssh._DMIDECODE.line} ""'
    start = "/usr/sbin/" + ssh._SMART.format("")
    assert len(allowed) > 3 and all(line.startswith(start) for line in allowed[1:])
    names = [line.removeprefix(start) for line in allowed[1:]]
    # sudo's * would also match a space and more words after it.
    assert not any("*" in name for name in names)
    for disk in ("sda", "sdaa", "nvme0", "nvme10"):
        assert any(re.fullmatch(name, disk) for name in names), disk
