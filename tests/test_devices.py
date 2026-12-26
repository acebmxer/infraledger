"""The pages for devices and network discovery, from adding one to what is recorded."""

from __future__ import annotations

import datetime as dt
import re
from zoneinfo import ZoneInfo

import pytest
from sqlalchemy import func, select

from app import sources, sync
from app.collectors import discovery
from app.dependencies import change_words
from app.exports import collect, excel, pdf
from app.exports.collect import Choice
from app.models import Asset, AuditEvent, Change, Component, Credential, Source, SourceRecord
from tests.fake_snmp import COMMUNITY, FakeSnmp
from tests.fake_ssh import SERVER, XCP, FakeSsh


@pytest.fixture
def work(engine, settings, db):
    """Does what the worker would: every sync that is waiting."""

    def run() -> None:
        sync.queue_due(db)
        db.commit()
        for run_id in sync.claim(db):
            sync.run(engine, settings, run_id)
        db.expire_all()

    return run


@pytest.fixture
def computer():
    fake = FakeSsh(SERVER)
    yield fake
    fake.close()


@pytest.fixture
def switch():
    fake = FakeSnmp("switch-cisco")
    yield fake
    fake.close()


def add_login(admin, db, kind: str, **fields: str) -> str:
    assert admin.submit("/logins/new", kind=kind, name=f"a {kind}", **fields).status_code == 303
    return str(db.scalar(select(Credential.id).where(Credential.kind == kind)))


def test_a_computer_over_ssh(admin, db, work, computer):
    key = computer.login["private_key"]
    login = add_login(admin, db, "ssh_key", username="reader", private_key=key)
    page = admin.get("/sources/new?kind=device&name=db01&address=192.0.2.20").text
    assert 'value="192.0.2.20"' in page and "SSH key" in page and "docs/ssh.md" in page
    given = {"kind": "device", "name": "db01", "address": "127.0.0.1"}
    given |= {"ssh_credential_id": login, "ssh_port": str(computer.port)}
    given |= {"interval_minutes": "1440"}
    assert admin.submit("/sources/new", **given).headers["location"] == "/sources/1/test"

    # Nothing is read before an admin has looked at its key.
    work()
    assert computer.asked == []
    assert "not known yet" in admin.get("/sources/1").text
    page = admin.get("/sources/1/test").text
    assert "Unknown host key" in page and "Trust this host key" in page and "token" not in page
    shown = re.search(r'name="fingerprint" value="(SHA256:[^"]+)"', page)[1]
    refused = admin.submit("/sources/1/trust", way="ssh", fingerprint="SHA256:other")
    assert refused.status_code == 400 and "another host key" in refused.text
    assert admin.submit("/sources/1/trust", way="ssh", fingerprint=shown).status_code == 303
    page = admin.get("/sources/1/test").text
    assert "Everything can be read." in page and "token" not in page
    assert "Serial numbers and memory modules" in page

    admin.submit("/sources/1/sync")
    work()
    asset = db.scalar(select(Asset))
    page = admin.get(f"/assets/{asset.id}").text
    for words in ("PowerEdge R640", "7ABC123", "HMA84GR7CJR4N-XN", "FAILS its own check"):
        assert words in page
    page = admin.get("/sources/1").text
    assert "Trusted host key" in page and shown.replace("+", "&#43;") in page.replace("+", "&#43;")
    assert "Changes as they happen" not in page and "Pools" not in page and ">db01</a>" in page
    assert key.splitlines()[1] not in page

    # Installed again: reading stops until someone has looked.
    computer.install_again()
    page = admin.get("/sources/1/test").text
    assert "The host key has changed" in page
    admin.submit("/sources/1/sync")
    work()
    assert "another host key" in admin.get("/sources/1").text
    assert db.scalar(select(Asset)).status == "active"
    events = db.scalars(select(AuditEvent.event)).all()
    assert "source host key trusted" in events


@pytest.fixture
def read_again(admin, db, work, computer):
    """Reads the computer, with these accounts if they are given."""
    login = add_login(admin, db, "password", username="reader", password="S3cret-password")
    given = {"kind": "device", "name": "db01", "address": "127.0.0.1", "interval_minutes": "1440"}
    given |= {"ssh_credential_id": login, "ssh_port": str(computer.port)}
    admin.submit("/sources/new", **given)
    shown = re.search(r'name="fingerprint" value="([^"]+)"', admin.get("/sources/1/test").text)[1]
    admin.submit("/sources/1/trust", way="ssh", fingerprint=shown)

    def run(accounts: object = SERVER["accounts"]) -> Asset:
        computer.answers["accounts"] = accounts
        admin.submit("/sources/1/sync")
        work()
        return db.scalar(select(Asset).where(Asset.kind == "device"))

    return run


def told(db) -> list[str]:
    """The history of accounts, in words, the oldest first."""
    rows = db.scalars(select(Change).order_by(Change.id))
    return [change_words(row) for row in rows if row.subject.startswith("Local account")]


def test_what_changes_in_the_accounts_of_a_computer(db, read_again):
    accounts = SERVER["accounts"]
    read_again()
    assert told(db) == []
    read_again(accounts.replace("docker:x:990:marieke,reader", "docker:x:990:marieke"))
    without = "\n".join(line for line in accounts.splitlines() if not line.startswith("marieke"))
    without = without.replace("sudo:x:27:marieke", "sudo:x:27:reader").replace("marieke,", "")
    read_again(without)
    # Not all of it could be read: nobody seems to be gone.
    read_again(("", 1))
    read_again(without.replace("\n==", "\npiet:x:1002:1002::/home/piet:/bin/bash\n=="))
    gone = select(Component.removed_on).where(Component.name == "marieke")
    day = db.scalar(gone.where(Component.kind == "account"))
    shell = "ID 1000, shell /bin/sh"
    assert told(db) == [
        f"Local account reader: details: {shell}, groups docker → {shell}",
        "Local account reader: rights: Normal → Administrator",
        f"Local account reader: details: {shell} → {shell}, groups docker, sudo",
        f"Local account marieke removed on {day}",
        "Local account piet added (Normal, ID 1002, shell /bin/bash)",
    ]


def test_accounts_of_a_computer_that_was_recorded_before_they_were_read(db, read_again):
    read_again(("", 1))
    assert db.scalar(select(Component.id).where(Component.kind == "account")) is None
    read_again()
    # They were there already: only what changes from now on is news.
    assert told(db) == []
    assert db.scalar(select(func.count()).where(Component.kind == "account")) == 5
    read_again(SERVER["accounts"].replace("sudo:x:27:marieke", "sudo:x:27:"))
    assert "Local account marieke: rights: Administrator → Normal" in told(db)


def test_viewers_see_no_accounts_of_a_computer(admin, viewer, read_again):
    read_again()
    asset = read_again(SERVER["accounts"].replace("sudo:x:27:marieke", "sudo:x:27:"))
    pages = (f"/assets/{asset.id}", f"/assets/{asset.id}/history", "/changes", "/")
    for url in pages:
        assert "marieke" in admin.get(url).text, url
        answer = viewer.get(url)
        assert answer.status_code == 200 and "marieke" not in answer.text, url
    page = admin.get(pages[0]).text
    assert "Local accounts (5)" in page and "Only editors and admins" not in page
    # Not once more among the hardware.
    assert '<td class="long details">ID ' not in page
    assert "Only editors and admins see these" in viewer.get(pages[0]).text


def set_up(db) -> list[str]:
    """The history of how a computer is set up, in words, the oldest first."""
    kinds = ("Service ", "Disk at startup ", "Scheduled job ", "Network setting ")
    rows = db.scalars(select(Change).order_by(Change.id))
    return [change_words(row) for row in rows if row.subject.startswith(kinds)]


def test_what_changes_in_how_a_computer_is_set_up(viewer, db, read_again, computer):
    computer.answers["mounts"] = "# nothing yet\n"
    read_again()
    assert set_up(db) == []

    def change(key: str, old: str, new: str) -> None:
        assert old in computer.answers[key]
        computer.answers[key] = computer.answers[key].replace(old, new)

    change("services", "ssh.service enabled", "ssh.service disabled")
    change("services", "rsync.service disabled enabled\n", "")
    # The first one ever, in a list that was empty and not unread.
    change("mounts", "# nothing yet\n", "/dev/sdb1 /data ext4 defaults 0 2\n")
    change("cron", "30 2", "0 4")
    change("network", "nameserver 192.0.2.54\n", "")
    change("network", "via 192.0.2.1 ", "via 192.0.2.254 ")
    asset = read_again()
    day = db.scalar(select(Component.removed_on).where(Component.name == "rsync"))
    news = [
        "Disk at startup /data added (/dev/sdb1, ext4)",
        "Network setting Gateway: value: 192.0.2.1 → 192.0.2.254",
        "Network setting Name servers: value: 192.0.2.53, 192.0.2.54 → 192.0.2.53",
        "Scheduled job /etc/cron.d/backup: when: every day at 02:30 → every day at 04:00",
        f"Service rsync removed on {day}",
        "Service ssh: start: Automatic → Off",
    ]
    assert sorted(set_up(db)) == news
    # Unread is not gone.
    computer.answers |= {key: ("", 1) for key in ("services", "mounts", "cron", "network")}
    read_again()
    assert sorted(set_up(db)) == news
    page = viewer.get(f"/assets/{asset.id}").text
    for title in ("Services (6)", "Disks at startup (1)", "Scheduled jobs (6)"):
        assert title in page
    assert "Network settings (4)" in page and "Show all" not in page
    # Nobody runs a service on Linux as far as is read, so there is no empty column for it.
    assert "<th>Runs as</th>" not in page


def test_what_changes_in_the_security_settings(admin, viewer, db, read_again, computer):
    out, status = SERVER["security"]
    asset = read_again()

    def news() -> list[str]:
        rows = db.scalars(select(Change).order_by(Change.id))
        kinds = ("SSH setting ", "Firewall rule ", "Sudo rule ")
        return sorted(change_words(row) for row in rows if row.subject.startswith(kinds))

    assert news() == []
    out = out.replace("PermitRootLogin no", "PermitRootLogin yes")
    out = out.replace("marieke ALL=(root) NOPASSWD:", "marieke ALL=(root)")
    out = out.replace(
        "allow tcp 5432 0.0.0.0/0 any 192.0.2.0/24", "allow tcp 22 0.0.0.0/0 any ::/0"
    )
    computer.answers["security"] = (out, status)
    read_again()
    day = db.scalar(select(Component.removed_on).where(Component.name.contains("5432")))
    commands = "/usr/local/bin/dump, /usr/bin/rsync"
    told_all = [
        "Firewall rule allow tcp port 22 added (ufw in, /etc/ufw/user.rules)",
        f"Firewall rule allow tcp port 5432 from 192.0.2.0/24 removed on {day}",
        "SSH setting PermitRootLogin: value: no → yes",
        f"Sudo rule marieke: may: ALL=(root) NOPASSWD: {commands} → ALL=(root) {commands}",
    ]
    assert news() == told_all
    # Without the rights for it, the last ones that were read stay.
    computer.root = False
    read_again()
    assert news() == told_all
    # Who may sign in and do what is for editors; what the firewall lets in is not about people.
    for url in (f"/assets/{asset.id}", f"/assets/{asset.id}/history", "/changes"):
        assert "Sudo rule marieke" in admin.get(url).text, url
        page = viewer.get(url).text
        assert "marieke" not in page and "PermitRootLogin" not in page, url
        assert "Firewall rule allow tcp port 22 added" in page, url
    page = viewer.get(f"/assets/{asset.id}").text
    assert page.count("Only editors and admins see these.") == 3
    assert "Firewall rules (3)" in page and "Sudo rules (4)" not in page
    assert "Sudo rules (4)" in admin.get(f"/assets/{asset.id}").text


def test_software_and_restarts_in_the_history(admin, db, read_again, computer):
    def news() -> list[str]:
        wanted = ("software", "restarted", "changed")
        rows = db.scalars(select(Change).where(Change.action.in_(wanted)).order_by(Change.id))
        return [change_words(row) for row in rows]

    read_again()
    read_again()
    assert news() == []
    computer.answers["packages"] = "openssh-server 1:10.0p1-8\nhtop 3.4.1-5\n"
    computer.answers["boot"] = (
        "5f0c1d2e-0000-4000-8000-000000000002\n1766600000\n2025-12-24 19:13\n"
    )
    computer.answers["kernel"] = "6.12.57+deb13-amd64\n"
    asset = read_again()
    first = [
        "Restarted, running since 2025-12-24 18:13 UTC",
        "Kernel: 6.12.48+deb13-amd64 → 6.12.57+deb13-amd64",
        "Packages: openssh-server 1:10.0p1-7 → 1:10.0p1-8; htop 3.4.1-5 added; "
        "bash 5.2.37-2 removed",
    ]
    assert news() == first
    # What cannot be told for once is not gone, and is compared with later.
    computer.answers |= {key: ("", 1) for key in ("packages", "boot", "kernel")}
    read_again()
    assert news() == first and "Packages (2)" in admin.get(f"/assets/{asset.id}").text
    many = "".join(f"lib{n} 1.0\n" for n in range(600))
    computer.answers["packages"] = "openssh-server 1:10.0p1-8\n<b>x 1\n" + many
    read_again()
    assert news()[3:] == ["Packages: 601 added, 1 removed"]
    for url in (f"/assets/{asset.id}", "/changes"):
        page = admin.get(url).text
        assert "Packages: 601 added, 1 removed" in page and "Show which" in page
        assert "&lt;b&gt;x 1 added\n" in page and "and 102 more</div>" in page
        assert "<b>x" not in page


def test_a_long_list_of_services_is_folded(viewer, db, read_again, computer):
    computer.answers["services"] = "".join(f"s{n}.service enabled\n" for n in range(60))
    asset = read_again()
    assert "<summary>Show all 60</summary>" in viewer.get(f"/assets/{asset.id}").text


def test_an_export_has_how_a_computer_is_set_up(db, read_again, computer):
    computer.answers["services"] = "".join(f"s{n}.service enabled\n" for n in range(60))
    asset = read_again()

    def made(form, what: str, *paper: str, **more) -> str:
        choice = Choice(what=what, status="all", history=True, **more)
        found = collect.read(db, choice, made_by="x", zone=ZoneInfo("UTC"))
        return b"".join(form.pieces(found, *paper)).decode()

    # An Excel file has all of it, whatever is ticked.
    for what in (f"asset:{asset.id}", "all"):
        sheets = made(excel, what)
        assert "s59" in sheets and "marieke" in sheets and "Local accounts" in sheets, what
    # A report has it when everything was asked for, and every line of it.
    assert ">s59<" in made(pdf, f"asset:{asset.id}", "A4", rest=True)
    short = made(pdf, "all", "A4")
    assert ">s59<" not in short and "Scheduled jobs" not in short and asset.name in short


def test_moving_a_source_to_another_address_asks_for_trust_again(admin, db, computer):
    login = add_login(admin, db, "password", username="reader", password="S3cret-password")
    given = {"kind": "device", "name": "a", "interval_minutes": "1440"}
    given |= {"ssh_credential_id": login}
    admin.submit("/sources/new", address="192.0.2.1", **given)
    source = db.scalar(select(Source))
    (way,) = source.ways
    way.settings = way.settings | {"host_key": "a key"}
    db.commit()
    admin.submit("/sources/1/edit", **given | {"name": "b", "address": "192.0.2.1"})
    db.expire_all()
    assert source.name == "b" and source.ways[0].settings["host_key"] == "a key"
    assert 'value="192.0.2.1"' in admin.get("/sources/1/edit").text.replace("\n", "")
    admin.submit("/sources/1/edit", **given | {"address": "192.0.2.1", "ssh_port": "2222"})
    db.expire_all()
    assert source.ways[0].settings == {"port": 2222}
    assert 'value="2222"' in admin.get("/sources/1/edit").text
    source.ways[0].settings = source.ways[0].settings | {"host_key": "a key"}
    db.commit()
    admin.submit("/sources/1/edit", **given | {"address": "192.0.2.2", "ssh_port": "2222"})
    db.expire_all()
    assert source.ways[0].settings == {"port": 2222}


def test_a_switch_over_snmp(admin, db, work, switch):
    login = add_login(admin, db, "snmp_v2c", community=COMMUNITY)
    given = {"kind": "device", "name": "core", "interval_minutes": "240"}
    given |= {"snmp_credential_id": login, "snmp_port": str(switch.port)}
    admin.submit("/sources/new", address="127.0.0.1", **given)
    page = admin.get("/sources/1/test").text
    assert "Everything can be read." in page and "Neighbours" in page and COMMUNITY not in page
    # It has nothing to prove who it is with.
    assert admin.submit("/sources/1/trust", way="snmp", fingerprint="x").status_code == 404
    work()
    asset = db.scalar(select(Asset))
    page = admin.get(f"/assets/{asset.id}").text
    for words in ("N9K-C92160YC-X", "PowerSupply-1", "MAC addresses seen (6)", "VLANs (3)"):
        assert words in page
    assert not re.search(r"<style|<script| style=| on\w+=", page)
    # An address that belongs to something known leads there.
    seen = "3c:ec:ef:00:00:0a"
    admin.submit("/assets/new", kind="device", name="access switch", mac_address=seen)
    work()
    assert "access switch" not in page
    admin.submit("/sources/1/sync")
    work()
    # Typed by hand, it has no reading of its own to go by, so it stays a plain address.
    assert seen in admin.get(f"/assets/{asset.id}").text


def test_one_server_in_xen_orchestra_and_over_ssh(admin, db, work, source, xo, settings):
    """The host of the pretend pool, read by both, is one asset with the parts of both."""
    work()
    host = xo.one("hosts", "host-1")
    before = db.scalar(select(Asset).where(Asset.name == "host-1"))
    said = str(XCP["xen"]).replace("AAAAAAAA-2222-4333-8444-555555555555", host["id"])
    fake = FakeSsh(XCP | {"host": "host-1.example.com\n", "xen": said})
    try:
        login = add_login(admin, db, "ssh_key", **fake.login)
        given = {"kind": "device", "name": "host-1", "ssh_credential_id": login}
        given |= {"address": "127.0.0.1", "ssh_port": str(fake.port)}
        given |= {"interval_minutes": "1440"}
        admin.submit("/sources/new", **given)
        added = db.scalar(select(Source).where(Source.kind == "device"))
        added.ways[0].settings = added.ways[0].settings | {"host_key": fake.settings["host_key"]}
        db.commit()
        work()
        hosts = db.scalars(select(Asset).where(Asset.kind == "device", Asset.status != "joined"))
        assert before.id in [asset.id for asset in hosts]
        assert not db.scalar(
            select(Asset).where(Asset.name == "host-1.example.com", Asset.status != "joined")
        )
        page = admin.get(f"/assets/{before.id}").text
        assert "Reported by <a" in page and page.count("Reported by <a") == 2
        # From XO, the name; from SSH, what only the computer itself can tell.
        assert "(Lab XO)" in page and "HMA84GR7CJR4N-XN" in page
        assert "Joined with host-1.example.com, which is the same thing (Same ID)" in page
    finally:
        fake.close()


def test_looking_for_devices(admin, editor, viewer, db, work, monkeypatch):
    found = [
        discovery.Host("192.0.2.1", [22, 443], "gw.example.com", answered=True, ways={"cli"}),
        discovery.Host("192.0.2.9", answered=True),
        discovery.Host("192.0.2.30", [22], "<b>vault</b>", answered=True),
    ]

    async def look(self):
        return found, True

    monkeypatch.setattr(discovery.Client, "_look", look)
    given = {"kind": "discovery", "name": "home", "interval_minutes": "1440"}
    # It can get the server cut off, so the page says so before anything is searched.
    assert "decoy addresses" in admin.get("/sources/new?kind=discovery").text
    refused = admin.submit("/sources/new", ranges="10.0.0.0/8", **given)
    assert refused.status_code == 400 and "10.0.0.0/8</textarea>" in refused.text
    answer = admin.submit("/sources/new", ranges="192.0.2.0/24", **given)
    assert answer.headers["location"] == "/sources/1/test"
    page = admin.get("/sources/1/test").text
    assert "Addresses that answer" in page and "login" not in page.split("<main")[1]
    editor.submit("/assets/new", kind="device", name="router", ip_address="192.0.2.1")
    work()
    # It lists; it adds nothing.
    assert len(db.scalars(select(Asset)).all()) == 1
    page = admin.get("/sources/1").text
    new, known = page.split("already recorded")
    assert "192.0.2.9" in new and "Only ping" in new and "192.0.2.1<" not in new
    assert ">router</a>" in known and "<b>vault" not in page
    assert "/sources/new?kind=device&amp;name=192.0.2.9&amp;address=192.0.2.9" in new
    assert "/sources/new?" not in editor.get("/sources/1").text
    assert "/assets/new?kind=device" in editor.get("/sources/1").text
    assert "/assets/new?" not in viewer.get("/sources/1").text
    page = editor.get("/assets/new?kind=device&name=box&ip_address=192.0.2.9").text
    assert 'value="box"' in page and 'value="192.0.2.9"' in page
    # Nothing here counts as history, so it can be deleted.
    assert "192.0.2.0/24" in viewer.get("/sources").text
    assert admin.submit("/sources/1/delete").status_code == 303
    assert db.scalars(select(SourceRecord)).all() == []


@pytest.mark.parametrize(
    ("address", "host"),
    [
        ("192.0.2.10", "192.0.2.10"),
        (" Switch-1.Example.com ", "switch-1.example.com"),
        ("2001:db8::1", "2001:db8::1"),
        ("[2001:db8::1]", "2001:db8::1"),
    ],
)
def test_addresses(admin, db, address, host):
    login = add_login(admin, db, "snmp_v2c", community="c")
    given = {"kind": "device", "name": "s", "snmp_credential_id": login}
    given |= {"interval_minutes": "240"}
    assert admin.submit("/sources/new", address=address, **given).status_code == 303
    source = db.scalar(select(Source))
    assert source.settings["host"] == host and source.ways[0].settings == {"port": 161}
    # What is shown can be typed back in.
    again = admin.submit("/sources/1/edit", address=sources.address(source), **given)
    assert again.status_code == 303
    db.refresh(source)
    assert source.settings["host"] == host


@pytest.mark.parametrize(
    "changes",
    [
        {"address": address}
        for address in (
            "",
            "https://192.0.2.1",
            "192.0.2.1/24",
            "192.0.2.300",
            "a b",
            "-x",
            "h:0",
            "h:161",
            "h:x",
        )
    ]
    + [{"snmp_port": port} for port in ("0", "65536", "x", "-1", "123456")]
    + [{"snmp_credential_id": ""}, {"snmp_credential_id": "x"}],
)
def test_wrong_settings(admin, db, changes):
    login = add_login(admin, db, "snmp_v2c", community="c")
    given = {"kind": "device", "name": "s", "snmp_credential_id": login, "address": "192.0.2.1"}
    answer = admin.submit("/sources/new", **given | {"interval_minutes": "240"} | changes)
    assert answer.status_code == 400 and 'role="alert"' in answer.text
    assert db.scalar(select(Source)) is None


def test_every_way_takes_only_its_own_logins(admin, db):
    assert "First store what" in admin.get("/sources/new?kind=device").text
    login = add_login(admin, db, "token", token="t")
    for way in ("ssh", "snmp"):
        given = {"kind": "device", "name": "s", f"{way}_credential_id": login}
        given |= {"interval_minutes": "1440", "address": "192.0.2.1"}
        assert admin.submit("/sources/new", **given).status_code == 400
    assert "First store what" not in admin.get("/sources/new?kind=discovery").text


def test_a_device_that_is_off_is_no_alarm(admin, db, work, switch):
    login = add_login(admin, db, "snmp_v2c", community=COMMUNITY)
    given = {"kind": "device", "name": "core", "interval_minutes": "240"}
    given |= {"snmp_credential_id": login, "snmp_port": str(switch.port)}
    admin.submit("/sources/new", address="127.0.0.1", **given)
    work()
    switch.broken = {(1,)}
    switch.rows = {}
    admin.submit("/sources/1/sync")
    work()
    source = db.scalar(select(Source))
    assert [level for level, _ in sources.problems(db, source, dt.UTC)] == ["warn"]
    # Once it is retired, nobody needs to hear of it again.
    admin.submit("/assets/1/retire", removed_on="2026-12-01")
    asset = db.scalar(select(Asset))
    db.refresh(asset)
    if asset.status == "active":  # it was installed today
        day = asset.periods[0].installed_on.isoformat()
        admin.submit("/assets/1/retire", removed_on=day)
    assert sources.problems(db, source, dt.UTC) == []
