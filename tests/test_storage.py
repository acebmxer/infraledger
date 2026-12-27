"""Pools of a device as storage, and which device a storage is on."""

from __future__ import annotations

import re

import pytest
from sqlalchemy import select

from app import assets as ledger
from app import storage
from app.collectors import device, ssh, zfs
from app.collectors.base import Observed
from app.models import Asset, Relationship
from tests.fake_ssh import SERVER

STATUS = """  pool: tank
 state: DEGRADED
  scan: scrub repaired 0B in 01:02:03 with 0 errors on Sun Dec 13 01:26:04 2026
config:

\tNAME              STATE     READ WRITE CKSUM
\ttank              DEGRADED     0     0     0
\t  raidz1-0        ONLINE       0     0     0
\t    /dev/sda1     ONLINE       0     0     0
\t    /dev/sdb1     ONLINE       0     0     0
\t    /dev/sdc1     ONLINE       0     0     0
\t  raidz1-1        DEGRADED     0     0     0
\t    /dev/sdd1     ONLINE       0     0     0
\t    replacing-1   DEGRADED     0     0     0
\t      1234567890  UNAVAIL      0     0     0  was /dev/sde1
\t      /dev/sdf1   ONLINE       0     0     0  (resilvering)
\tlogs
\t  /dev/nvme0n1p2  ONLINE       0     0     0
\tspares
\t  /dev/sdg1       AVAIL

errors: No known data errors

  pool: boot
 state: ONLINE
config:

\tNAME              STATE     READ WRITE CKSUM
\tboot              ONLINE       0     0     0
\t  /dev/nvme0n1p3  ONLINE       0     0     0

errors: No known data errors
"""
POOLS = (
    "tank\t111\t16000000000000\t4000000000000\tDEGRADED\n"
    "boot\t222\t500000000000\t400000000000\tONLINE\n==\n" + STATUS
)


def answers(**given) -> ssh._Answers:
    found = ssh._Answers("192.0.2.20", "Linux")
    for key, words in (SERVER | given).items():
        found.given[key] = words if isinstance(words, ssh._Answer) else ssh._Answer(str(words), 0)
    return found


class Said:
    def __init__(self, **given) -> None:
        self.fetch = lambda: answers(**given)


def stored(listing) -> list[Observed]:
    return [one for one in listing.objects if one.kind == "storage"]


def test_pools_over_ssh():
    tank, boot = stored(ssh.read(Said(pools=POOLS)))
    assert tank.fields == {"name": "tank", "storage_type": "ZFS pool", "capacity": "14.6 TiB"}
    assert tank.identifiers == {("uuid", "zfs-111")} and tank.links == {("part_of", "self")}
    facts = dict(tank.facts)
    assert facts["Layout"] == "2 × RAIDZ1 of 3 disks, Log: 1 disk, Spare: 1 disk"
    assert facts["State"] == "Degraded" and "parity" in facts["Capacity counts"]
    rows = tank.tables[0].rows
    assert rows[0] == ("sda", "S4EMNX0M1", "Data", "RAIDZ1", "Online")
    assert ("1234567890", "", "Data", "RAIDZ1", "Unavail") in rows
    assert ("nvme0n1", "S676NX0R2", "Log", "", "Online") in rows
    assert dict(boot.facts)["Layout"] == "1 disk"
    counts = {what: number for what, number, _ in ssh.check(Said(pools=POOLS))[0]}
    assert counts["Storage pools"] == 2


def test_without_zfs_and_when_it_fails():
    listing = ssh.read(Said(pools=""))
    assert listing.complete and stored(listing) == []
    assert "Storage pools" not in {what for what, _, _ in ssh.check(Said(pools=""))[0]}
    listing = ssh.read(Said(pools=ssh._Answer("", 1)))
    assert not listing.complete and listing.problems == ["Storage pools: the command failed."]
    # In a container they are those of the computer around it.
    assert stored(ssh.read(Said(pools=POOLS, inside="lxc\ncontainer"))) == []


@pytest.mark.parametrize(
    ("name", "disk"),
    [
        ("/dev/sda1", "sda"),
        ("/dev/sdab", "sdab"),
        ("/dev/nvme0n1p3", "nvme0n1"),
        ("/dev/nvme0n1", "nvme0n1"),
        ("/dev/ada0p2", "ada0"),
        ("/dev/gptid/x-1", "gptid/x-1"),
    ],
)
def test_the_disk_of_a_partition(name, disk):
    assert zfs.disk_name(name) == disk


def test_two_ways_tell_of_one_pool():
    def pool(state: str, groups: list) -> Observed:
        return zfs.pool("self", "tank", "1", 100, 0, state, groups, {})

    first, other = pool("ONLINE", []), pool("", [zfs.Group("data", "mirror", [("sda", "ONLINE")])])
    both = device._more(first, other)
    assert dict(both.facts)["State"] == "Online" and "Mirror" in dict(both.facts)["Layout"]
    assert len(both.tables) == 1


# ---- which device it is on ----


def nas(name: str = "nas", ip: str = "192.0.2.5, 198.51.100.5") -> Observed:
    fields = {"name": name, "ip_address": ip, "device_type": "NAS"}
    return Observed("self", "device", name, fields=fields)


def share(name: str, address: str, *hosts: str) -> Observed:
    fields = {"name": name, "address": address, "storage_type": "NFS"}
    links = {("connected_to", host) for host in hosts}
    return Observed(name, "storage", name, fields=fields, links=links)


def on(db) -> dict[str, str]:
    every = db.scalars(select(Asset).where(Asset.kind == "storage")).all()
    found = storage.devices_of(db, every)
    return {one.name: found[one.id].name for one in every if one.id in found}


def test_pools_and_shares_lead_to_their_device(db, make, say, viewer):
    pool = zfs.pool("self", "tank", "1", 10**13, 10**12, "ONLINE", [], {})
    source = make("the nas")
    say(source, nas(), pool)
    hosts = [
        Observed(one, "device", one, fields={"name": one, "ip_address": ip})
        for one, ip in (("h1", "192.0.2.11"), ("h2", "192.0.2.12"))
    ]
    xo = make("xo", "xo", url="https://xo.example.com")
    say(
        xo,
        *hosts,
        share("vms", "198.51.100.5:/mnt/tank/vms", "h1", "h2"),
        share("by name", "//NAS/files", "h1"),
        share("elsewhere", "203.0.113.9:/x", "h1"),
        share("local 1", "", "h1"),
        share("local 2", "", "h2"),
        share("both", "", "h1", "h2"),
    )
    assert on(db) == {
        "tank": "nas",
        "vms": "nas",
        "by name": "nas",
        "local 1": "h1",
        "local 2": "h2",
    }
    page = viewer.get("/assets?kind=storage").text
    assert "On device" in page and page.count(">nas</a>") == 3 and page.count(">h1</a>") == 1
    # Each source has a section of its own.
    pools, shares = page.split("<h2")[1:]
    assert ">the nas</a> (1)" in pools and ">tank</a>" in pools and ">vms</a>" not in pools
    assert ">xo</a> (6)" in shares and ">vms</a>" in shares and ">tank</a>" not in shares
    ids = dict(db.execute(select(Asset.name, Asset.id)).all())
    page = viewer.get(f"/assets/{ids['nas']}").text
    pools, shares = re.findall(r"Storage on it.*?</section>", page, re.DOTALL)
    assert ">the nas</a>" in pools and ">tank</a>" in pools and ">vms</a>" not in pools
    assert ">xo</a>" in shares and ">vms</a>" in shares and "local 1" not in shares
    assert ">nas</a>" in viewer.get(f"/assets/{ids['vms']}").text
    # The page of the source names only the device as what it is recorded as.
    page = viewer.get(f"/sources/{source.id}").text
    assert ">nas</a>" in page and ">tank</a>" not in page


def test_sections_of_storage(db, make, say, viewer, days_pass):
    def disk(name: str) -> Observed:
        fields = {"name": name, "storage_type": "NFS"}
        return Observed(name, "storage", name, fields=fields, identifiers={("uuid", name)})

    def sections() -> list[tuple[str, list[str]]]:
        every = db.scalars(ledger.listed("storage", "all", people=True))
        return [
            (source.name if source else "", [one.name for one in rows])
            for source, rows in ledger.by_source(db, every)
        ]

    assert "Nothing is recorded here yet." in viewer.get("/assets?kind=storage").text
    first = make("B one", "xo", url="https://b.example.com")
    second = make("a two", "xo", url="https://a.example.com")
    say(first, disk("both"), disk("mine"))
    say(second, disk("both"))
    db.add(Asset(kind="storage", name="typed in", shown={"name": "typed in"}, search_text=""))
    db.commit()
    assert sections() == [("a two", ["both"]), ("B one", ["both", "mine"]), ("", ["typed in"])]
    assert "Added by hand" in viewer.get("/assets?kind=storage").text
    # What one source lost is only under the other. What nobody has stays where it was.
    say(first)
    assert sections() == [("a two", ["both"]), ("B one", ["mine"]), ("", ["typed in"])]
    days_pass()
    say(first)
    assert sections() == [("a two", ["both"]), ("B one", ["mine"]), ("", ["typed in"])]


def test_networks_have_sections_too(make, say, viewer):
    def network(name: str) -> Observed:
        return Observed(name, "network", name, fields={"name": name, "vlan": "69"})

    say(make("xo", "xo", url="https://xo.example.com"), network("servers"), network("migration"))
    say(make("console", "unifi", url="https://unifi.example.com"), network("servers"))
    console, xo = viewer.get("/assets?kind=network").text.split("<h2")[1:]
    assert ">console</a> (1)" in console and ">servers</a>" in console
    assert ">xo</a> (2)" in xo and ">servers</a>" in xo and ">migration</a>" in xo
    assert "Reported by" not in viewer.get("/assets").text


def test_two_devices_with_one_address_say_nothing(db, make, say):
    say(make("a"), nas("a", "192.0.2.5"))
    say(make("b"), nas("b", "192.0.2.5"))
    xo = make("xo", "xo", url="https://xo.example.com")
    say(xo, share("vms", "192.0.2.5:/x"), share("odd", "/only/a/path"))
    assert on(db) == {}


@pytest.mark.parametrize(
    ("address", "server"),
    [
        ("192.0.2.5:/pool/vms", "192.0.2.5"),
        ("//nas/share", "nas"),
        ("192.0.2.5 iqn.2005-10.org.example:x", "192.0.2.5"),
        ("[2001:db8::5]:/x", "2001:db8::5"),
        ("NAS.example.com:/x", "nas.example.com"),
        ("", ""),
    ],
)
def test_the_server_in_an_address(address, server):
    assert storage._server(address) == server


def test_a_pool_that_is_gone_is_retired_and_the_link_stays_right(db, make, say, days_pass):
    pool = zfs.pool("self", "tank", "1", 10**13, 10**12, "ONLINE", [], {})
    source = make("the nas")
    say(source, nas(), pool)
    assert db.scalar(select(Relationship.kind)) == "part_of"
    say(source, nas(), complete=False)
    assert db.scalar(select(Asset.status).where(Asset.name == "tank")) == "active"
    say(source, nas())
    say(source, nas())
    assert db.scalar(select(Asset.status).where(Asset.name == "tank")) == "active"
    days_pass()
    say(source, nas())
    assert db.scalar(select(Asset.status).where(Asset.name == "tank")) == "retired"
