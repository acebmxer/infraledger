"""Reading Proxmox VE."""

from __future__ import annotations

import copy
import re
from http.server import BaseHTTPRequestHandler

import pytest
from sqlalchemy import select

from app.collectors import proxmox, tls
from app.collectors.base import CollectorError, Listing, Observed, Refused
from app.models import Asset
from tests.fake_web import FakeWeb
from tests.test_devices import add_login, work  # noqa: F401

TOKEN = "infraledger@pve!read=11111111-2222-3333-4444-555555555555"
UUID = "0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0"

ANSWERS: dict[str, object] = {
    "/version": {"version": "9.1.2"},
    "/cluster/resources": [
        {"type": "node", "node": "pve1", "status": "online", "maxmem": 68719476736},
        {"type": "node", "node": "pve2", "status": "offline"},
        {
            "type": "qemu",
            "vmid": 100,
            "node": "pve1",
            "name": "web01",
            "status": "running",
            "pool": "shop",
        },
        {"type": "qemu", "vmid": 101, "node": "pve2", "name": "db01", "status": "unknown"},
        {"type": "qemu", "vmid": 900, "node": "pve1", "name": "base", "template": 1},
        {"type": "lxc", "vmid": 200, "node": "pve1", "name": "dns", "status": "running"},
        *(
            {
                "type": "storage",
                "storage": "backup",
                "node": node,
                "shared": 1,
                "plugintype": "nfs",
                "maxdisk": 1099511627776,
                "content": "vztmpl,backup",
            }
            for node in ("pve1", "pve2")
        ),
        *(
            {
                "type": "storage",
                "storage": "local-zfs",
                "node": node,
                "shared": 0,
                "plugintype": "zfspool",
                "maxdisk": 549755813888,
                "content": "images,rootdir",
            }
            for node in ("pve1", "pve2")
        ),
    ],
    "/cluster/status": [
        {"type": "cluster", "name": "lab"},
        {"type": "node", "name": "pve1", "ip": "192.0.2.11"},
        {"type": "node", "name": "pve2", "ip": "192.0.2.12"},
    ],
    "/storage": [
        {"storage": "backup", "type": "nfs", "server": "192.0.2.5", "export": "/tank/backup"},
        {"storage": "local-zfs", "type": "zfspool", "pool": "rpool/data"},
    ],
    "/cluster/backup": [
        {
            "id": "backup-1",
            "schedule": "21:00",
            "storage": "backup",
            "mode": "snapshot",
            "vmid": "100,200",
            "enabled": 1,
        },
        {
            "id": "backup-2",
            "comment": "Everything, weekly",
            "schedule": "sat 03:00",
            "all": 1,
            "exclude": "200",
            "enabled": 0,
        },
    ],
    "/cluster/ha/resources": [{"sid": "vm:100", "state": "started"}],
    "/cluster/sdn/vnets": [{"vnet": "guests", "zone": "lan", "tag": 40, "alias": "Guests"}],
    "/cluster/sdn/zones": [{"zone": "lan", "type": "vlan"}],
    "/nodes/pve1/status": {
        "cpuinfo": {
            "model": "Intel(R) Xeon(R) Gold 6126 CPU @ 2.60GHz",
            "sockets": 2,
            "cpus": 48,
            "flags": "fpu vme",
        },
        "memory": {"total": 68383891456},
        "pveversion": "pve-manager/9.1.2/abcdef",
        "current-kernel": {"release": "6.17.2-1-pve"},
        "boot-info": {"mode": "efi", "secureboot": 1},
        "uptime": 86400,
    },
    "/nodes/pve1/network": [
        {"iface": "eno1", "type": "eth", "altnames": ["enp1s0", "enx3cecef000301"]},
        {
            "iface": "vmbr0",
            "type": "bridge",
            "cidr": "192.0.2.11/24",
            "address": "192.0.2.11",
            "gateway": "192.0.2.1",
            "comments": "Office\n",
        },
        {"iface": "docker0", "type": "bridge", "cidr": "172.17.0.1/16"},
    ],
    "/nodes/pve1/disks/list": [
        {
            "devpath": "/dev/nvme0n1",
            "model": "SAMSUNG_PM9A3",
            "serial": "S64FNE0R000001",
            "size": 960197124096,
            "type": "nvme",
            "health": "PASSED",
        },
        {"devpath": "/dev/sdz", "model": "Stick", "type": "usb", "serial": "X1"},
    ],
    "/nodes/pve1/hardware/pci": [
        {
            "id": "0000:3b:00.0",
            "class": "0x010700",
            "vendor_name": "Broadcom / LSI",
            "device_name": "SAS3008",
        },
        {"id": "0000:00:1f.0", "class": "0x060100", "device_name": "LPC Controller"},
    ],
    "/nodes/pve1/qemu/100/config": {
        "name": "web01",
        "cores": 2,
        "sockets": 2,
        "memory": "8192",
        "net0": "virtio=BC:24:11:00:00:01,bridge=vmbr0,tag=30,firewall=1",
        "net1": "virtio=BC:24:11:00:00:02,bridge=guests",
        "scsi0": "local-zfs:vm-100-disk-0,size=32G",
        "ide2": "backup:iso/debian.iso,media=cdrom,size=700M",
        "smbios1": f"uuid={UUID}",
        "agent": "1,fstrim_cloned_disks=1",
        "bios": "ovmf",
        "tpmstate0": "local-zfs:vm-100-disk-1,size=4M",
        "onboot": 1,
        "description": "The web shop",
        "tags": "shop;web",
        "meta": "creation-qemu=9.0.2,ctime=1770000000",
        "cipassword": "Pudding",
    },
    "/nodes/pve1/qemu/100/snapshot": [
        {"name": "before-upgrade", "snaptime": 1764928800, "description": "Works well\n"},
        {"name": "current", "parent": "before-upgrade", "description": "You are here!"},
    ],
    "/nodes/pve1/qemu/900/config": {"name": "base", "template": 1, "description": "Our own"},
    "/nodes/pve1/lxc/200/snapshot": [
        {"name": "vzdump", "snaptime": 1766350800, "description": "vzdump backup snapshot"},
        {"name": "current", "parent": "vzdump", "description": "You are here!"},
    ],
    "/nodes/pve1/qemu/100/agent/network-get-interfaces": {
        "result": [
            {"name": "lo", "ip-addresses": [{"ip-address": "127.0.0.1"}]},
            {
                "name": "ens18",
                "ip-addresses": [{"ip-address": "192.0.2.80"}, {"ip-address": "fe80::1"}],
            },
            {"name": "docker0", "ip-addresses": [{"ip-address": "172.17.0.1"}]},
        ]
    },
    "/nodes/pve1/qemu/100/agent/get-osinfo": {
        "result": {"pretty-name": "Debian GNU/Linux 13 (trixie)"}
    },
    "/nodes/pve1/lxc/200/config": {
        "hostname": "dns",
        "ostype": "alpine",
        "cores": 1,
        "memory": 512,
        "net0": "name=eth0,bridge=vmbr0,hwaddr=BC:24:11:00:00:03,ip=dhcp,type=veth",
        "rootfs": "local-zfs:subvol-200-disk-0,size=8G",
        "mp0": "local-zfs:subvol-200-disk-1,mp=/srv,size=1G",
        "unprivileged": 1,
    },
    "/nodes/pve1/lxc/200/interfaces": [
        {"name": "eth0", "ip-addresses": [{"ip-address": "192.0.2.53"}]}
    ],
}


class FakeProxmox(FakeWeb):
    def __init__(self, tls_dir=None) -> None:
        super().__init__(tls_dir)
        self.answers = copy.deepcopy(ANSWERS)

    def _get(self, handler: BaseHTTPRequestHandler) -> None:
        self.asked.append(("GET", handler.path))
        if handler.headers.get("Authorization") != f"PVEAPIToken={TOKEN}":
            return self._send(handler, 401, "")
        path = handler.path.removeprefix("/api2/json")
        answer = self.answers.get(path, 501)
        if isinstance(answer, int):
            return self._send(handler, answer, {"data": None})
        self._send(handler, 200, {"data": answer})


@pytest.fixture
def fake():
    one = FakeProxmox()
    yield one
    one.close()


def read(fake: FakeProxmox, token: str = TOKEN) -> Listing:
    with proxmox.connect({"url": fake.url}, {"token": token}) as client:
        return proxmox.read(client)


def by_id(listing: Listing) -> dict[str, Observed]:
    return {one.external_id: one for one in listing.objects}


def filled(one: Observed) -> dict[str, str]:
    return {key: value for key, value in one.fields.items() if value}


def test_a_node(fake):
    listing = read(fake)
    assert listing.complete and listing.problems == []
    assert listing.status == {"cluster": "lab", "version": "9.1.2", "offline": "pve2"}
    one = by_id(listing)["node:pve1"]
    assert one.kind == "device" and filled(one) == {
        "name": "pve1",
        "os": "Proxmox VE 9.1.2",
        "device_type": "Server",
        "memory": "63.7 GiB",
        "ip_address": "192.0.2.11",
        "mac_address": "3c:ec:ef:00:03:01",
    }
    assert one.identifiers == {("mac", "3c:ec:ef:00:03:01")}
    assert [(part.key, part.kind, part.name, part.model) for part in one.parts] == [
        ("cpu:1", "cpu", "1", "Intel(R) Xeon(R) Gold 6126 CPU @ 2.60GHz"),
        ("cpu:2", "cpu", "2", "Intel(R) Xeon(R) Gold 6126 CPU @ 2.60GHz"),
        ("port:eno1", "port", "eno1", ""),
        ("disk:S64FNE0R000001", "disk", "NVMe", "SAMSUNG PM9A3"),
        ("pci:0000:3b:00.0", "other", "Broadcom / LSI SAS3008", ""),
    ]
    assert one.links == {
        ("connected_to", "network:vmbr0:0"),
        ("connected_to", "storage:backup"),
        ("connected_to", "storage:pve1:local-zfs"),
    }
    assert dict(one.facts)["Boot"] == "UEFI, secure boot"


def test_guests(fake):
    found = by_id(read(fake))
    web = found["qemu:100"]
    assert filled(web) == {
        "name": "web01",
        "os": "Debian GNU/Linux 13 (trixie)",
        "cpus": "4",
        "memory": "8 GiB",
        "disk": "32 GiB",
        "ip_address": "192.0.2.80",
        "mac_address": "bc:24:11:00:00:01, bc:24:11:00:00:02",
        "uuid": UUID,
        "description": "The web shop",
        "tags": "shop, web",
    }
    assert ("uuid", UUID) in web.identifiers and str(web.installed) == "2026-02-02"
    assert web.links == {
        ("runs_on", "node:pve1"),
        ("connected_to", "network:vmbr0:30"),
        ("connected_to", "network:guests:0"),
        ("stored_on", "storage:pve1:local-zfs"),
    }
    facts = dict(web.facts)
    assert (facts["Power"], facts["High availability"]) == ("Running", "started")
    assert (facts["Boot"], facts["Virtual TPM"], facts["Pool"]) == ("UEFI", "Yes", "shop")
    assert "Pudding" not in str(web)

    dns = found["lxc:200"]
    assert (dns.kind, dns.fields["os"], dns.fields["ip_address"]) == (
        "vm",
        "Alpine Linux",
        "192.0.2.53",
    )
    assert [(part.name, part.model) for part in dns.parts] == [
        ("eth0", ""),
        ("mp0", "/srv"),
        ("rootfs", "/"),
    ]
    assert dict(dns.facts)["Privileged"] == "No"


def test_storage_networks_and_jobs(fake):
    found = by_id(read(fake))
    assert filled(found["storage:backup"]) == {
        "name": "backup",
        "storage_type": "NFS",
        "capacity": "1 TiB",
        "address": "192.0.2.5:/tank/backup",
    }
    assert found["storage:pve1:local-zfs"].fields["storage_type"] == "ZFS"
    assert filled(found["network:vmbr0:0"]) == {
        "name": "Office",
        "subnet": "192.0.2.0/24",
        "gateway": "192.0.2.1",
    }
    assert filled(found["network:vmbr0:30"]) == {"name": "vmbr0, VLAN 30", "vlan": "30"}
    assert filled(found["network:guests:0"]) == {"name": "Guests", "vlan": "40"}
    assert "network:docker0:0" not in found
    first, second = found["job:backup-1"], found["job:backup-2"]
    assert (first.name, dict(first.facts)["Virtual machines"]) == (
        "Backup to backup",
        "dns, web01",
    )
    assert dict(second.facts) == {
        "Mode": "",
        "Virtual machines": "All of them, without dns",
        "Schedule": "sat 03:00 (off)",
    }


def test_what_is_there_but_not_read(fake):
    """Everything on a node that is off is not missing."""
    listing = read(fake)
    assert listing.also_present == {
        "node:pve2",
        "qemu:101",
        "storage:pve2:local-zfs",
    }
    # Which networks only that node has is not known, so none counts as missing.
    assert listing.scopes == {""}
    assert by_id(listing)["network:vmbr0:0"].scope == "networks"
    rows = fake.answers["/cluster/resources"]
    fake.answers["/cluster/resources"] = [row for row in rows if row.get("node") != "pve2"]
    assert read(fake).scopes == {"", "networks"}
    fake.answers["/nodes/pve1/qemu/100/config"] = 500
    listing = read(fake)
    assert listing.scopes == {""} and "qemu:100" in listing.also_present
    assert listing.problems == ["web01: Proxmox answered with error 500."]


def test_a_guest_that_is_off_keeps_what_it_told(fake):
    fake.answers["/cluster/resources"][2]["status"] = "stopped"
    web = by_id(read(fake))["qemu:100"]
    assert web.keep_fields == {"os", "ip_address"}
    assert not [path for _, path in fake.asked if "/agent/" in path]


def test_a_token_that_may_not_ask_the_agent(fake):
    """The role for it has no such right before Proxmox VE 9. It is asked only once."""
    rows = fake.answers["/cluster/resources"]
    rows.append(rows[2] | {"vmid": 102, "name": "web02"})
    fake.answers["/nodes/pve1/qemu/102/config"] = {"agent": "1"}
    fake.answers["/nodes/pve1/qemu/102/snapshot"] = []
    fake.answers["/nodes/pve1/qemu/100/agent/network-get-interfaces"] = 403
    listing = read(fake)
    assert listing.problems == []
    assert len([path for _, path in fake.asked if "/agent/" in path]) == 1


def test_a_node_that_is_itself_a_guest(fake):
    fake.answers["/nodes/pve1/status"]["cpuinfo"]["flags"] = "fpu hypervisor"
    one = by_id(read(fake))["node:pve1"]
    assert (one.kind, one.fields["cpus"]) == ("vm", "48")
    assert "device_type" not in one.fields and "cpu" not in {part.kind for part in one.parts}


def test_snapshots_and_power(fake):
    listing = read(fake)
    found = by_id(listing)
    web, dns = found["qemu:100"], found["lxc:200"]
    made = [(p.name, p.model, p.details) for p in web.parts if p.kind == "snapshot"]
    assert made == [("before-upgrade", "2025-12-05 10:00 UTC", "Works well")]
    # Of the container there is only the one of a backup that runs.
    assert not [part for part in dns.parts if part.kind == "snapshot"]
    assert web.listed_parts == dns.listed_parts == {"snapshot"}
    assert web.noted == {"Power": "Running"}
    # A node only tells whether the others can reach it.
    assert found["node:pve1"].noted == {"Cluster status": "Online"}
    assert listing.noted == {"node:pve2": {"Cluster status": "Offline"}}

    fake.answers["/nodes/pve1/qemu/100/snapshot"] = 500
    listing = read(fake)
    web = by_id(listing)["qemu:100"]
    assert web.keep_parts == {"snapshot"} and not web.listed_parts
    assert listing.problems == ["Snapshots of web01: Proxmox answered with error 500."]


def test_templates(fake):
    listing = read(fake)
    base = by_id(listing)["template:qemu:900"]
    assert (base.kind, base.name) == ("template", "base")
    assert dict(base.facts) == {"Description": "Our own", "Where": "pve1, number 900"}
    assert listing.told == {"template", "backup_job"}
    # Its node is off, or it was made a template only now.
    row = fake.answers["/cluster/resources"][4]
    assert row.pop("template")
    assert "template:qemu:900" in by_id(read(fake))
    fake.answers["/cluster/backup"] = 403
    row |= {"template": 1, "node": "pve2"}
    listing = read(fake)
    assert "template:qemu:900" in listing.also_present and listing.told == {"template"}


def test_what_counts_as_another_backup_job(fake):
    def told():
        one = by_id(read(fake))["job:backup-1"]
        return one.noted | one.noted_by

    before, job = told(), fake.answers["/cluster/backup"][0]
    job["next-run"] = 1767225600
    assert told() == before
    job["mailto"] = "ops@example.com"
    after = told()
    assert {key for key in after if after[key] != before.get(key)} == {"Other settings"}
    assert "example" not in str(by_id(read(fake))["job:backup-1"])


def test_logins(fake):
    with pytest.raises(Refused, match="does not accept the token"):
        read(fake, TOKEN[:-1] + "6")
    assert len(fake.asked) == 1
    with pytest.raises(CollectorError, match="not whole"):
        read(fake, "11111111-2222-3333-4444-555555555555")
    assert len(fake.asked) == 1
    assert read(fake, f"PVEAPIToken={TOKEN}").objects
    fake.answers["/cluster/resources"] = []
    with pytest.raises(CollectorError, match="PVEAuditor"):
        read(fake)


def test_from_the_form_to_what_is_recorded(admin, db, work, tmp_path):  # noqa: F811
    fake = FakeProxmox(tmp_path / "pve")
    try:
        login = add_login(admin, db, "token", token=TOKEN)
        page = admin.get("/sources/new?kind=proxmox").text
        assert "docs/proxmox.md" in page and "https://192.0.2.1:8006" in page
        given = {"kind": "proxmox", "name": "Lab", "credential_id": login}
        given |= {"interval_minutes": "60", "retire_devices_after_days": ""}
        plain = admin.submit("/sources/new", **given, url="http://192.0.2.1:8006")
        assert plain.status_code == 400
        assert admin.submit("/sources/new", **given, url=fake.url).status_code == 303
        page = admin.get("/sources/1/test").text
        assert "Unknown certificate" in page and not fake.asked
        shown = re.search(r'name="fingerprint" value="([^"]+)"', page)[1]
        assert shown == tls.fetch(fake.url).fingerprint
        assert admin.submit("/sources/1/trust", fingerprint=shown).status_code == 303
        assert "Backup jobs" in admin.get("/sources/1/test").text
        for _ in range(3):
            admin.submit("/sources/1/sync")
            work()
        names = set(db.scalars(select(Asset.name).where(Asset.status == "active")))
        assert names == {
            "pve1",
            "web01",
            "dns",
            "backup",
            "local-zfs",
            "Office",
            "vmbr0, VLAN 30",
            "Guests",
        }
        page = admin.get("/sources/1").text
        assert "Nodes that are offline" in page and "Everything, weekly" in page

        # The bridge of a node that goes off is still there.
        for row in fake.answers["/cluster/resources"]:
            if row.get("node") == "pve1":
                row["status"] = "offline"
        for _ in range(3):
            admin.submit("/sources/1/sync")
            work()
        assert set(db.scalars(select(Asset.name).where(Asset.status == "active"))) == names
    finally:
        fake.close()
