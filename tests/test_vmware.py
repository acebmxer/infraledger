"""Reading VMware: a vCenter Server or a single ESXi host."""

from __future__ import annotations

import re
from http.server import BaseHTTPRequestHandler
from xml.sax.saxutils import unescape

import pytest
from sqlalchemy import select

from app.collectors import tls, vmware
from app.collectors.base import CollectorError, Listing, Observed, Refused
from app.models import Asset
from tests.fake_web import FakeWeb
from tests.test_devices import add_login, work  # noqa: F401

LOGIN = {"username": "reader@vsphere.local", "password": "Kiezel<&>1"}
HOST_ID = "4c4c4544-0041-1010-8042-b7c04f313233"
VM_ID = "0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0"


def _thing(kind: str, ident: str, **values: str) -> str:
    """``values``: a name with __ for each dot in it."""
    rows = "".join(
        f"<propSet><name>{name.replace('__', '.')}</name><val>{value}</val></propSet>"
        for name, value in values.items()
    )
    return f'<objects><obj type="{kind}">{ident}</obj>{rows}</objects>'


HOST = {
    "name": "esx01.example.com",
    "parent": "domain-c7",
    "datastore": "<R>datastore-1</R><R>datastore-2</R>",
    "network": "<R>network-1</R><R>dvportgroup-1</R>",
    "config__network__pnic": "<PhysicalNic><device>vmnic0</device><mac>3c:ec:ef:00:03:01</mac>"
    "<linkSpeed><speedMb>10000</speedMb></linkSpeed></PhysicalNic>"
    "<PhysicalNic><device>vmnic1</device><mac>3c:ec:ef:00:03:02</mac></PhysicalNic>",
    "config__network__portgroup": "<P><spec><name>VM Network</name><vlanId>20</vlanId></spec></P>",
    "config__network__vnic": "<V><portgroup>VM Network</portgroup><spec><ip><ipAddress>192.0.2.41"
    "</ipAddress><subnetMask>255.255.255.0</subnetMask></ip></spec></V>",
    "config__product": "<name>VMware ESXi</name><version>8.0.3</version><build>24022510</build>",
    "config__storageDevice__scsiLun": "<L><canonicalName>naa.1</canonicalName><deviceType>disk"
    "</deviceType><vendor>ATA</vendor><model>MZ7LH960</model><serialNumber>S45NNA0M000001"
    "</serialNumber><capacity><blockSize>512</blockSize><block>1875385008</block></capacity>"
    "<localDisk>true</localDisk><ssd>true</ssd></L>"
    "<L><canonicalName>naa.2</canonicalName><deviceType>disk</deviceType><model>LUN</model>"
    "<localDisk>false</localDisk></L><L><deviceType>cdrom</deviceType></L>",
    "hardware__biosInfo": "<biosVersion>2.21.2</biosVersion>",
    "hardware__cpuInfo": "<numCpuThreads>24</numCpuThreads>",
    "hardware__cpuPkg": "<C><description>Intel(R) Xeon(R) Gold 6126</description></C>",
    "hardware__memorySize": "68719476736",
    # 0x0C04, and one above 0x7FFF as a number with a sign.
    "hardware__pciDevice": "<D><id>0000:3b:00.0</id><classId>3076</classId><vendorName>QLogic"
    "</vendorName><deviceName>ISP2722</deviceName></D><D><id>1</id><classId>-32768</classId>"
    "<deviceName>Bridge</deviceName></D>",
    "hardware__systemInfo": "<vendor>Dell Inc.</vendor><model>PowerEdge R640</model>"
    f"<uuid>{HOST_ID}"
    "</uuid><otherIdentifyingInfo><identifierValue>7ABC123</identifierValue><identifierType><key>"
    "ServiceTag</key></identifierType></otherIdentifyingInfo>",
    "runtime__bootTime": "2026-12-01T10:00:00Z",
    "runtime__connectionState": "connected",
    "runtime__inMaintenanceMode": "false",
    "runtime__powerState": "poweredOn",
}
VM = {
    "name": "web01",
    "datastore": "<R>datastore-1</R>",
    "network": "<R>network-1</R>",
    "config__annotation": "The web shop",
    "config__firmware": "efi",
    "config__guestFullName": "Debian GNU/Linux 12 (64-bit)",
    "config__hardware": "<numCPU>4</numCPU><memoryMB>8192</memoryMB>"
    "<device><key>4000</key><deviceInfo><label>Network adapter 1</label></deviceInfo><backing>"
    "<network>network-1</network></backing><macAddress>00:50:56:00:00:01</macAddress></device>"
    "<device><key>2000</key><deviceInfo><label>Hard disk 1</label></deviceInfo><backing>"
    "<fileName>[fast] web01/web01.vmdk</fileName></backing><capacityInKB>33554432</capacityInKB>"
    "</device><device><key>200</key><deviceInfo><label>IDE 0</label></deviceInfo></device>",
    "config__template": "false",
    "config__uuid": VM_ID,
    "guest__guestFullName": "Debian GNU/Linux 13 (64-bit)",
    "guest__hostName": "web01.example.com",
    "guest__net": "<G><network>VM Network</network><ipAddress>192.0.2.80</ipAddress>"
    "<ipAddress>fe80::1</ipAddress><deviceConfigId>4000</deviceConfigId></G>"
    "<G><ipAddress>172.17.0.1</ipAddress><deviceConfigId>-1</deviceConfigId></G>",
    "guest__toolsRunningStatus": "guestToolsRunning",
    "runtime__host": "host-1",
    "runtime__powerState": "poweredOn",
    "snapshot": "<currentSnapshot>snapshot-3</currentSnapshot><rootSnapshotList>"
    "<snapshot>snapshot-1</snapshot><name>before-upgrade</name><description>Works well"
    "</description><createTime>2025-12-05T10:00:00Z</createTime><childSnapshotList>"
    "<snapshot>snapshot-2</snapshot><name>later</name><description/>"
    "<createTime>2025-12-06T12:00:00+02:00</createTime></childSnapshotList></rootSnapshotList>"
    "<rootSnapshotList><snapshot>snapshot-3</snapshot><name>VEEAM BACKUP TEMPORARY SNAPSHOT"
    "</name><description>Please do not delete</description>"
    "<createTime>2025-12-07T10:00:00Z</createTime></rootSnapshotList>",
}
THINGS = [
    _thing("HostSystem", "host-1", **HOST),
    # It does not answer, so vCenter only has its name.
    _thing("HostSystem", "host-2", name="esx02", runtime__connectionState="notResponding"),
    _thing("VirtualMachine", "vm-1", **VM),
    _thing("VirtualMachine", "vm-2", **VM | {"name": "base", "config__template": "true"}),
    _thing(
        "Datastore",
        "datastore-1",
        name="fast",
        summary="<capacity>1099511627776</capacity><freeSpace>549755813888</freeSpace>"
        "<multipleHostAccess>false</multipleHostAccess><type>VMFS</type>",
    ),
    _thing(
        "Datastore",
        "datastore-2",
        name="backup",
        info="<nas><remoteHost>192.0.2.5</remoteHost><remotePath>/tank</remotePath></nas>",
        summary="<capacity>1099511627776</capacity><type>NFS</type>",
    ),
    _thing("Network", "network-1", name="VM Network"),
    _thing(
        "DistributedVirtualPortgroup",
        "dvportgroup-1",
        name="Guests",
        config="<defaultPortConfig><vlan><vlanId>40</vlanId></vlan></defaultPortConfig>",
    ),
    _thing(
        "DistributedVirtualPortgroup",
        "dvportgroup-2",
        name="Uplinks",
        config="<uplink>true</uplink>",
    ),
    _thing("ClusterComputeResource", "domain-c7", name="Cluster A"),
]


class FakeVmware(FakeWeb):
    def __init__(self, tls_dir=None) -> None:
        super().__init__(tls_dir)
        self.things, self.page = list(THINGS), 3
        self.calls: list[str] = []
        self.actions: list[str] = []
        self.fault = ""

    def _post(self, handler: BaseHTTPRequestHandler) -> None:
        body = handler.rfile.read(int(handler.headers["Content-Length"])).decode()
        name = re.search(r"<s:Body><(\w+)", body)[1]
        self.asked.append(("POST", handler.path))
        self.calls.append(name)
        self.actions.append(handler.headers["SOAPAction"])
        if name == "RetrieveServiceContent":
            return self._answer(
                handler,
                name,
                "<rootFolder>group-d1</rootFolder><propertyCollector>pc</propertyCollector>"
                "<viewManager>views</viewManager><about><fullName>VMware vCenter Server 8.0.3"
                "</fullName><apiType>VirtualCenter</apiType><apiVersion>8.0.3.0</apiVersion>"
                "</about><sessionManager>sessions</sessionManager>",
            )
        if name == "Login":
            given = [
                unescape(re.search(rf"<{key}>([^<]*)<", body)[1])
                for key in ("userName", "password")
            ]
            if self.fault or given != list(LOGIN.values()):
                kind = self.fault or "InvalidLogin"
                fault = f"<s:Fault><detail><{kind}Fault/></detail></s:Fault>"
                return self._send(handler, 500, _envelope(fault))
            return self._answer(handler, name, "<key>1</key>")
        if name == "Logout":
            return self._answer(handler, name, "")
        if name == "CreateContainerView":
            return self._answer(handler, name, "view-1")
        start = int((re.search(r"<token>(\d+)<", body) or [0, 0])[1])
        after = start + self.page
        token = f"<token>{after}</token>" if after < len(self.things) else ""
        self._answer(handler, name, token + "".join(self.things[start:after]))

    def _answer(self, handler: BaseHTTPRequestHandler, name: str, inside: str) -> None:
        answer = (
            f'<{name}Response xmlns="urn:vim25"><returnval>{inside}</returnval></{name}Response>'
        )
        self._send(handler, 200, _envelope(answer))


def _envelope(inside: str) -> str:
    return f'<s:Envelope xmlns:s="s"><s:Body>{inside}</s:Body></s:Envelope>'


@pytest.fixture
def fake():
    one = FakeVmware()
    yield one
    one.close()


def read(fake: FakeVmware, **login: str) -> Listing:
    with vmware.connect({"url": fake.url}, LOGIN | login) as client:
        return vmware.read(client)


def by_id(listing: Listing) -> dict[str, Observed]:
    return {one.external_id: one for one in listing.objects}


def filled(one: Observed) -> dict[str, str]:
    return {key: value for key, value in one.fields.items() if value}


def test_a_host(fake):
    listing = read(fake)
    assert listing.complete and listing.problems == []
    assert listing.status == {"product": "VMware vCenter Server 8.0.3", "offline": "esx02"}
    one = by_id(listing)["host-1"]
    assert one.kind == "device" and filled(one) == {
        "name": "esx01.example.com",
        "device_type": "Server",
        "manufacturer": "Dell Inc.",
        "model": "PowerEdge R640",
        "serial_number": "7ABC123",
        "firmware": "2.21.2",
        "os": "VMware ESXi 8.0.3",
        "memory": "64 GiB",
        "ip_address": "192.0.2.41",
        "mac_address": "3c:ec:ef:00:03:01, 3c:ec:ef:00:03:02",
    }
    assert ("smbios", HOST_ID) in one.identifiers
    # The disk on a storage array is no part of it.
    assert [(part.kind, part.name, part.model, part.serial_number) for part in one.parts] == [
        ("cpu", "1", "Intel(R) Xeon(R) Gold 6126", ""),
        ("port", "vmnic0", "", ""),
        ("port", "vmnic1", "", ""),
        ("disk", "SSD", "MZ7LH960", "S45NNA0M000001"),
        ("other", "QLogic ISP2722", "", ""),
    ]
    assert dict(one.facts)["Cluster"] == "Cluster A"
    assert one.tables[0].rows[0] == ("vmnic0", "Up", "10 Gb/s", "3c:ec:ef:00:03:01")
    assert ("connected_to", "datastore-2") in one.links


def test_a_virtual_machine(fake):
    one = by_id(read(fake))["vm-1"]
    assert filled(one) == {
        "name": "web01",
        "os": "Debian GNU/Linux 13 (64-bit)",
        "cpus": "4",
        "memory": "8 GiB",
        "disk": "32 GiB",
        "ip_address": "192.0.2.80",
        "mac_address": "00:50:56:00:00:01",
        "uuid": VM_ID,
        "description": "The web shop",
    }
    assert [(part.name, part.details) for part in one.parts] == [
        ("Network adapter 1", "00:50:56:00:00:01 on VM Network"),
        ("Hard disk 1", "32 GiB on fast"),
        ("before-upgrade", "Works well"),
        ("later", ""),
    ]
    assert one.links == {
        ("runs_on", "host-1"),
        ("connected_to", "network-1"),
        ("stored_on", "datastore-1"),
    }
    facts = dict(one.facts)
    assert (facts["Power"], facts["Boot"], facts["VMware Tools"]) == ("Running", "UEFI", "Running")


def test_one_that_is_off_keeps_what_its_tools_told(fake):
    off = {key: value for key, value in VM.items() if not key.startswith("guest__")}
    fake.things[2] = _thing("VirtualMachine", "vm-1", **off | {"runtime__powerState": "poweredOff"})
    one = by_id(read(fake))["vm-1"]
    assert {"os", "ip_address"} <= one.keep_fields


def test_storage_and_networks(fake):
    listing = read(fake)
    found = by_id(listing)
    assert filled(found["datastore-2"]) == {
        "name": "backup",
        "storage_type": "NFS",
        "capacity": "1 TiB",
        "address": "192.0.2.5:/tank",
    }
    assert dict(found["datastore-1"].facts)["Free"] == "512 GiB"
    assert filled(found["network-1"]) == {
        "name": "VM Network",
        "vlan": "20",
        "subnet": "192.0.2.0/24",
    }
    assert filled(found["dvportgroup-1"]) == {"name": "Guests", "vlan": "40"}
    # Uplinks and a host that does not answer are there, but not recorded.
    assert listing.also_present == {"dvportgroup-2", "host-2"}


def test_snapshots_templates_and_power(fake):
    listing = read(fake)
    found = by_id(listing)
    web, base = found["vm-1"], found["template:vm-2"]
    assert [(p.key, p.name, p.model, p.details) for p in web.parts if p.kind == "snapshot"] == [
        ("snapshot:snapshot-1", "before-upgrade", "2025-12-05 10:00 UTC", "Works well"),
        ("snapshot:snapshot-2", "later", "2025-12-06 10:00 UTC", ""),
    ]
    assert web.listed_parts == {"snapshot"} and web.noted == {"Power": "Running"}
    assert found["host-1"].noted == {"Power": "Running"}
    assert (base.kind, base.name) == ("template", "base") and listing.told == {"template"}
    assert dict(base.facts) == {"Description": "The web shop", "Where": "esx01.example.com"}
    # One that was switched off from vCenter does not answer. Of one that is only out of reach,
    # nothing is known.
    assert listing.noted == {"host-2": {}}
    for state, words in (("poweredOff", "Off"), ("standBy", "Standby"), ("unknown", None)):
        about = {"runtime__connectionState": "notResponding", "runtime__powerState": state}
        fake.things[1] = _thing("HostSystem", "host-2", name="esx02", **about)
        assert read(fake).noted["host-2"].get("Power") == words


def test_an_odd_object_does_not_stop_the_rest(fake, monkeypatch):
    monkeypatch.setattr(vmware._Reader, "storage", lambda self, one: {}["x"])
    listing = read(fake)
    assert "fast could not be read." in listing.problems
    assert "datastore-1" in listing.also_present and "vm-1" in by_id(listing)


def test_it_changes_nothing_and_signs_out(fake):
    read(fake)
    assert fake.calls == [
        "RetrieveServiceContent",
        "Login",
        "CreateContainerView",
        "RetrievePropertiesEx",
        *["ContinueRetrievePropertiesEx"] * 3,
        "Logout",
    ]
    # What it knows is asked for in the edition that the server says it has.
    assert fake.actions[0] == '"urn:vim25"' and fake.actions[-1] == '"urn:vim25/8.0.3.0"'


def test_logins(fake):
    with pytest.raises(Refused, match="username or password"):
        read(fake, password="wrong")
    assert fake.calls == ["RetrieveServiceContent", "Login"]
    fake.fault = "NoPermission"
    with pytest.raises(CollectorError, match="no rights there"):
        read(fake)
    fake.fault, fake.things = "", fake.things[4:]
    with pytest.raises(CollectorError, match="Read-only at the very top"):
        read(fake)


def test_something_else_answers(fake, monkeypatch):
    monkeypatch.setattr(fake, "_post", lambda handler: fake._send(handler, 200, "<html>"))
    with pytest.raises(CollectorError, match="does not answer as VMware does"):
        read(fake)


def test_from_the_form_to_what_is_recorded(admin, db, work, tmp_path):  # noqa: F811
    fake = FakeVmware(tmp_path / "vcenter")
    try:
        login = add_login(admin, db, "password", **LOGIN)
        assert "docs/vmware.md" in admin.get("/sources/new?kind=vmware").text
        given = {"kind": "vmware", "name": "vCenter", "credential_id": login, "url": fake.url}
        given |= {"interval_minutes": "60", "retire_devices_after_days": ""}
        assert admin.submit("/sources/new", **given).status_code == 303
        assert "Unknown certificate" in admin.get("/sources/1/test").text and not fake.asked
        shown = tls.fetch(fake.url).fingerprint
        assert admin.submit("/sources/1/trust", fingerprint=shown).status_code == 303
        assert "Virtual machines" in admin.get("/sources/1/test").text
        admin.submit("/sources/1/sync")
        work()
        names = set(db.scalars(select(Asset.name)))
        assert names == {"esx01.example.com", "web01", "fast", "backup", "VM Network", "Guests"}
        page = admin.get("/sources/1").text
        assert "Hosts that do not answer" in page and "esx02" in page
        assert LOGIN["password"] not in page
    finally:
        fake.close()
