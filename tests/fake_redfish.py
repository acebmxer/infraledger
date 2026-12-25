"""A pretend management board for tests, over real HTTPS, with made-up servers in it."""

from __future__ import annotations

import json
from http.server import BaseHTTPRequestHandler
from pathlib import Path
from urllib.parse import unquote, urlsplit

from app.collectors import tls
from tests.fake_api import LOGIN, basic
from tests.fake_web import FakeWeb

V1 = "/redfish/v1"
_SESSIONS = f"{V1}/SessionService/Sessions"


class FakeRedfish(FakeWeb):
    def __init__(self, folder: Path, pages: dict[str, dict], sessions: bool = True) -> None:
        super().__init__(folder)
        self.pages, self.sessions = {key: dict(value) for key, value in pages.items()}, sessions
        # Status codes in place of a page, and what a sign-in is answered with instead.
        self.errors: dict[str, int] = {}
        self.refusal: tuple[int, str] | None = None
        self.open: set[str] = set()
        self.signed_in = 0
        # Every (path, header) that came with a login or session.
        self.signed: list[tuple[str, str]] = []

    @property
    def settings(self) -> dict[str, object]:
        port = self.server.server_port
        return {"host": "127.0.0.1", "port": port, "certificate": tls.fetch(self.url).pem}

    def _get(self, handler: BaseHTTPRequestHandler) -> None:
        path, given = unquote(urlsplit(handler.path).path).rstrip("/"), handler.headers
        self.asked.append(("GET", handler.path))
        token = given.get("X-Auth-Token", "")
        if token or given.get("Authorization"):
            self.signed.append((path, "token" if token else "basic"))
        inside = token in self.open or (not self.sessions and basic(dict(given.items())))
        if path != V1 and not inside:
            return self._send(handler, 401, {"error": {}})
        if path in self.errors:
            return self._send(handler, self.errors[path], {"error": {}})
        found = self.pages.get(path)
        self._send(handler, 200 if found else 404, found or {"error": {}})

    def _post(self, handler: BaseHTTPRequestHandler) -> None:
        self.asked.append(("POST", handler.path))
        body = json.loads(handler.rfile.read(int(handler.headers["Content-Length"])))
        if not self.sessions:
            return self._send(handler, 405, {"error": {}})
        if self.refusal:
            return self._send(handler, *self.refusal)
        if handler.path != _SESSIONS or tuple(body.values()) != tuple(LOGIN.values()):
            return self._send(handler, 401, {"error": {}})
        self.signed_in += 1
        token = f"session-{self.signed_in}"
        self.open.add(token)
        place = f"{self.url}{_SESSIONS}/{self.signed_in}"
        self._send(handler, 201, {}, **{"X-Auth-Token": token, "Location": place})

    def _delete(self, handler: BaseHTTPRequestHandler) -> None:
        self.asked.append(("DELETE", handler.path))
        self.open.discard(handler.headers.get("X-Auth-Token", ""))
        self._send(handler, 204, "")


def at(path: str) -> dict[str, str]:
    return {"@odata.id": f"{V1}/{path}"}


def pages(root: dict, given: dict[str, dict | list]) -> dict[str, dict]:
    """The pages of a board. A list stands for a collection, with a page for each member."""
    found = {V1: {"RedfishVersion": "1.11.0", "Links": {"Sessions": {"@odata.id": _SESSIONS}}}}
    found[V1] |= root
    for path, content in given.items():
        if isinstance(content, list):
            links = [at(f"{path}/{row['Id']}") for row in content]
            for link, row in zip(links, content, strict=True):
                found[link["@odata.id"]] = link | row
            content = {"Members": links, "Members@odata.count": len(links)}
        found[f"{V1}/{path}"] = at(path) | content
    return found


_UP = {"State": "Enabled", "Health": "OK"}
_SYS = "Systems/System.Embedded.1"
_CASE = "Chassis/System.Embedded.1"
_NIC = f"{_CASE}/NetworkAdapters/NIC.Integrated.1"
SYSTEM, CASE = f"{V1}/{_SYS}", f"{V1}/{_CASE}"

# In the way of an iDRAC 9.
DELL = pages(
    {
        "Product": "Integrated Dell Remote Access Controller",
        "Systems": at("Systems"),
        "Chassis": at("Chassis"),
        "Managers": at("Managers"),
        "UpdateService": at("UpdateService"),
    },
    {
        "Systems": [
            {
                "Id": "System.Embedded.1",
                "SystemType": "Physical",
                "Manufacturer": "Dell Inc.",
                "Model": "PowerEdge R640",
                "SKU": "7ABC123",
                "SerialNumber": "CNFCP0000X0001",
                "PartNumber": "0X45NXA01",
                "UUID": "4c4c4544-0041-1010-8042-b7c04f313233",
                "HostName": "db01.example.com",
                "AssetTag": "RACK-7",
                "BiosVersion": "2.21.2",
                "PowerState": "On",
                "Status": _UP | {"HealthRollup": "Warning"},
                "Processors": at(f"{_SYS}/Processors"),
                "Memory": at(f"{_SYS}/Memory"),
                "Storage": at(f"{_SYS}/Storage"),
                "EthernetInterfaces": at(f"{_SYS}/EthernetInterfaces"),
                "Links": {"Chassis": [at(_CASE)], "ManagedBy": [at("Managers/iDRAC.Embedded.1")]},
            }
        ],
        f"{_SYS}/Processors": [
            {
                "Id": "CPU.Socket.1",
                "ProcessorType": "CPU",
                "Model": "Intel(R) Xeon(R) Gold 6126 CPU @ 2.60GHz",
                "TotalThreads": 24,
                "Status": _UP,
            },
            {"Id": "CPU.Socket.2", "ProcessorType": "CPU", "Status": {"State": "Absent"}},
        ],
        f"{_SYS}/Memory": [
            {
                "Id": "DIMM.Socket.A1",
                "DeviceLocator": "DIMM A1",
                "CapacityMiB": 32768,
                "MemoryDeviceType": "DDR4",
                "OperatingSpeedMhz": 2666,
                "Manufacturer": "Samsung",
                "PartNumber": "M393A4K40BB2-CTD",
                "SerialNumber": "00MEM001",
                "Status": _UP,
            },
            {"Id": "DIMM.Socket.A2", "DeviceLocator": "DIMM A2", "Status": {"State": "Absent"}},
        ],
        f"{_SYS}/Storage": [
            {
                "Id": "RAID.Slot.1-1",
                "Name": "PERC H740P",
                "StorageControllers": [
                    {
                        "Model": "PERC H740P Adapter",
                        "SerialNumber": "00RAID01",
                        "FirmwareVersion": "51.16.0-4076",
                    }
                ],
                "Drives": [at(f"{_SYS}/Storage/RAID.Slot.1-1/Drives/{n}") for n in (0, 1)],
                "Volumes": at(f"{_SYS}/Storage/RAID.Slot.1-1/Volumes"),
            }
        ],
        f"{_SYS}/Storage/RAID.Slot.1-1/Drives/0": {
            "Id": "0",
            "Name": "Physical Disk 0:1:0",
            "Model": "ST600MM0069",
            "SerialNumber": "WAF00001",
            "CapacityBytes": 600127266816,
            "MediaType": "HDD",
            "Protocol": "SAS",
            "PowerOnHours": 20100,
            "Status": _UP,
        },
        f"{_SYS}/Storage/RAID.Slot.1-1/Drives/1": {
            "Id": "1",
            "Name": "Physical Disk 0:1:1",
            "Model": "ST600MM0069",
            "SerialNumber": "WAF00002",
            "CapacityBytes": 600127266816,
            "MediaType": "HDD",
            "Protocol": "SAS",
            "FailurePredicted": True,
            "Status": _UP,
        },
        f"{_SYS}/Storage/RAID.Slot.1-1/Volumes": [
            {
                "Id": "Disk.Virtual.0",
                "Name": "system",
                "RAIDType": "RAID1",
                "CapacityBytes": 599550590976,
                "Status": _UP,
            }
        ],
        f"{_SYS}/EthernetInterfaces": [
            {
                "Id": "NIC.Integrated.1-1-1",
                "PermanentMACAddress": "3C:EC:EF:00:01:01",
                "LinkStatus": "LinkUp",
                "SpeedMbps": 10000,
                "IPv4Addresses": [{"Address": "192.0.2.20"}],
            },
            {
                "Id": "NIC.Integrated.1-2-1",
                "PermanentMACAddress": "3C:EC:EF:00:01:02",
                "LinkStatus": "LinkDown",
                "SpeedMbps": 1000,
            },
        ],
        f"{_SYS}/NetworkPorts/Oem/Dell/DellSwitchConnections": [
            {
                "Id": "NIC.Integrated.1-1",
                "FQDD": "NIC.Integrated.1-1",
                "SwitchConnectionID": "3c:ec:ef:10:00:00",
                "SwitchPortConnectionID": "Ethernet1/7",
            },
            {
                "Id": "NIC.Integrated.1-2",
                "FQDD": "NIC.Integrated.1-2",
                "SwitchConnectionID": "No Link",
                "SwitchPortConnectionID": "No Link",
            },
        ],
        "Chassis": [
            {
                "Id": "System.Embedded.1",
                "ChassisType": "RackMount",
                "Model": "PowerEdge R640",
                "NetworkAdapters": at(f"{_CASE}/NetworkAdapters"),
                "Power": at(f"{_CASE}/Power"),
                "Thermal": at(f"{_CASE}/Thermal"),
            }
        ],
        f"{_CASE}/NetworkAdapters": [
            {
                "Id": "NIC.Integrated.1",
                "Manufacturer": "Intel Corporation",
                "Model": "X710",
                "SerialNumber": "00NIC001",
                "NetworkPorts": at(f"{_NIC}/NetworkPorts"),
            }
        ],
        f"{_NIC}/NetworkPorts": [
            {"Id": "1", "AssociatedNetworkAddresses": ["3C:EC:EF:00:01:01"], "LinkStatus": "Up"}
        ],
        f"{_CASE}/Power": {
            "PowerControl": [{"PowerConsumedWatts": 168}],
            "PowerSupplies": [
                {
                    "@odata.id": f"{V1}/{_CASE}/Power#/PowerSupplies/0",
                    "Manufacturer": "DELL",
                    "Model": "PWR SPLY,750W,RDNT,DELTA",
                    "SerialNumber": "CNDED0000X0001",
                    "PowerCapacityWatts": 750,
                    "Status": _UP,
                }
            ],
        },
        f"{_CASE}/Thermal": {
            "Temperatures": [{"Name": "Inlet Temp", "ReadingCelsius": 23}],
            "Fans": [{"Name": "Fan1", "Reading": 7200, "ReadingUnits": "RPM", "Status": _UP}],
        },
        "Managers": [
            {
                "Id": "iDRAC.Embedded.1",
                "ManagerType": "BMC",
                "Model": "14G Monolithic",
                "FirmwareVersion": "7.00.00.171",
                "EthernetInterfaces": at("Managers/iDRAC.Embedded.1/EthernetInterfaces"),
            }
        ],
        "Managers/iDRAC.Embedded.1/EthernetInterfaces": [
            {
                "Id": "NIC.1",
                "PermanentMACAddress": "3C:EC:EF:00:01:FF",
                "IPv4Addresses": [{"Address": "192.0.2.60"}],
            }
        ],
        "UpdateService": {"FirmwareInventory": at("UpdateService/FirmwareInventory")},
        "UpdateService/FirmwareInventory": [
            {"Id": "Installed-1", "Name": "BIOS", "Version": "2.21.2"},
            {"Id": "Previous-1", "Name": "BIOS", "Version": "2.19.1"},
        ],
    },
)

_ARRAY = "Systems/1/SmartStorage/ArrayControllers"
# In the way of an iLO 5 at first: its disks and system are in places of its own.
HPE = pages(
    {"Vendor": "HPE", "Systems": at("Systems"), "Chassis": at("Chassis")},
    {
        "Systems": [
            {
                "Id": "1",
                "Manufacturer": "HPE",
                "Model": "ProLiant DL360 Gen10",
                "SerialNumber": "CZJ0000001",
                "SKU": "867959-B21",
                "UUID": "39373638-3935-5a43-4a30-303030303031",
                "HostName": "app01.example.com",
                "BiosVersion": "U32 v2.80",
                "PowerState": "On",
                "ProcessorSummary": {"Count": 2, "Model": "Intel(R) Xeon(R) Silver 4210"},
                "MemorySummary": {"TotalSystemMemoryGiB": 64},
                "Oem": {
                    "Hpe": {
                        "HostOS": {"OsName": "Debian GNU/Linux", "OsVersion": "13"},
                        "Links": {"SmartStorage": at("Systems/1/SmartStorage")},
                    }
                },
            }
        ],
        "Systems/1/SmartStorage": {"Links": {"ArrayControllers": at(_ARRAY)}},
        _ARRAY: [
            {
                "Id": "0",
                "Model": "HPE Smart Array P408i-a SR Gen10",
                "SerialNumber": "00ARRAY1",
                "FirmwareVersion": {"Current": {"VersionString": "5.00"}},
                "Links": {
                    "PhysicalDrives": at(f"{_ARRAY}/0/DiskDrives"),
                    "LogicalDrives": at(f"{_ARRAY}/0/LogicalDrives"),
                },
            }
        ],
        f"{_ARRAY}/0/DiskDrives": [
            {
                "Id": "0",
                "Location": "1I:1:1",
                "Model": "MB2000GFEML",
                "SerialNumber": "ZC100001",
                "CapacityMiB": 1907729,
                "InterfaceType": "SATA",
                "RotationalSpeedRpm": 7200,
                "Status": _UP,
            }
        ],
        f"{_ARRAY}/0/LogicalDrives": [
            {"Id": "1", "LogicalDriveName": "data", "Raid": "1", "CapacityMiB": 1907729}
        ],
        "Chassis": [{"Id": "1", "ChassisType": "RackMount"}],
    },
)
