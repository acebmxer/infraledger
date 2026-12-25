"""A pretend Synology: the API of DSM over real HTTPS. The answers have the form of recordings
that others published; every name, address and serial number is made up."""

from __future__ import annotations

import copy
import json
from http.server import BaseHTTPRequestHandler
from pathlib import Path
from urllib.parse import parse_qsl

from app.collectors import tls
from tests.fake_web import FakeWeb

LOGIN = {"username": "reader", "password": "S3cret-of-the-nas"}
SESSION = "made-up-session-of-the-nas"
CARD = "00:11:32:00:00:59"


def _disk(number: int, **more: object) -> dict[str, object]:
    letter = "abcd"[number - 1]
    return {
        "device": f"/dev/sd{letter}",
        "diskType": "SATA",
        "firm": "81.00A81",
        "id": f"sd{letter}",
        "isSsd": False,
        "longName": f"Drive {number}",
        "model": "WD80EFAX-68KNBN0        ",
        "name": f"Drive {number}",
        "serial": f"VAHG000{number}",
        "size_total": "8001563222016",
        "smart_status": "normal",
        "status": "normal",
        "temp": 38 + number,
        "vendor": "WDC     ",
    } | more


_ANSWERS: dict[str, object] = {
    "SYNO.DSM.Info getinfo": {
        "model": "DS918+",
        "ram": 4096,
        "serial": "1920PDN000001",
        "temperature": 40,
        "temperature_warn": False,
        "uptime": 155084,
        "version": "72806",
        "version_string": "DSM 7.2.2-72806",
    },
    "SYNO.Core.System info": {
        "cpu_clock_speed": 1500,
        "cpu_cores": "4",
        "cpu_family": "Celeron",
        "cpu_series": "J3455",
        "cpu_vendor": "INTEL",
        "firmware_ver": "DSM 7.2.2-72806 Update 3",
        "model": "DS918+",
        "ram_size": 4096,
        "serial": "1920PDN000001",
        "sys_temp": 41,
        "usb_dev": [
            {"cls": "hub", "producer": "Genesys Logic, Inc.", "product": "Hub"},
            {"cls": "ups", "producer": "American Power Conversion", "product": "Smart-UPS"},
        ],
    },
    "SYNO.DSM.Network list": {
        "dns": ["192.0.2.1"],
        "gateway": "192.0.2.1",
        "hostname": "attic",
        "interfaces": [
            {
                "id": "ovs_eth0",
                "ip": [{"address": "192.0.2.40", "netmask": "255.255.255.0"}],
                "ipv6": [
                    {"address": "2001:db8::40", "prefix_length": 64, "scope": "global"},
                    {"address": "fe80::211:32ff:fe00:59", "prefix_length": 64, "scope": "link"},
                ],
                "mac": "00-11-32-00-00-59",
                "type": "lan",
            },
            {
                "id": "eth1",
                "ip": [{"address": "169.254.158.209", "netmask": "255.255.0.0"}],
                "mac": "00-11-32-00-00-5A",
                "type": "lan",
            },
            {
                "id": "ppp0",
                "ip": [{"address": "198.51.100.7", "netmask": "255.255.255.255"}],
                "type": "pppoe",
            },
        ],
        "workgroup": "WORKGROUP",
    },
    "SYNO.Storage.CGI.Storage load_info": {
        "disks": [
            _disk(1),
            _disk(2),
            _disk(3, smart_status="warning"),
            _disk(4, isSsd=True, diskType="NVMe", model="SNV3400-400G", serial="NV00004")
            | {"size_total": "400088457216"},
        ],
        "storagePools": [
            {
                "device_type": "shr_with_1_disk_protect",
                "disks": ["sda", "sdb"],
                "id": "reuse_1",
                "num_id": 1,
                "size": {"total": "8001457274880", "used": "8001457274880"},
                "spares": [{"id": "sdc"}],
                "status": "normal",
            },
            {
                "device_type": "basic",
                "disks": ["sdd"],
                "id": "reuse_2",
                "num_id": 2,
                "size": {"total": "400000000000", "used": "100000000000"},
                "spares": [],
                "status": "normal",
            },
        ],
        "volumes": [
            {
                "device_type": "shr_with_1_disk_protect",
                "disks": [],
                "fs_type": "btrfs",
                "id": "volume_1",
                "pool_path": "reuse_1",
                "size": {"total": "7681000000000", "used": "2681000000000"},
                "status": "has_not_run_yet",
                "vol_path": "/volume1",
            }
        ],
    },
    "SYNO.Core.Share list": {
        "shares": [
            {"name": "family", "vol_path": "/volume1", "encryption": 1, "desc": "Holiday pictures"},
            {"name": "backups", "vol_path": "/volume1", "encryption": 0, "desc": ""},
        ]
    },
    "SYNO.Core.Package list": {
        "packages": [{"id": "FileStation", "name": "File Station", "version": "1.4.2-1575"}],
        "total": 1,
    },
    "SYNO.Virtualization.Guest list": {
        "guests": [
            {"name": "lab", "status": "running", "vcpu_num": 2, "vram_size": 1048576},
        ]
    },
}


class FakeSynology(FakeWeb):
    def __init__(self, folder: Path) -> None:
        super().__init__(folder)
        self.answers = copy.deepcopy(_ANSWERS)
        # By question: the number of the error it is answered with.
        self.errors: dict[str, int] = {}
        # What it is asked, in order, and every address with what came in it.
        self.questions: list[str] = []
        self.addresses: list[str] = []
        self.logins = 0
        self.open = 0

    @property
    def settings(self) -> dict[str, object]:
        port = self.server.server_port
        return {"host": "127.0.0.1", "port": port, "certificate": tls.fetch(self.url).pem}

    def _post(self, handler: BaseHTTPRequestHandler) -> None:
        size = int(handler.headers.get("Content-Length", 0))
        given = dict(parse_qsl(handler.rfile.read(size).decode()))
        self.addresses.append(handler.path)
        name = f"{given.get('api')} {given.get('method')}"
        self.questions.append(name)

        def fail(code: int) -> None:
            self._send(handler, 200, {"error": {"code": code}, "success": False})

        if name == "SYNO.API.Info query":
            apis = {one.split()[0] for one in self.answers} | {"SYNO.API.Auth"}
            about = {"path": "entry.cgi", "minVersion": 1, "maxVersion": 7}
            found = {api: about for api in given["query"].split(",") if api in apis}
            self._send(handler, 200, {"data": found, "success": True})
        elif name == "SYNO.API.Auth login":
            self.logins += 1
            if name in self.errors:
                fail(self.errors[name])
            elif {"username": given["account"], "password": given["passwd"]} != LOGIN:
                fail(400)
            else:
                self.open += 1
                told = {"sid": SESSION, "synotoken": "made-up-token"}
                self._send(handler, 200, {"data": told, "success": True})
        elif (given.get("_sid"), given.get("SynoToken")) != (SESSION, "made-up-token"):
            fail(119)
        elif name == "SYNO.API.Auth logout":
            self.open -= 1
            self._send(handler, 200, {"success": True})
        elif name in self.errors:
            fail(self.errors[name])
        else:
            self._send(handler, 200, json.dumps({"data": self.answers[name], "success": True}))
