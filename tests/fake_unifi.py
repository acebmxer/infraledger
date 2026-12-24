"""A pretend UniFi console: the parts of its two APIs that are read. Every name, address and
serial number is made up.

``data`` holds the official API by path below v1, ``older`` the other one by path below the
site. Change them, or set ``faults``, to play something out.
"""

from __future__ import annotations

from http.server import BaseHTTPRequestHandler
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

from tests.fake_web import FakeWeb

KEY = "S3cret-unifi-key"
SITE = "site-1"
GATEWAY, SWITCH, AP = "0c:ea:14:00:00:01", "0c:ea:14:00:00:02", "0c:ea:14:00:00:03"
PRINTER, PHONE = "00:17:c8:00:00:09", "da:a1:19:00:00:08"


def _port(number: int, state: str = "UP", speed: int = 1000, **more: object) -> dict:
    return {
        "idx": number,
        "state": state,
        "connector": "RJ45",
        "maxSpeedMbps": 2500,
        "speedMbps": speed if state == "UP" else 0,
    } | more


def _official() -> dict[str, list[dict]]:
    device = {"state": "ONLINE", "supported": True, "firmwareUpdatable": False}
    return {
        "sites": [{"id": SITE, "internalReference": "default", "name": "Main office"}],
        f"sites/{SITE}/devices": [
            device
            | {
                "id": "d1",
                "macAddress": GATEWAY,
                "ipAddress": "203.0.113.7",
                "name": "gateway",
                "model": "UDM Pro",
                "features": ["switching"],
                "firmwareVersion": "5.1.5",
                "adoptedAt": "2025-03-04T10:00:00Z",
                "interfaces": {"ports": [_port(1), _port(2, "DOWN")]},
            },
            device
            | {
                "id": "d2",
                "macAddress": SWITCH,
                "ipAddress": "192.0.2.2",
                "name": "access",
                "model": "USW Pro Max 24 PoE",
                "features": ["switching"],
                "firmwareVersion": "7.2.1",
                "firmwareUpdatable": True,
                "uplink": {"deviceId": "d1"},
                "interfaces": {
                    "ports": [
                        _port(
                            3,
                            poe={"standard": "802.3at", "type": 2, "enabled": True, "state": "UP"},
                        ),
                        _port(5, speed=100),
                        _port(25, speed=10000, connector="SFPPLUS", maxSpeedMbps=10000),
                    ]
                },
            },
            device
            | {
                "id": "d3",
                "macAddress": AP,
                "ipAddress": "192.0.2.3",
                "name": "hall",
                "model": "U7 Pro",
                "features": ["accessPoint"],
                "firmwareVersion": "8.0.9",
                "uplink": {"deviceId": "d2"},
                "interfaces": {
                    "ports": [_port(1)],
                    "radios": [
                        {
                            "wlanStandard": "802.11be",
                            "frequencyGHz": 5,
                            "channelWidthMHz": 80,
                            "channel": 44,
                        }
                    ],
                },
            },
        ],
        f"sites/{SITE}/networks": [
            {
                "id": "n1",
                "name": "Office",
                "management": "GATEWAY",
                "enabled": True,
                "vlanId": 1,
                "default": True,
                "ipv4Configuration": {"hostIpAddress": "192.0.2.1", "prefixLength": 25},
            },
            {
                "id": "n2",
                "name": "Guests",
                "management": "GATEWAY",
                "enabled": True,
                "vlanId": 20,
                "default": False,
                "isolationEnabled": True,
                "ipv4Configuration": {"hostIpAddress": "198.51.100.1", "prefixLength": 24},
            },
        ],
        f"sites/{SITE}/clients": [
            {
                "type": "WIRED",
                "id": "c1",
                "name": "printer",
                "ipAddress": "192.0.2.9",
                "macAddress": PRINTER,
                "uplinkDeviceId": "d2",
            },
            {
                "type": "WIRELESS",
                "id": "c2",
                "name": "phone",
                "macAddress": PHONE,
                "uplinkDeviceId": "d3",
            },
            {"type": "VPN", "id": "c3", "name": "from home", "ipAddress": "198.51.100.77"},
        ],
        f"sites/{SITE}/wifi/broadcasts": [
            {
                "id": "w1",
                "name": "Office Wi-Fi",
                "enabled": True,
                "network": {"type": "SPECIFIC", "networkId": "n1"},
                "securityConfiguration": {"type": "WPA2_WPA3_PERSONAL"},
                "broadcastingFrequenciesGHz": [2.4, 5],
            }
        ],
        f"sites/{SITE}/wans": [{"id": "i1", "name": "Fibre"}],
    }


def _older() -> dict[str, list[dict]]:
    return {
        "stat/device": [
            {
                "mac": GATEWAY,
                "serial": "0CEA14000001",
                "lan_ip": "192.0.2.1",
                "x_authkey": "S3cret-device-key",
                "sys_stats": {"mem_total": 4 * 1024**3},
                "port_table": [],
                "lldp_table": [],
            },
            {
                "mac": SWITCH,
                "serial": "0CEA14000002",
                "uptime": 86400,
                "port_table": [{"port_idx": 5, "name": "Printer room"}],
                "uplink": {
                    "type": "wire",
                    "port_idx": 25,
                    "uplink_mac": GATEWAY,
                    "uplink_remote_port": 1,
                },
                "lldp_table": [
                    {
                        "local_port_idx": 3,
                        "chassis_id": AP,
                        "port_id": AP,
                        "port_descr": "eth0",
                        "is_wired": True,
                    }
                ],
                "temperatures": [{"name": "CPU", "type": "cpu", "value": 51.4}],
            },
            {
                "mac": AP,
                "serial": "0CEA14000003",
                "uplink": {
                    "type": "wire",
                    "port_idx": 1,
                    "uplink_mac": SWITCH,
                    "uplink_remote_port": 3,
                },
            },
        ],
        "stat/sta": [
            {
                "mac": PRINTER,
                "is_wired": True,
                "sw_mac": SWITCH,
                "sw_port": 5,
                "vlan": 1,
                "hostname": "printer",
                "oui": "Kyocera",
            },
            {"mac": PHONE, "is_wired": False, "ap_mac": AP, "hostname": "phone", "oui": ""},
        ],
    }


class FakeUnifi(FakeWeb):
    def __init__(self, tls_dir: Path | None = None) -> None:
        self.data = _official()
        self.older: dict[str, list[dict]] | None = _older()
        # path: (status code, headers), or "junk"; each time, unless it is in ``once``
        self.faults: dict[str, object] = {}
        self.once: set[str] = set()
        self.key = KEY
        self.place = "/proxy/network"
        # However many are asked for.
        self.most = 200
        super().__init__(tls_dir)

    def site(self, name: str) -> list[dict]:
        return self.data[f"sites/{SITE}/{name}"]

    def _get(self, handler: BaseHTTPRequestHandler) -> None:
        self.asked.append((handler.command, handler.path))
        parts = urlsplit(handler.path)
        if not parts.path.startswith((f"{self.place}/integration/v1/", f"{self.place}/api/s/")):
            return self._send(handler, 404, "<html>not here</html>")
        if handler.headers.get("X-API-KEY") != self.key:
            return self._send(handler, 401, {"statusCode": 401})
        path = parts.path.removeprefix(self.place)
        path = path.removeprefix("/integration/v1/").removeprefix("/api/s/default/")
        fault = self.faults.get(path)
        if path in self.once:
            del self.faults[path]
            self.once.remove(path)
        if fault == "junk":
            return self._send(handler, 200, "<html>a proxy's own page</html>")
        if fault:
            return self._send(handler, fault[0], {}, **fault[1])
        if path == "info":
            return self._send(handler, 200, {"applicationVersion": "10.4.57"})
        if path.startswith("stat/"):
            if self.older is None:
                return self._send(handler, 403, {"meta": {"rc": "error"}})
            return self._send(handler, 200, {"meta": {"rc": "ok"}, "data": self.older[path]})
        if path in self.data:
            given = {key: int(value[0]) for key, value in parse_qs(parts.query).items()}
            start, rows = given.get("offset", 0), self.data[path]
            some = rows[start : start + min(self.most, given.get("limit", 25))]
            total = {"offset": start, "count": len(some), "totalCount": len(rows)}
            return self._send(handler, 200, total | {"data": some})
        folder, _, wanted = path.rpartition("/")
        for row in self.data.get(folder, ()):
            if row["id"] == wanted:
                return self._send(handler, 200, row)
        self._send(handler, 404, {"statusCode": 404})
