"""Pretend firewalls, switches and routers with a web API, over real HTTPS.

What they answer is made up, in the way that each system writes it.
"""

from __future__ import annotations

import base64
from collections.abc import Callable
from http.server import BaseHTTPRequestHandler
from pathlib import Path
from urllib.parse import parse_qsl, unquote, urlsplit

from app.collectors import tls
from tests.fake_web import FakeWeb

TOKEN = "made-up-key-of-a-reader"
LOGIN = {"username": "reader", "password": "S3cret-password"}
_BASIC = base64.b64encode(":".join(LOGIN.values()).encode()).decode()


class Reply:
    """An answer with more than a body: another status, or headers."""

    def __init__(self, content: object = "", status: int = 200, **headers: str) -> None:
        self.content, self.status, self.headers = content, status, headers


class FakeApi(FakeWeb):
    """``answers`` has by path what is there: a value, a Reply, or something that makes one of
    the question, as (parameters, body)."""

    def __init__(
        self,
        folder: Path,
        answers: dict[str, object],
        signed: Callable[[dict[str, str], str], bool],
        refusal: Reply | None = None,
    ) -> None:
        super().__init__(folder)
        self.answers, self.signed = answers, signed
        self.refusal = refusal or Reply("no", 401)
        self.questions: list[tuple[str, str, dict[str, str], str]] = []
        self.refused = 0

    @property
    def settings(self) -> dict[str, object]:
        port = self.server.server_port
        return {"host": "127.0.0.1", "port": port, "certificate": tls.fetch(self.url).pem}

    def _get(self, handler: BaseHTTPRequestHandler) -> None:
        self._any(handler, "GET")

    def _post(self, handler: BaseHTTPRequestHandler) -> None:
        self._any(handler, "POST")

    def _any(self, handler: BaseHTTPRequestHandler, method: str) -> None:
        body = handler.rfile.read(int(handler.headers.get("Content-Length") or 0)).decode()
        where = urlsplit(handler.path)
        path, given = unquote(where.path), dict(parse_qsl(where.query))
        self.asked.append((method, path))
        self.questions.append((method, path, given, body))
        found = self.answers.get(path, Reply("not here", 404))
        if not self.signed(dict(handler.headers.items()), body):
            self.refused += 1
            found = self.refusal
        elif callable(found):
            found = found(given, body)
        reply = found if isinstance(found, Reply) else Reply(found)
        self._send(handler, reply.status, reply.content, **reply.headers)


def basic(headers: dict[str, str], body: str = "") -> bool:
    return headers.get("Authorization") == f"Basic {_BASIC}"


def bearer(headers: dict[str, str], body: str = "") -> bool:
    return headers.get("Authorization") == f"Bearer {TOKEN}"


# ---- FortiOS ----


def _domain(results: object) -> list[dict[str, object]]:
    return [{"http_method": "GET", "vdom": "root", "status": "success", "results": results}]


FORTIOS = {
    "/api/v2/monitor/system/status": {
        "results": {"model_name": "FortiGate", "model_number": "60F", "hostname": "fw1"},
        "serial": "FGT60F0000X001",
        "version": "v7.4.4",
        "build": 2662,
    },
    "/api/v2/monitor/system/interface": _domain(
        {
            "wan1": {
                "name": "wan1",
                "alias": "provider",
                "mac": "3c:ec:ef:50:00:01",
                "ip": "203.0.113.2",
                "mask": 24,
                "link": True,
                "speed": 1000.0,
            },
            "internal1": {
                "name": "internal1",
                "mac": "3c:ec:ef:50:00:02",
                "ip": "0.0.0.0",
                "mask": 0,
                "link": False,
                "speed": 0,
            },
            "guests": {
                "name": "guests",
                "mac": "3c:ec:ef:50:00:02",
                "ip": "198.51.100.1",
                "mask": 24,
                "link": True,
                "speed": 1000,
            },
        }
    ),
    "/api/v2/cmdb/system/interface": _domain(
        [
            {"name": "wan1", "type": "physical", "vlanid": 0, "interface": ""},
            {"name": "internal1", "type": "physical", "vlanid": 0, "interface": ""},
            {
                "name": "guests",
                "type": "vlan",
                "vlanid": 30,
                "interface": "internal1",
                "description": "Guest Wi-Fi",
            },
        ]
    ),
    "/api/v2/monitor/system/interface/transceivers": {
        "results": [
            {
                "interface": "wan1",
                "type": "SFP/SFP+",
                "vendor": "Example",
                "vendor_part_number": "SFP-LX",
                "vendor_serial_number": "XCV0000X001",
            }
        ]
    },
    "/api/v2/monitor/network/lldp/neighbors": _domain(
        [
            {
                "port_name": "internal1",
                "chassis_id": "3c:ec:ef:10:00:00",
                "system_name": "sw1",
                "port_id": "3c:ec:ef:10:00:02",
                "port_desc": "GigabitEthernet1/0/2",
            }
        ]
    ),
    "/api/v2/monitor/network/arp": _domain(
        [{"ip": "203.0.113.1", "mac": "3c:ec:ef:60:00:01", "interface": "wan1"}]
    ),
    "/api/v2/monitor/system/dhcp": _domain(
        [{"ip": "198.51.100.7", "mac": "3c:ec:ef:30:00:01", "hostname": "phone"}]
    ),
}

# ---- PAN-OS ----

_PANOS = {
    "<info/>": """<system><hostname>pa1</hostname><ip-address>192.0.2.5</ip-address>
<netmask>255.255.255.0</netmask><mac-address>3c:ec:ef:70:00:00</mac-address>
<model>PA-440</model><serial>0000X0000001</serial><sw-version>11.1.2</sw-version></system>""",
    "<interface>all": """<ifnet><entry><name>ethernet1/1</name><tag>0</tag>
<ip>203.0.113.5/24</ip><addr6/></entry><entry><name>ethernet1/2.30</name><tag>30</tag>
<ip>198.51.100.1/24</ip></entry></ifnet>
<hw><entry><name>ethernet1/1</name><mac>3c:ec:ef:70:00:01</mac><speed>1000</speed>
<state>up</state></entry><entry><name>ethernet1/2</name><mac>3c:ec:ef:70:00:02</mac>
<speed>ukn</speed><state>down</state></entry></hw>""",
    "<neighbors>all": """<entry name="ethernet1/1"><neighbors><entry name="1">
<chassis-id>3c:ec:ef:10:00:00</chassis-id><port-id>Gi1/0/2</port-id>
<system-name>sw1</system-name></entry></neighbors></entry>
<entry name="ethernet1/2"><neighbors/></entry>""",
    "<arp>": """<entries><entry><ip>203.0.113.1</ip><mac>3c:ec:ef:60:00:01</mac>
<interface>ethernet1/1</interface></entry></entries>""",
}


def _panos(given: dict[str, str], body: str) -> object:
    asked = dict(parse_qsl(body))
    if asked.get("type") == "keygen":
        if (asked["user"], asked["password"]) != tuple(LOGIN.values()):
            return Reply('<response status="error" code="403"><result/></response>', 403)
        return f'<response status="success"><result><key>{TOKEN}</key></result></response>'
    if asked.get("key") != TOKEN:
        return Reply('<response status="error" code="403"><result/></response>', 403)
    found = next((text for sign, text in _PANOS.items() if sign in asked["cmd"]), "")
    return f'<response status="success"><result>{found}</result></response>'


PANOS = {"/api/": _panos}

# ---- OPNsense and pfSense ----

OPNSENSE = {
    "/api/diagnostics/system/system_information": {
        "name": "gw.example.com",
        "versions": ["OPNsense 25.7.3-amd64", "FreeBSD 14.3-RELEASE-p2", "OpenSSL 3.0.17"],
    },
    "/api/interfaces/overview/interfacesInfo": {
        "total": 4,
        "rows": [
            {
                "device": "igc0",
                "identifier": "wan",
                "description": "WAN",
                "status": "up",
                "macaddr": "3c:ec:ef:80:00:01",
                "media": "2500Base-T (2500Base-T <full-duplex>)",
                "ipv4": [{"ipaddr": "203.0.113.8/24"}],
                "ipv6": [{"ipaddr": "fe80::1%igc0/64"}],
            },
            {
                "device": "igc1",
                "status": "no carrier",
                "macaddr": "3c:ec:ef:80:00:02",
                "media": "autoselect",
            },
            {
                "device": "vlan0.30",
                "identifier": "opt1",
                "description": "GUESTS",
                "status": "up",
                "macaddr": "3c:ec:ef:80:00:02",
                "vlan_tag": "30",
                "vlan": {"tag": "30", "parent": "igc1"},
                "ipv4": [{"ipaddr": "198.51.100.1/24"}],
            },
            {"device": "lo0", "status": "up", "ipv4": [{"ipaddr": "127.0.0.1/8"}]},
        ],
    },
    "/api/diagnostics/cpu_usage/getCPUType": ["Intel(R) N100 (4 cores, 4 threads)"],
    "/api/diagnostics/system/system_resources": {"memory": {"total": "8589934592"}},
    "/api/lldpd/service/neighbor": {
        "response": """-----------------------------------------------------------------------
LLDP neighbors:
-----------------------------------------------------------------------
Interface:    igc1, via: LLDP, RID: 1, Time: 0 day, 00:10:00
  Chassis:
    ChassisID:    mac 3c:ec:ef:10:00:00
    SysName:      sw1
    MgmtIP:       192.0.2.2
    MgmtIP:       fe80::2
  Port:
    PortID:       ifname Gi1/0/2
    PortDescr:    GigabitEthernet1/0/2
-----------------------------------------------------------------------"""
    },
    "/api/diagnostics/interface/get_arp": [
        {"ip": "203.0.113.1", "mac": "3c:ec:ef:60:00:01", "intf": "igc0"}
    ],
    "/api/kea/leases4/search": {
        "rows": [
            {
                "address": "198.51.100.7",
                "hwaddr": "3c:ec:ef:30:00:01",
                "hostname": "phone",
                "state": "0",
            },
            {"address": "198.51.100.9", "hwaddr": "3c:ec:ef:30:00:03", "state": "2"},
        ]
    },
    "/api/dnsmasq/leases/search": {
        "rows": [{"address": "198.51.100.8", "hwaddr": "3c:ec:ef:30:00:02", "hostname": "*"}]
    },
    "/api/dhcpv4/leases/searchLease": {"total": 0, "rows": []},
}


def _data(value: object) -> dict[str, object]:
    return {"code": 200, "status": "ok", "data": value}


PFSENSE = {
    "/api/v2/status/system": _data(
        {
            "platform": "Netgate 4200",
            "serial": "NG0000X001",
            "cpu_model": "Intel Atom(R)   C1110",
            "cpu_count": 4,
        }
    ),
    "/api/v2/system/version": _data({"version": "2.8.0-RELEASE"}),
    "/api/v2/system/hostname": _data({"hostname": "gw", "domain": "example.com"}),
    "/api/v2/status/interfaces": _data(
        [
            {
                "name": "wan",
                "descr": "WAN",
                "hwif": "igc0",
                "macaddr": "3c:ec:ef:90:00:01",
                "status": "up",
                "media": "1000baseT <full-duplex>",
                "ipaddr": "203.0.113.9",
                "subnet": "24",
            },
            {
                "name": "opt1",
                "descr": "GUESTS",
                "hwif": "igc1.30",
                "macaddr": "3c:ec:ef:90:00:02",
                "status": "up",
                "ipaddr": "198.51.100.1",
                "subnet": "24",
            },
        ]
    ),
    "/api/v2/interface/vlans": _data([{"if": "igc1", "tag": 30, "vlanif": "igc1.30"}]),
    "/api/v2/diagnostics/arp_table": _data(
        [{"ip_address": "203.0.113.1", "mac_address": "3c:ec:ef:60:00:01", "interface": "WAN"}]
    ),
    "/api/v2/status/dhcp_server/leases": _data(
        [
            {
                "ip": "198.51.100.7",
                "mac": "3c:ec:ef:30:00:01",
                "hostname": "phone",
                "active_status": "active",
            },
            {"ip": "198.51.100.9", "mac": "3c:ec:ef:30:00:03", "active_status": "expired"},
        ]
    ),
}

# ---- RouterOS ----

ROUTEROS = {
    "/rest/system/resource": {"version": "7.15.3 (stable)", "board-name": "RB5009UG+S+"},
    "/rest/system/routerboard": {"model": "RB5009UG+S+", "serial-number": "HF00000X001"},
    "/rest/system/identity": {"name": "edge router"},
    "/rest/interface": [
        {
            ".id": "*1",
            "name": "ether1",
            "type": "ether",
            "mac-address": "3C:EC:EF:40:00:01",
            "running": "true",
            "disabled": "false",
            "comment": "to the provider",
        },
        {"name": "ether2", "type": "ether", "mac-address": "3C:EC:EF:40:00:02", "running": "false"},
        {"name": "guests", "type": "vlan", "mac-address": "3C:EC:EF:40:00:02", "running": "true"},
    ],
    "/rest/interface/vlan": [{"name": "guests", "vlan-id": "30", "interface": "ether2"}],
    "/rest/ip/address": [
        {"address": "198.51.100.1/24", "interface": "guests", "disabled": "false"},
        {"address": "203.0.113.9/24", "interface": "ether1", "disabled": "true"},
    ],
    "/rest/ip/neighbor": [
        {
            "interface": "ether2,bridge",
            "mac-address": "3C:EC:EF:10:00:00",
            "address": "192.0.2.2",
            "identity": "sw1",
            "interface-name": "GigabitEthernet1/0/2",
        }
    ],
    "/rest/interface/bridge/host": [
        {"mac-address": "3C:EC:EF:30:00:01", "on-interface": "ether2", "vid": "30"}
    ],
    "/rest/ip/arp": [
        {"address": "198.51.100.7", "mac-address": "3C:EC:EF:30:00:01", "interface": "guests"}
    ],
    "/rest/ip/dhcp-server/lease": [
        {
            "address": "198.51.100.7",
            "mac-address": "3C:EC:EF:30:00:01",
            "host-name": "phone",
            "status": "bound",
        },
        {"address": "198.51.100.8", "mac-address": "3C:EC:EF:30:00:02", "status": "waiting"},
    ],
}

# ---- those that give the words of the command line ----

NXOS = {
    "show version": """Cisco Nexus Operating System (NX-OS) Software
Software
  NXOS: version 10.3(4a)
Hardware
  cisco Nexus9000 C93180YC-FX Chassis
  Processor Board ID FDO0000X009
  Device name: core1""",
    "show inventory": """NAME: "Chassis",  DESCR: "Nexus9000 C93180YC-FX Chassis"
PID: N9K-C93180YC-FX     ,  VID: V02 ,  SN: FDO0000X009""",
    "show interface": """Ethernet1/48 is up
admin state is up, Dedicated Interface
  Hardware: 1000/10000/25000 Ethernet, address: 3cec.ef20.0030 (bia 3cec.ef20.0030)
  Description: uplink
  MTU 1500 bytes, BW 10000000 Kbit , DLY 10 usec
  full-duplex, 10 Gb/s, media type is 10G""",
    "show vlan brief": """VLAN Name                             Status    Ports
---- -------------------------------- --------- -------------------------------
10   Office LAN                       active    Eth1/48""",
}
EOS = {
    "show version": """Arista DCS-7050SX3-48YC8-F
Hardware version: 11.00
Serial number: JPE0000X001
System MAC address: 3cec.efa0.0000

Software image version: 4.31.2F""",
    "show hostname": "Hostname: leaf1\nFQDN:     leaf1.example.com",
    "show interfaces": """Ethernet1 is up, line protocol is up (connected)
  Hardware is Ethernet, address is 3cec.efa0.0001 (bia 3cec.efa0.0001)
  Description: to the server
  MTU 1500 bytes, BW 10000000 kbit
  Full-duplex, 10Gb/s, auto negotiation: off""",
    "show ip arp": """Address         Age (sec)  Hardware Addr   Interface
192.0.2.77        0:01:02  3cec.ef30.0001  Ethernet1""",
}
JUNOS = {
    "<get-software-information/>": "Hostname: ex1\nModel: ex3400-24t\nJunos: 23.4R2.13\n",
    "<get-chassis-inventory/>": """Hardware inventory:
Item             Version  Part number  Serial number     Description
Chassis                                NX0000X0001       EX3400-24T
""",
    "<get-interface-information/>": """Physical interface: ge-0/0/0, Enabled, Physical link is Up
  Description: to the office
  Link-level type: Ethernet, MTU: 1514, Speed: 1000mbps
  Current address: 3c:ec:ef:b0:00:01, Hardware address: 3c:ec:ef:b0:00:01
""",
    "<get-vlan-information/>": """
Routing instance        VLAN name             Tag          Interfaces
default-switch          office                10
""",
}


# ---- AOS-CX ----


def cx(version: str = "v10.10") -> dict[str, object]:
    link = f"/rest/{version}/system"
    return {
        f"/rest/{version}/login": Reply("", 200, **{"Set-Cookie": f"id={TOKEN}; Path=/"}),
        f"/rest/{version}/logout": "",
        link: {
            "hostname": "agg1",
            "platform_name": "6300",
            "software_version": "FL.10.10.1010",
            "system_mac": "3c:ec:ef:c0:00:00",
            "mgmt_intf_status": {"link_state": "down"},
        },
        f"{link}/subsystems": {
            "chassis,1": {
                "product_info": {"product_name": "JL668A 6300F", "serial_number": "SG00X00001"},
                "power_supplies": {
                    "1%2F1": {"identity": {"product_name": "JL085A", "serial_number": "CN00X00001"}}
                },
            },
            "line_card,1/1": {"product_info": {"serial_number": "SG00X00001"}},
        },
        f"{link}/interfaces": {
            "1/1/1": {
                "name": "1/1/1",
                "description": "to the office",
                "link_state": "up",
                "link_speed": 1000000000,
                "hw_intf_info": {"mac_addr": "3c:ec:ef:c0:00:01"},
                "pm_info": {"vendor_name": "Example", "vendor_serial_number": "XCV0000X002"},
            },
            "vlan10": {"name": "vlan10", "link_state": "up", "ip4_address": "192.0.2.6/24"},
        },
        f"{link}/vlans": {"10": {"id": 10, "name": "Office LAN"}},
        f"{link}/interfaces/*/lldp_neighbors": {
            "1/1/1": {
                "3c:ec:ef:10:00:00,Gi1/0/2": {
                    "chassis_id": "3c:ec:ef:10:00:00",
                    "port_id": "Gi1/0/2",
                    "neighbor_info": {"chassis_name": "sw1"},
                }
            }
        },
        f"{link}/vlans/*/macs": {
            "10": {
                "dynamic,3c:ec:ef:30:00:01": {
                    "mac_addr": "3c:ec:ef:30:00:01",
                    "port": {"1/1/1": f"{link}/interfaces/1%2F1%2F1"},
                }
            }
        },
        f"{link}/vrfs/*/neighbors": {
            "default": {
                "192.0.2.77,vlan10": {
                    "ip_address": "192.0.2.77",
                    "mac": "3c:ec:ef:30:00:01",
                    "port": {"vlan10": f"{link}/interfaces/vlan10"},
                }
            }
        },
    }
