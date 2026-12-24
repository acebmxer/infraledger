"""A pretend switch or router with NETCONF behind a real SSH server, or RESTCONF over HTTPS.

Both give the same made-up data, which is written here as the JSON of RESTCONF has it, but
without the names of the models.
"""

from __future__ import annotations

import re
from pathlib import Path
from urllib.parse import unquote
from xml.sax.saxutils import escape

import asyncssh

from tests.fake_api import FakeApi, Reply, basic
from tests.fake_cli import FakeCli

BASE = "urn:ietf:params:xml:ns:netconf:base:1.0"
CHUNKED = "urn:ietf:params:netconf:base:1.1"


def _xml(name: str, value: object, space: str = "") -> str:
    if isinstance(value, list):
        return "".join(_xml(name, one, space) for one in value)
    if isinstance(value, dict):
        inner = "".join(_xml(key, one) for key, one in value.items())
    else:
        inner = escape(str(value).lower() if isinstance(value, bool) else str(value))
    return f"<{name}{f' xmlns={space!r}' if space else ''}>{inner}</{name}>"


class FakeNetconf(FakeCli):
    """``models`` has what is there by (name of the model, its first word)."""

    def __init__(
        self,
        models: dict[tuple[str, str], object],
        *,
        says: tuple[str, ...] = (),
        chunked: bool = True,
        commands: dict[str, str] | None = None,
    ) -> None:
        self.models, self.says, self.chunked = models, says, chunked
        # Errors by the first word of what is asked for, as (tag, message).
        self.errors: dict[str, tuple[str, str]] = {}
        self.greets = True
        super().__init__(commands or {})

    async def _session(self, process: asyncssh.SSHServerProcess) -> None:
        if process.subsystem != "netconf" or not self.greets:
            process.stdout.write("Welcome\n")
            process.exit(1)
            return
        can = [BASE.replace("xml:ns:", ""), *([CHUNKED] if self.chunked else []), *self.says]
        listed = "".join(f"<capability>{escape(one)}</capability>" for one in can)
        out = process.stdout
        out.write(
            f'<?xml version="1.0"?>\n<hello xmlns="{BASE}"><capabilities>{listed}</capabilities>'
            "<session-id>4</session-id></hello>]]>]]>"
        )
        text = ""
        while "]]>]]>" not in text:
            text += await process.stdin.read(4096)
        text = text.partition("]]>]]>")[2]
        while True:
            end = "\n##\n" if self.chunked else "]]>]]>"
            while end not in text:
                if not (piece := await process.stdin.read(4096)):
                    return
                text += piece
            asked, _, text = text.partition(end)
            if self.chunked:
                size, _, asked = asked.removeprefix("\n#").partition("\n")
                assert int(size) == len(asked.encode())
            reply = f'<rpc-reply xmlns="{BASE}" message-id="1">{self._reply(asked)}</rpc-reply>'
            if not self.chunked:
                out.write(f"{reply}]]>]]>")
            else:
                # In pieces, as devices send long answers.
                for at in range(0, len(reply), 700):
                    piece = reply[at : at + 700]
                    out.write(f"\n#{len(piece.encode())}\n{piece}")
                out.write("\n##\n")
            if "<close-session/>" in asked:
                process.exit(0)
                return

    def _reply(self, asked: str) -> str:
        inner = re.sub(r"^<rpc [^>]+>|</rpc>$", "", asked)
        if inner == "<close-session/>":
            self.asked.append("close-session")
            return "<ok/>"
        if typed := re.fullmatch(r'<command format="text">(.+)</command>', inner):
            shown = self.answers.get(typed[1])
            self.asked.append(typed[1])
            if shown is None:
                return _error("operation-failed", "syntax error")
            return f"<output>\n{escape(shown)}\n</output>"
        if typed := re.fullmatch(r"<CLI><Execution>(.+)</Execution></CLI>", inner):
            self.asked.append(typed[1])
            shown = self.answers.get(typed[1], " % Unrecognized command found at '^' position.")
            shown = f"<agg1>{typed[1]}\n{shown}"
            return f"<CLI><Execution><![CDATA[{shown}]]></Execution></CLI>"
        what = re.fullmatch(
            r'<get><filter type="subtree"><([\w-]+) xmlns="([^"]+)">.*</filter></get>', inner
        )
        top, space = what[1], what[2]
        self.asked.append(top)
        if top in self.errors:
            return _error(*self.errors[top])
        module = re.split(r"[/:]", space)[-1]
        for (name, first), value in self.models.items():
            if first == top and name in (module, f"openconfig-{module}"):
                return f"<data>{_xml(top, value, space)}</data>"
        if module not in {name for name, _ in self.models}:
            return _error("unknown-namespace", "")
        return "<data/>"


def _error(tag: str, words: str) -> str:
    return (
        f"<rpc-error><error-type>application</error-type><error-tag>{tag}</error-tag>"
        f"<error-severity>error</error-severity><error-message>{words}\n</error-message></rpc-error>"
    )


def restconf(
    folder: Path, models: dict[tuple[str, str], object], root: str = "/restconf", lists: bool = True
) -> FakeApi:
    answers: dict[str, object] = {
        "/.well-known/host-meta": Reply(f"<XRD><Link rel='restconf' href='{root}'/></XRD>")
    }
    for (module, top), value in models.items():
        answers[f"{root}/data/{module}:{top}"] = {f"{module}:{top}": value}
        for name, one in value.items():
            answers[f"{root}/data/{module}:{top}/{name}"] = {f"{module}:{name}": one}
    if lists:
        rows = [{"name": module, "revision": ""} for module, _ in models]
        state = {"ietf-yang-library:modules-state": {"module": rows}}
        answers[f"{root}/data/ietf-yang-library:modules-state"] = state
    return FakeApi(folder, {unquote(key): one for key, one in answers.items()}, basic)


# ---- what they have ----

_XE = "Cisco-IOS-XE-"
IOS_XE: dict[tuple[str, str], object] = {
    (f"{_XE}native", "native"): {"hostname": "sw1"},
    (f"{_XE}device-hardware-oper", "device-hardware-data"): {
        "device-hardware": {
            "device-inventory": [
                {
                    "hw-type": "hw-type-chassis",
                    "part-number": "C9300-24T",
                    "serial-number": "FOC0000X001",
                    "dev-name": "c93xx Stack",
                },
                {
                    "hw-type": "hw-type-pem",
                    "part-number": "PWR-C1-350WAC-P",
                    "serial-number": "ART0000X001",
                    "dev-name": "Switch 1 - Power Supply A",
                },
                {"hw-type": "hw-type-fantray", "serial-number": "", "dev-name": "Fan 1"},
            ],
            "device-system-data": {
                "software-version": "Cisco IOS Software [Cupertino], Catalyst L3 Switch "
                "Software (CAT9K_IOSXE), Version 17.9.4, RELEASE SOFTWARE (fc5)"
            },
        }
    },
    (f"{_XE}interfaces-oper", "interfaces"): {
        "interface": [
            {
                "name": "GigabitEthernet1/0/1",
                "interface-type": "iana-iftype-ethernet-csmacd",
                "oper-status": "if-oper-state-ready",
                "phys-address": "3c:ec:ef:10:00:01",
                "speed": "1000000000",
                "description": "to the office",
                "ipv4": "0.0.0.0",
                "ipv4-subnet-mask": "0.0.0.0",
            },
            {
                "name": "GigabitEthernet1/0/2",
                "interface-type": "iana-iftype-ethernet-csmacd",
                "oper-status": "if-oper-state-no-pass",
                "phys-address": "3c:ec:ef:10:00:02",
                "speed": "1000000000",
            },
            {
                "name": "Vlan10",
                "interface-type": "iana-iftype-prop-virtual",
                "oper-status": "if-oper-state-ready",
                "phys-address": "3c:ec:ef:10:00:47",
                "ipv4": "192.0.2.2",
                "ipv4-subnet-mask": "255.255.255.0",
            },
        ]
    },
    (f"{_XE}lldp-oper", "lldp-entries"): {
        "lldp-intf-details": [
            {
                "if-name": "GigabitEthernet1/0/1",
                "lldp-neighbor-details": [
                    {
                        "chassis-id": "3cec.ef20.0000",
                        "port-id": "Eth1/48",
                        "system-name": "core1.example.com",
                    }
                ],
            }
        ]
    },
    (f"{_XE}cdp-oper", "cdp-neighbor-details"): {
        "cdp-neighbor-detail": [
            {
                "device-name": "core1.example.com(FDO0000X009)",
                "local-intf-name": "GigabitEthernet1/0/1",
                "port-id": "Ethernet1/48",
            }
        ]
    },
    (f"{_XE}vlan-oper", "vlans"): {
        "vlan": [{"id": 10, "name": "Office LAN"}, {"id": 1002, "name": "fddi-default"}]
    },
    (f"{_XE}matm-oper", "matm-oper-data"): {
        "matm-table": [
            {
                "vlan-id-number": 10,
                "matm-mac-entry": [
                    {
                        "vlan-id-number": 10,
                        "mac": "3c:ec:ef:30:00:01",
                        "mat-addr-type": "dynamic-addr",
                        "port": "Gi1/0/1",
                    },
                    {
                        "vlan-id-number": 10,
                        "mac": "3c:ec:ef:10:00:47",
                        "mat-addr-type": "static-addr",
                        "port": "Vl10",
                    },
                ],
            }
        ]
    },
    (f"{_XE}arp-oper", "arp-data"): {
        "arp-vrf": [
            {
                "vrf": "Default",
                "arp-entry": [
                    {
                        "address": "192.0.2.77",
                        "hardware": "3c:ec:ef:30:00:01",
                        "interface": "Vlan10",
                    }
                ],
            }
        ]
    },
}
OPENCONFIG: dict[tuple[str, str], object] = {
    ("openconfig-system", "system"): {
        "state": {"hostname": "leaf1", "software-version": "4.31.2F"}
    },
    ("openconfig-platform", "components"): {
        "component": [
            {
                "name": "Chassis",
                "state": {
                    "type": "openconfig-platform-types:CHASSIS",
                    "mfg-name": "Arista Networks",
                    "part-no": "DCS-7050SX3-48YC8",
                    "serial-no": "JPE0000X001",
                },
            },
            {
                "name": "PowerSupply1",
                "state": {
                    "type": "openconfig-platform-types:POWER_SUPPLY",
                    "part-no": "PWR-500AC-R",
                    "serial-no": "PSU0000X001",
                },
            },
        ]
    },
    ("openconfig-interfaces", "interfaces"): {
        "interface": [
            {
                "name": "Ethernet1",
                "state": {
                    "type": "iana-if-type:ethernetCsmacd",
                    "oper-status": "UP",
                    "description": "to the server",
                },
                "ethernet": {
                    "state": {
                        "hw-mac-address": "3c:ec:ef:a0:00:01",
                        "port-speed": "openconfig-if-ethernet:SPEED_10GB",
                    }
                },
                "subinterfaces": {
                    "subinterface": [
                        {"index": 0, "state": {"index": 0}},
                        {
                            "index": 30,
                            "state": {"index": 30, "oper-status": "UP"},
                            "vlan": {"match": {"single-tagged": {"state": {"vlan-id": 30}}}},
                            "ipv4": {
                                "addresses": {
                                    "address": [
                                        {
                                            "ip": "198.51.100.1",
                                            "state": {"ip": "198.51.100.1", "prefix-length": 24},
                                        }
                                    ]
                                },
                                "neighbors": {
                                    "neighbor": [
                                        {
                                            "ip": "198.51.100.7",
                                            "state": {
                                                "ip": "198.51.100.7",
                                                "link-layer-address": "3c:ec:ef:30:00:01",
                                            },
                                        }
                                    ]
                                },
                            },
                        },
                    ]
                },
            }
        ]
    },
    ("openconfig-lldp", "lldp"): {
        "interfaces": {
            "interface": [
                {
                    "name": "Ethernet1",
                    "neighbors": {
                        "neighbor": [
                            {
                                "id": "1",
                                "state": {
                                    "chassis-id": "3c:ec:ef:10:00:00",
                                    "port-id": "Gi1/0/2",
                                    "system-name": "sw1",
                                    "management-address": "192.0.2.2",
                                },
                            }
                        ]
                    },
                }
            ]
        }
    },
    ("openconfig-network-instance", "network-instances"): {
        "network-instance": [
            {
                "name": "default",
                "vlans": {"vlan": [{"vlan-id": 30, "state": {"vlan-id": 30, "name": "guests"}}]},
                "fdb": {
                    "mac-table": {
                        "entries": {
                            "entry": [
                                {
                                    "mac-address": "3c:ec:ef:30:00:01",
                                    "vlan": 30,
                                    "state": {"entry-type": "DYNAMIC"},
                                    "interface": {
                                        "interface-ref": {"state": {"interface": "Ethernet1"}}
                                    },
                                }
                            ]
                        }
                    }
                },
            }
        ]
    },
}
IETF: dict[tuple[str, str], object] = {
    ("ietf-system", "system"): {"hostname": "tor1"},
    ("ietf-hardware", "hardware"): {
        "component": [
            {
                "name": "chassis",
                "class": "iana-hardware:chassis",
                "mfg-name": "Dell EMC",
                "model-name": "S5248F-ON",
                "serial-num": "TH0000X001",
                "software-rev": "10.5.4",
            },
            {
                "name": "psu-1",
                "class": "iana-hardware:power-supply",
                "model-name": "PSU 750W",
                "serial-num": "PS0000X001",
            },
        ]
    },
    ("ietf-interfaces", "interfaces-state"): {
        "interface": [
            {
                "name": "ethernet1/1/1",
                "type": "iana-if-type:ethernetCsmacd",
                "oper-status": "up",
                "phys-address": "3c:ec:ef:d0:00:01",
                "speed": "25000000000",
            },
            {
                "name": "vlan10",
                "type": "iana-if-type:l2vlan",
                "oper-status": "up",
                "ipv4": {
                    "address": [{"ip": "192.0.2.8", "prefix-length": 24}],
                    "neighbor": [{"ip": "192.0.2.77", "link-layer-address": "3c:ec:ef:30:00:01"}],
                },
            },
        ]
    },
    ("ietf-interfaces", "interfaces"): {
        "interface": [{"name": "ethernet1/1/1", "description": "to the server", "enabled": True}]
    },
}
