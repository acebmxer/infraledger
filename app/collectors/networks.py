"""The networks a device is in or has, the same whichever way it is read."""

from __future__ import annotations

import ipaddress
import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field

from app.collectors.base import Observed
from app.collectors.values import INSIDE

# The port of a switch or router that is the device's own end of a VLAN, such as Vlan10.
_VLAN_PORT = re.compile(r"(?:vlan|vl|irb|ve)[ ._-]?(\d{1,4})", re.IGNORECASE)


@dataclass
class Port:
    name: str
    # Each with its mask: "192.0.2.5/24".
    addresses: list[str] = field(default_factory=list)
    vlan: int = 0
    # What a person called it there.
    words: str = ""
    # The port that a VLAN is on.
    parent: str = ""
    # The ports of a bridge.
    members: list[str] = field(default_factory=list)
    mtu: int = 0


def networks(device: str, ports: Iterable[Port], vlans: Mapping[int, str]) -> list[Observed]:
    """One for each VLAN, and for each port, bridge or bond with an address. ``device``: the
    external ID of what has them. ``vlans``: the list of a switch, number and name."""
    ports = [port for port in ports if port.name and not INSIDE.match(port.name)]
    tags = {port.name: port.vlan if 0 < port.vlan <= 4094 else 0 for port in ports}
    ends: dict[int, Port] = {}
    found = []
    for port in ports:
        told = _VLAN_PORT.fullmatch(port.name)
        if told and int(told[1]) in vlans:
            ends[int(told[1])] = port
            continue
        tag = tags[port.name]
        if not tag and port.members:
            # A bridge on a VLAN is in that VLAN.
            through = {tags.get(one, 0) for one in port.members}
            tag = through.pop() if len(through) == 1 else 0
        found += _each(device, port.name, port.words or port.name, tag, port)
    for number, name in sorted(vlans.items()):
        end = ends.get(number)
        found += _each(device, f"vlan:{number}", name or f"VLAN {number}", number, end)
    return found


def _each(device: str, key: str, name: str, tag: int, port: Port | None) -> list[Observed]:
    ranges = _ranges(port.addresses) if port else {}
    if not (tag or ranges):
        return []
    found = []
    # In a fixed order, so that every way and every reading gives the first the same ID.
    for number, (subnet, addresses) in enumerate(sorted(ranges.items()) or [("", [])]):
        one = Observed(f"network:{key}" + (f":{subnet}" if number else ""), "network", name)
        one.links = {("connected_to", device)}
        one.fields = {"name": name, "vlan": str(tag or ""), "subnet": subnet}
        one.facts = [
            ("Port", port.name if port else ""),
            ("On port", port.parent if port else ""),
            ("Address of the device", ", ".join(addresses)),
            ("MTU", str(port.mtu or "") if port else ""),
        ]
        found.append(one)
    return found


def _ranges(addresses: list[str]) -> dict[str, list[str]]:
    """The ranges with the addresses in them. IPv6 only without IPv4."""
    found: dict[int, dict[str, list[str]]] = {4: {}, 6: {}}
    for raw in addresses:
        try:
            one = ipaddress.ip_interface(raw)
        except ValueError:
            continue
        # A range of one address is an extra address or a tunnel, and no network.
        alone = one.network.prefixlen == one.max_prefixlen
        if alone or one.ip.is_loopback or one.ip.is_link_local or one.ip.is_unspecified:
            continue
        inside = found[one.version].setdefault(str(one.network), [])
        if str(one.ip) not in inside:
            inside.append(str(one.ip))
    return found[4] or found[6]
