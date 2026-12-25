"""The standard data models of network equipment (YANG), as NETCONF and RESTCONF give them.

Every detail has a list of places it can come from: a maker's own model, OpenConfig's and
the IETF's. The first that a device fills in is used. Another place is another entry in
``DETAILS``.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Collection, Iterator, Mapping
from dataclasses import dataclass, field
from typing import Any, Protocol

from app.collectors.base import Part
from app.collectors.cli_systems import SOFT, each_once, masked
from app.collectors.equipment import Card, Told, neighbour
from app.collectors.values import mac, maker_key, real
from app.collectors.web import Unavailable


@dataclass(frozen=True)
class Place:
    """One part of a model, which is asked for as a whole."""

    module: str
    namespace: str
    # From the top down to what is asked for.
    path: tuple[str, ...]
    # Places of the same family go together. Another family is not asked for what one has told.
    family: str
    fill: Callable[[Told, Any], None]
    # Only these branches of the entries in it, where the rest would be too much.
    only: tuple[str, ...] = ()


class Device(Protocol):
    """What NETCONF and RESTCONF have in common."""

    # The models it says it has, or none when it does not say.
    modules: Collection[str]

    def get(self, place: Place) -> Any:
        """What is there now, without the names of models before each word, or None."""


# ---- finding the way in what they answer ----


def at(node: Any, *path: str) -> Any:
    for name in path:
        node = node.get(name) if isinstance(node, dict) else None
    return node


def each(node: Any, *path: str) -> list[dict[str, Any]]:
    """The entries of a list. In XML, a list of one looks like no list."""
    found = at(node, *path)
    found = found if isinstance(found, list) else [found]
    return [one for one in found if isinstance(one, dict)]


def word(node: Any, *path: str) -> str:
    found = at(node, *path)
    if isinstance(found, bool) or not isinstance(found, str | int | float):
        return ""
    return str(found).strip()


def kind(node: Any, *path: str) -> str:
    """A word from a list of the model, without the name of the model before it."""
    return word(node, *path).rpartition(":")[2]


def number(node: Any, *path: str) -> int:
    found = word(node, *path)
    return int(found) if found.isdecimal() else 0


def _soft(name: str, sort: str) -> bool:
    """Whether a port exists only in software. ``sort``: what the model says it is."""
    if sort and not re.search(r"ethernet|gigabit|fast", sort, re.IGNORECASE):
        return True
    return bool(SOFT.fullmatch(name)) and not re.match(r"(mgmt|management)\d", name, re.I)


# ---- Cisco IOS XE ----


def _xe_host(told: Told, node: Any) -> None:
    told.name = word(node)


def _xe_hardware(told: Told, node: Any) -> None:
    told.maker = "Cisco"
    data = at(node, "device-hardware")
    about = word(data, "device-system-data", "software-version")
    if version := re.search(r"Version ([^\s,]+)", about):
        told.os, told.firmware = f"IOS XE {version[1]}", version[1]
    sorts = {"hw-type-pem": "psu", "hw-type-transceiver": "transceiver"}
    for row in each(data, "device-inventory"):
        sort, serial = kind(row, "hw-type"), real(word(row, "serial-number"))
        model, name = real(word(row, "part-number")), word(row, "dev-name")
        if sort == "hw-type-chassis" and not told.model:
            told.model, told.serial = model, serial
        elif serial and serial != told.serial:
            words = word(row, "hw-description")
            key, name = f"part:{name}:{serial}", name or words
            told.parts.append(Part(key, sorts.get(sort, "other"), name, model, serial, words))


def _xe_ports(told: Told, node: Any) -> None:
    for row in each(node, "interface"):
        name = word(row, "name")
        card = Card(name, soft=_soft(name, kind(row, "interface-type")))
        card.up = kind(row, "oper-status") == "if-oper-state-ready"
        card.mac = mac(word(row, "bia-address")) or mac(word(row, "phys-address"))
        card.words = word(row, "description")
        card.speed = number(row, "speed") // 1_000_000
        if own := masked(word(row, "ipv4"), word(row, "ipv4-subnet-mask")):
            card.addresses.append(own)
        told.cards.append(card)


def _xe_lldp(told: Told, node: Any) -> None:
    found = []
    for port in each(node, "lldp-intf-details"):
        for row in each(port, "lldp-neighbor-details"):
            remote, words = word(row, "port-id"), word(row, "port-desc")
            remote = words or remote if mac(remote) else remote
            who = word(row, "system-name")
            found.append(neighbour(word(port, "if-name"), who, remote, word(row, "chassis-id")))
    told.neighbours = each_once(told.neighbours, found)


def _xe_cdp(told: Told, node: Any) -> None:
    found = []
    for row in each(node, "cdp-neighbor-detail"):
        # A Nexus puts its serial number behind its name.
        who = re.sub(r"\(\w+\)$", "", word(row, "device-name"))
        port = word(row, "local-intf-name")
        found.append(neighbour(port, who, word(row, "port-id"), word(row, "device-name")))
    told.neighbours = each_once(told.neighbours, found)


def _xe_vlans(told: Told, node: Any) -> None:
    for row in each(node, "vlan"):
        # 1002 to 1005 are for networks of the past; every switch lists them.
        if (tag := number(row, "id")) and not 1002 <= tag <= 1005:
            told.vlans[tag] = word(row, "name")


def _xe_seen(told: Told, node: Any) -> None:
    for table in each(node, "matm-table"):
        for row in each(table, "matm-mac-entry"):
            card, port = mac(word(row, "mac")), word(row, "port")
            if card and port and "static" not in kind(row, "mat-addr-type").lower():
                told.seen.append((word(row, "vlan-id-number"), card, port))


def _xe_arp(told: Told, node: Any) -> None:
    for vrf in each(node, "arp-vrf"):
        # Newer versions have the second and mark the first as old.
        for row in each(vrf, "arp-entry") or each(vrf, "arp-oper"):
            if card := mac(word(row, "hardware")):
                told.arp.append((word(row, "address"), card, word(row, "interface")))


# ---- OpenConfig ----


def _oc_system(told: Told, node: Any) -> None:
    told.name = word(node, "hostname")
    told.firmware = told.firmware or word(node, "software-version")


_OC_PARTS = {"POWER_SUPPLY": "psu", "TRANSCEIVER": "transceiver"}


def _oc_hardware(told: Told, node: Any) -> None:
    for row in each(node, "component"):
        state = at(row, "state")
        sort, serial = kind(state, "type"), real(word(state, "serial-no"))
        name = word(row, "name") or word(state, "name")
        model = real(word(state, "part-no")) or real(word(state, "model-name"))
        version = word(state, "software-version")
        words = word(state, "description")
        if sort == "TRANSCEIVER" and not serial:
            more = at(row, "transceiver", "state")
            serial, model = real(word(more, "serial-no")), real(word(more, "vendor-part"))
            words = words or word(more, "vendor")
        if sort == "CHASSIS" and not told.serial:
            told.model = real(word(state, "model-name")) or model
            told.serial, told.maker = serial, told.maker or real(word(state, "mfg-name"))
        if sort in ("CHASSIS", "OPERATING_SYSTEM"):
            told.firmware = told.firmware or version
        elif serial:
            key = f"part:{name}:{serial}"
            told.parts.append(Part(key, _OC_PARTS.get(sort, "other"), name, model, serial, words))


def _oc_addresses(told: Told, card: Card, node: Any) -> None:
    for version in ("ipv4", "ipv6"):
        for row in each(node, version, "addresses", "address"):
            size = word(row, "state", "prefix-length")
            if size and (own := masked(word(row, "state", "ip") or word(row, "ip"), size)):
                card.addresses.append(own)
        for row in each(node, version, "neighbors", "neighbor") if version == "ipv4" else ():
            if other := mac(word(row, "state", "link-layer-address")):
                told.arp.append((word(row, "state", "ip") or word(row, "ip"), other, card.name))


def _oc_ports(told: Told, node: Any) -> None:
    for row in each(node, "interface"):
        name, wired = word(row, "name"), at(row, "ethernet", "state")
        card = Card(name, soft=_soft(name, kind(row, "state", "type")))
        card.up = word(row, "state", "oper-status") == "UP"
        card.words = word(row, "state", "description")
        card.mac = mac(word(wired, "hw-mac-address")) or mac(word(wired, "mac-address"))
        # Such as SPEED_10GB or SPEED_100MB.
        if speed := re.match(r"SPEED_(\d+)([MG])B", kind(wired, "port-speed")):
            card.speed = int(speed[1]) * (1000 if speed[2] == "G" else 1)
        told.cards.append(card)
        _oc_addresses(told, card, at(row, "routed-vlan"))
        for unit in each(row, "subinterfaces", "subinterface"):
            index = word(unit, "index") or word(unit, "state", "index")
            if index in ("", "0"):
                _oc_addresses(told, card, unit)
                continue
            inner = Card(f"{name}.{index}", soft=True, parent=name)
            inner.up = word(unit, "state", "oper-status") == "UP"
            inner.words = word(unit, "state", "description")
            inner.vlan = number(
                unit, "vlan", "match", "single-tagged", "state", "vlan-id"
            ) or number(unit, "vlan", "state", "vlan-id")
            _oc_addresses(told, inner, unit)
            told.cards.append(inner)


def _oc_lldp(told: Told, node: Any) -> None:
    found = []
    for port in each(node, "interface"):
        for row in each(port, "neighbors", "neighbor"):
            state = at(row, "state")
            remote, words = word(state, "port-id"), word(state, "port-description")
            remote = words or remote if mac(remote) else remote
            who, chassis = word(state, "system-name"), word(state, "chassis-id")
            address = word(state, "management-address")
            address = "" if ":" in address else address
            found.append(neighbour(word(port, "name"), who, remote, chassis, address=address))
    told.neighbours = each_once(found)


def _oc_vlans(told: Told, node: Any) -> None:
    for net in each(node, "network-instance"):
        for row in each(net, "vlans", "vlan"):
            if tag := number(row, "vlan-id") or number(row, "state", "vlan-id"):
                told.vlans[tag] = word(row, "state", "name")


def _oc_seen(told: Told, node: Any) -> None:
    for net in each(node, "network-instance"):
        for row in each(net, "fdb", "mac-table", "entries", "entry"):
            card = mac(word(row, "mac-address"))
            port = word(row, "interface", "interface-ref", "state", "interface")
            if card and port and word(row, "state", "entry-type") != "STATIC":
                told.seen.append((word(row, "vlan"), card, port))


# ---- IETF ----


def _ietf_host(told: Told, node: Any) -> None:
    told.name = word(node)


_IETF_PARTS = {"power-supply": "psu"}


def _ietf_hardware(told: Told, node: Any) -> None:
    for row in each(node, "component"):
        sort, serial = kind(row, "class"), real(word(row, "serial-num"))
        model, version = real(word(row, "model-name")), word(row, "software-rev")
        if sort == "chassis" and not told.serial:
            told.model, told.serial, told.firmware = model, serial, told.firmware or version
            told.maker = told.maker or real(word(row, "mfg-name"))
        elif serial and serial != told.serial:
            name, words = word(row, "name"), word(row, "description")
            key = f"part:{name}:{serial}"
            told.parts.append(Part(key, _IETF_PARTS.get(sort, "other"), name, model, serial, words))


def _ietf_ports(told: Told, node: Any) -> None:
    """Older versions keep the state and the settings apart, so this can come twice."""
    cards = {card.name: card for card in told.cards}
    for row in each(node, "interface"):
        name = word(row, "name")
        card = cards.get(name)
        if card is None:
            told.cards.append(card := Card(name, soft=_soft(name, kind(row, "type"))))
        card.up |= word(row, "oper-status") == "up"
        card.mac = card.mac or mac(word(row, "phys-address"))
        card.words = card.words or word(row, "description")
        card.speed = card.speed or number(row, "speed") // 1_000_000
        for version in ("ipv4", "ipv6"):
            for one in each(row, version, "address"):
                size = word(one, "prefix-length") or word(one, "netmask")
                own = masked(word(one, "ip"), size) if size else ""
                if own and own not in card.addresses:
                    card.addresses.append(own)
        for one in each(row, "ipv4", "neighbor"):
            line = (word(one, "ip"), mac(word(one, "link-layer-address")), name)
            if line[1] and line not in told.arp:
                told.arp.append(line)


# ---- all of it ----


def _xe(module: str, *path: str, fill: Callable[[Told, Any], None]) -> Place:
    name = f"Cisco-IOS-XE-{module}"
    return Place(name, f"http://cisco.com/ns/yang/{name}", path, "xe", fill)


def _oc(module: str, *path: str, fill: Callable[[Told, Any], None], only=()) -> Place:
    where = f"http://openconfig.net/yang/{module}"
    return Place(f"openconfig-{module}", where, path, "openconfig", fill, only)


def _ietf(module: str, *path: str, fill: Callable[[Told, Any], None]) -> Place:
    where = f"urn:ietf:params:xml:ns:yang:ietf-{module}"
    return Place(f"ietf-{module}", where, path, "ietf", fill)


@dataclass(frozen=True)
class Detail:
    what: str
    there: Callable[[Told], Any]
    places: tuple[Place, ...]
    # Its networks cannot be listed without it.
    nets: bool = False


_NETS = ("name", "vlans", "fdb")
DETAILS = (
    Detail(
        "Maker, model and parts",
        lambda told: told.serial or told.model,
        (
            _xe("device-hardware-oper", "device-hardware-data", fill=_xe_hardware),
            _oc("platform", "components", fill=_oc_hardware),
            _ietf("hardware", "hardware", fill=_ietf_hardware),
        ),
    ),
    Detail(
        "Name",
        lambda told: told.name,
        (
            _xe("native", "native", "hostname", fill=_xe_host),
            _oc("system", "system", "state", fill=_oc_system),
            _ietf("system", "system", "hostname", fill=_ietf_host),
        ),
    ),
    Detail(
        "Network ports",
        lambda told: told.cards,
        (
            _xe("interfaces-oper", "interfaces", fill=_xe_ports),
            _oc("interfaces", "interfaces", fill=_oc_ports),
            _ietf("interfaces", "interfaces-state", fill=_ietf_ports),
            _ietf("interfaces", "interfaces", fill=_ietf_ports),
        ),
        nets=True,
    ),
    Detail(
        "Neighbours",
        lambda told: told.neighbours,
        (
            _xe("lldp-oper", "lldp-entries", fill=_xe_lldp),
            _xe("cdp-oper", "cdp-neighbor-details", fill=_xe_cdp),
            _oc("lldp", "lldp", "interfaces", fill=_oc_lldp),
        ),
    ),
    Detail(
        "VLANs",
        lambda told: told.vlans,
        (
            _xe("vlan-oper", "vlans", fill=_xe_vlans),
            _oc("network-instance", "network-instances", fill=_oc_vlans, only=_NETS),
        ),
        nets=True,
    ),
    Detail(
        "MAC addresses seen",
        lambda told: told.seen,
        (
            _xe("matm-oper", "matm-oper-data", fill=_xe_seen),
            _oc("network-instance", "network-instances", fill=_oc_seen, only=_NETS),
        ),
    ),
    Detail(
        "IP addresses seen",
        lambda told: told.arp,
        (_xe("arp-oper", "arp-data", fill=_xe_arp),),
    ),
)


@dataclass
class Read:
    """What a device told, and what of it could not be read."""

    told: Told = field(default_factory=Told)
    failed: dict[str, str] = field(default_factory=dict)
    half: bool = False
    # The models that told something.
    used: list[str] = field(default_factory=list)


# By a word in the names of its models: the maker, and the system where that is certain.
_SIGNS = (
    ("Cisco-IOS-XR", "Cisco", "IOS XR"),
    ("Cisco-NX-OS", "Cisco", "NX-OS"),
    ("Cisco-IOS-XE", "Cisco", "IOS XE"),
    ("arista", "Arista", "EOS"),
    ("junos", "Juniper", "Junos"),
    ("huawei", "Huawei", "VRP"),
    ("nokia", "Nokia", ""),
    ("dell", "Dell", ""),
)
_ONLY_SYSTEM = {"arista": "EOS", "juniper": "Junos"}


def ask(device: Device) -> Read:
    found = Read()
    told = found.told
    known: dict[tuple[str, tuple[str, ...]], Any] = {}
    broken: dict[tuple[str, tuple[str, ...]], str] = {}
    for detail in DETAILS:
        family = ""
        for place in _worth_asking(detail, device.modules):
            if family and place.family != family:
                continue
            key = (place.module, place.path)
            if key not in known:
                try:
                    known[key] = device.get(place)
                except Unavailable as exc:
                    known[key], broken[key] = None, str(exc)
            if key in broken:
                found.failed[detail.what] = broken[key]
            if known[key] is None:
                continue
            place.fill(told, known[key])
            if detail.there(told):
                family = place.family
                found.used += [place.module] if place.module not in found.used else []
        if detail.there(told):
            found.failed.pop(detail.what, None)
        elif detail.nets and detail.what in found.failed:
            found.half = True
    _name_system(told, [*device.modules, *found.used])
    return found


def _worth_asking(detail: Detail, modules: Collection[str]) -> Iterator[Place]:
    # What a device says it has can leave out some, but never a whole kind of model.
    listed = [place for place in detail.places if place.module in modules]
    yield from listed or detail.places


def _name_system(told: Told, modules: list[str]) -> None:
    by = next((one for one in _SIGNS if any(one[0] in name for name in modules)), None)
    names = {maker_key(maker): maker for _, maker, _ in _SIGNS}
    told.maker = names.get(maker_key(told.maker), told.maker) or (by[1] if by else "")
    if not told.os:
        same = by and by[1] == told.maker
        name = _ONLY_SYSTEM.get(maker_key(told.maker), by[2] if same else "")
        told.os = f"{name} {told.firmware}".strip() if name else ""


def plain(name: str) -> str:
    """Without the name of the model before it."""
    return name.rpartition(":")[2]


def without_models(node: Any) -> Any:
    """What RESTCONF gives, with the names as NETCONF has them."""
    if isinstance(node, Mapping):
        return {plain(name): without_models(value) for name, value in node.items()}
    return [without_models(one) for one in node] if isinstance(node, list) else node
