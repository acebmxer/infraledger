"""Switches, routers and firewalls, whichever way they are read: what they told, in the same
words for all of them, and the record that becomes of it."""

from __future__ import annotations

import ipaddress
from collections.abc import Iterable
from dataclasses import dataclass, field

from app.collectors.base import Listing, Neighbour, Observed, Part, Table
from app.collectors.networks import Port, networks
from app.collectors.products import type_of_maker
from app.collectors.values import mac, made_up, real, serial_key, size_text, tells_apart

SELF = "self"
_MOST_ROWS = 5000


@dataclass
class Card:
    """One of its ports."""

    name: str
    mac: str = ""
    up: bool = False
    # In Mb/s, or 0.
    speed: int = 0
    words: str = ""
    # Exists only in software.
    soft: bool = False
    # Each with its mask: "192.0.2.5/24".
    addresses: list[str] = field(default_factory=list)
    vlan: int = 0
    parent: str = ""


@dataclass
class Told:
    """What a device told, in the same words for all of them."""

    name: str = ""
    maker: str = ""
    model: str = ""
    serial: str = ""
    os: str = ""
    firmware: str = ""
    device_type: str = ""
    # The address that the whole device goes by.
    base: str = ""
    cards: list[Card] = field(default_factory=list)
    parts: list[Part] = field(default_factory=list)
    neighbours: list[Neighbour] = field(default_factory=list)
    vlans: dict[int, str] = field(default_factory=dict)
    # (VLAN, MAC address, port)
    seen: list[tuple[str, str, str]] = field(default_factory=list)
    # (IP address, MAC address, port)
    arp: list[tuple[str, str, str]] = field(default_factory=list)
    # What it gave out as a DHCP server: (IP address, MAC address, name)
    leases: list[tuple[str, str, str]] = field(default_factory=list)

    def lease(self, address: str, card: str, name: str) -> None:
        if address and mac(card):
            self.leases.append((address, mac(card), name.strip().strip('"*')))

    # What only software that runs on any computer tells.
    processor: str = ""
    threads: int = 0
    memory: int = 0
    virtual: bool = False


def counts(told: Told) -> list[tuple[str, int | None, str]]:
    """What the connection test lists: how much of each kind there is."""
    return [
        ("Maker, model and serial number", int(bool(told.model or told.serial)), ""),
        ("Network ports", sum(not card.soft for card in told.cards), ""),
        ("Hardware parts", len(told.parts), ""),
        ("Neighbours", len(told.neighbours), ""),
        ("VLANs", len(told.vlans), ""),
        ("MAC addresses seen", len(told.seen), ""),
        ("IP addresses seen", len(told.arp), ""),
        ("DHCP leases", len(told.leases), ""),
    ]


def listing(where: str, told: Told, problems: Iterable[str] = (), *, nets: bool = True) -> Listing:
    """``problems``: what could not be read this time, so what is recorded of it stays.
    ``nets``: whether its ports and VLANs were read, without which its networks are half told."""
    found = Listing(scopes={""}, problems=list(problems))
    found.complete = not found.problems
    found.objects.append(observe(where, told, found.complete))
    if nets:
        ports = [
            Port(one.name, one.addresses, one.vlan, one.words, one.parent) for one in told.cards
        ]
        found.objects += networks(SELF, ports, told.vlans)
    return found


def observe(where: str, told: Told, complete: bool = True) -> Observed:
    name = told.name or where
    real_ports = [card for card in told.cards if not card.soft]
    macs = list(dict.fromkeys(card.mac for card in real_ports if card.mac))
    # With only addresses that software chose, this is no physical device.
    virtual = told.virtual or bool(macs) and all(map(made_up, macs))
    kind = "vm" if virtual else "device"
    found = Observed(SELF, kind, name)
    found.fields = {
        "name": name,
        "os": told.os,
        "ip_address": ", ".join(_reachable(told.cards)),
        "mac_address": told.base or ", ".join(macs),
    }
    if told.memory:
        found.fields["memory"], found.sizes["memory"] = size_text(told.memory), told.memory
    if virtual:
        found.fields["cpus"] = str(told.threads or "")
    else:
        found.fields |= {
            "device_type": told.device_type or type_of_maker(told.maker, told.model),
            "manufacturer": told.maker,
            "model": told.model,
            "serial_number": real(told.serial),
            "firmware": told.firmware,
        }
        if serial := serial_key(told.maker, told.serial):
            found.identifiers.add(("serial", serial))
        if told.processor:
            threads = f"{told.threads} threads" if told.threads else ""
            found.parts.append(Part("cpu:1", "cpu", "1", model=told.processor, details=threads))
    found.identifiers |= {("mac", one) for one in (told.base, *macs) if tells_apart(one, kind)}
    found.parts += [
        part for part in told.parts if not told.serial or part.serial_number != told.serial
    ]
    several = len(macs) > 1 or len(real_ports) == 1
    for card in real_ports:
        details = ", ".join(filter(None, [card.mac if several else "", card.words]))
        found.parts.append(Part(f"port:{card.name}", "port", card.name, details=details))
    found.neighbours = [one for one in told.neighbours if not one.identifiers & found.identifiers]
    found.quiet_ports = {card.name for card in told.cards if not card.up}
    if not complete:
        found.keep_parts |= {"port", "psu", "other", "transceiver"} - {p.kind for p in found.parts}
        found.keep_fields |= {key for key, value in found.fields.items() if not value}
        found.keep_links.add("connected_to")
    tables = [
        Table(
            "Neighbours",
            ("Port", "Neighbour", "Its port"),
            [(one.port, one.name, one.remote_port) for one in found.neighbours],
        ),
        Table(
            "Port status",
            ("Port", "State", "Speed", "Description", "MAC address"),
            [
                (one.name, "Up" if one.up else "Down", _speed(one), one.words, one.mac)
                for one in real_ports
            ],
        ),
        Table("VLANs", ("VLAN", "Name"), [(str(n), told.vlans[n]) for n in sorted(told.vlans)]),
        Table("MAC addresses seen", ("VLAN", "MAC address", "Port"), told.seen[:_MOST_ROWS]),
        Table("IP addresses seen", ("IP address", "MAC address", "Port"), told.arp[:_MOST_ROWS]),
        Table("DHCP leases", ("IP address", "MAC address", "Name"), told.leases[:_MOST_ROWS]),
    ]
    found.tables = [table for table in tables if table.rows]
    return found


def _reachable(cards: list[Card]) -> list[str]:
    """The addresses of the device. IPv6 only without IPv4."""
    found: dict[int, list[str]] = {4: [], 6: []}
    for raw in (one for card in cards for one in card.addresses):
        try:
            address = ipaddress.ip_interface(raw).ip
        except ValueError:
            continue
        local = address.is_loopback or address.is_link_local
        if not (address.version == 6 and local) and str(address) not in found[address.version]:
            found[address.version].append(str(address))
    return found[4] or found[6]


def _speed(card: Card) -> str:
    if not (card.up and card.speed):
        return ""
    return f"{card.speed / 1000:g} Gb/s" if card.speed >= 1000 else f"{card.speed} Mb/s"


def neighbour(
    port: str, name: str, remote: str, *ids: str, serial: str = "", address: str = ""
) -> Neighbour | None:
    """``ids``: what it goes by, of which only MAC addresses say which device it is."""
    found = {("mac", mac(one)) for one in ids if mac(one)}
    if serial:
        found.add(("serial", serial))
    shown = name or next((value for _, value in sorted(found)), "")
    # A network card without a name for its port gives its address in that place.
    remote = "" if mac(remote) else remote
    return Neighbour(port, shown, remote, frozenset(found), address) if port and shown else None
