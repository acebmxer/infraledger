"""Servers by what their management board tells, whether over Redfish or IPMI: the same words
for both, and the record that becomes of it."""

from __future__ import annotations

import ipaddress
from collections.abc import Iterable
from dataclasses import dataclass, field

from app.collectors.base import Listing, Neighbour, Observed, Part, Table
from app.collectors.values import (
    HYPERVISORS,
    mac,
    maker_key,
    real,
    serial_key,
    size_text,
    tells_apart,
)

SELF = "self"
# The kinds of part that it can list.
_KINDS = {"cpu", "memory", "disk", "port", "psu", "other"}


@dataclass
class Card:
    """A network port of the server."""

    name: str
    mac: str = ""
    # Empty where it does not say.
    state: str = ""
    # In Mb/s, or 0.
    speed: int = 0


@dataclass
class Told:
    name: str = ""
    maker: str = ""
    model: str = ""
    serial: str = ""
    device_type: str = "Server"
    asset_tag: str = ""
    os: str = ""
    firmware: str = ""
    # The ID in its mainboard, in every order of bytes that it may be told in elsewhere.
    ids: set[str] = field(default_factory=set)
    memory: int = 0
    # Added up from its modules.
    memory_exact: bool = False
    addresses: list[str] = field(default_factory=list)
    cards: list[Card] = field(default_factory=list)
    parts: list[Part] = field(default_factory=list)
    neighbours: list[Neighbour] = field(default_factory=list)
    # Of the management board itself.
    own_cards: list[str] = field(default_factory=list)
    own_addresses: list[str] = field(default_factory=list)
    facts: list[tuple[str, str]] = field(default_factory=list)
    tables: list[Table] = field(default_factory=list)
    # Kinds of part that it could not list this time.
    unread: set[str] = field(default_factory=set)
    # While a server is off, its board can have forgotten what is in it.
    off: bool = False


def counts(told: Told) -> list[tuple[str, int | None, str]]:
    """What the connection test lists: how much of each kind there is."""
    kinds = [part.kind for part in told.parts]
    rows = {table.title: len(table.rows) for table in told.tables}
    return [
        ("Maker, model and serial number", int(bool(told.model or told.serial)), ""),
        ("Processors", kinds.count("cpu"), ""),
        ("Memory modules", kinds.count("memory"), ""),
        ("Disks", kinds.count("disk"), ""),
        ("Network ports", len(told.cards), ""),
        ("Power supplies", kinds.count("psu"), ""),
        ("Other parts", kinds.count("other"), ""),
        ("Temperatures", rows.get("Temperatures", 0), ""),
    ]


def listing(where: str, told: Told, problems: Iterable[str] = ()) -> Listing:
    found = Listing(scopes={""}, problems=list(problems))
    found.complete = not found.problems
    found.objects.append(observe(where, told, found.complete))
    return found


def observe(where: str, told: Told, complete: bool = True) -> Observed:
    maker, model = real(told.maker), real(told.model)
    virtual = bool(HYPERVISORS.search(f"{maker} {model}"))
    kind = "vm" if virtual else "device"
    found = Observed(SELF, kind, told.name or where)
    macs = list(dict.fromkeys(card.mac for card in told.cards if card.mac))
    found.fields = {
        "name": found.name,
        "os": told.os,
        "ip_address": ", ".join(reachable(told.addresses)),
        "mac_address": ", ".join(macs),
        "memory": size_text(told.memory),
    }
    if told.memory:
        found.sizes["memory"] = told.memory
        if told.memory_exact:
            found.exact_sizes.add("memory")
    if not virtual:
        found.fields |= {
            "device_type": told.device_type,
            "manufacturer": maker,
            "model": model,
            "serial_number": real(told.serial),
            "asset_tag": real(told.asset_tag),
            "firmware": told.firmware,
        }
        found.identifiers.add(("serial", serial_key(maker, told.serial)))
        found.identifiers |= {("smbios", one) for one in told.ids}
    found.identifiers |= {("mac", one) for one in macs if tells_apart(one, kind)}
    # The board has a cable of its own, which leads to this server. It is no card of the
    # server's system, which does not know of it.
    found.identifiers |= {("board", one) for one in told.own_cards}
    found.identifiers = {(name, value) for name, value in found.identifiers if value}
    found.parts = list({part.key: part for part in told.parts}.values())
    found.parts += [
        Part(f"port:{card.name}", "port", card.name, details=card.mac) for card in told.cards
    ]
    # What is behind a RAID controller is hidden from the system.
    found.adds_parts = {"disk"}
    found.neighbours = [one for one in told.neighbours if not one.identifiers & found.identifiers]
    found.quiet_ports = {card.name for card in told.cards if card.state == "Down"}
    there = {part.kind for part in found.parts}
    found.keep_parts = told.unread - there
    if told.off:
        found.keep_parts |= _KINDS - there
    if told.off or not complete:
        found.keep_fields = {key for key, value in found.fields.items() if not value}
        found.keep_links = {"connected_to"}
    found.facts = [
        ("All addresses", ", ".join(told.addresses)),
        *told.facts,
        ("Address of the management board", ", ".join(told.own_addresses)),
        ("MAC address of the management board", ", ".join(told.own_cards)),
    ]
    ports = [(one.name, one.state, _speed(one.speed), one.mac) for one in told.cards]
    tables = [
        *told.tables,
        Table("Port status", ("Port", "State", "Speed", "MAC address"), ports),
        Table(
            "Neighbours",
            ("Port", "Neighbour", "Its port"),
            [(one.port, one.name, one.remote_port) for one in found.neighbours],
        ),
    ]
    found.tables = [table for table in tables if table.rows]
    return found


def usable(raw: str) -> str:
    """An IP address as it is written everywhere, or empty when it leads nowhere."""
    try:
        one = ipaddress.ip_address(raw.split("%")[0])
    except ValueError:
        return ""
    nowhere = one.is_unspecified or one.is_loopback or one.is_link_local
    return "" if nowhere else str(one)


def reachable(addresses: list[str]) -> list[str]:
    """IPv6 only without IPv4."""
    return [one for one in addresses if ":" not in one] or addresses


def own_cards(raw: Iterable[str]) -> list[str]:
    return list(dict.fromkeys(filter(None, map(mac, raw))))


def whole_name(maker: str, model: str) -> str:
    """Maker and model, without the maker twice."""
    first = maker_key(model)
    return model if maker_key(maker) == first else f"{maker} {model}".strip()


def _speed(speed: int) -> str:
    if not speed:
        return ""
    return f"{speed / 1000:g} Gb/s" if speed >= 1000 else f"{speed} Mb/s"
