"""DNS as Active Directory keeps it: zones and records in Microsoft's own binary form.

The layouts are described in Microsoft's open specification MS-DNSP, section 2.3.
"""

from __future__ import annotations

import datetime as dt
import ipaddress
import struct
from dataclasses import dataclass

_TYPES = {1: "A", 2: "NS", 5: "CNAME", 6: "SOA", 12: "PTR", 13: "HINFO", 15: "MX", 16: "TXT"}
_TYPES |= {17: "RP", 24: "SIG", 25: "KEY", 28: "AAAA", 29: "LOC", 33: "SRV", 35: "NAPTR"}
_TYPES |= {39: "DNAME", 43: "DS", 46: "RRSIG", 47: "NSEC", 48: "DNSKEY", 49: "DHCID"}
_TYPES |= {50: "NSEC3", 51: "NSEC3PARAM", 52: "TLSA", 65281: "WINS", 65282: "WINS-R"}
# What signing a zone adds by itself, renewed all the time.
MADE_BY_SIGNING = {"SIG", "RRSIG", "NSEC", "NSEC3", "NSEC3PARAM"}
_HOURS_FROM = dt.datetime(1601, 1, 1, tzinfo=dt.UTC)


@dataclass(frozen=True)
class Record:
    type: str
    value: str
    # The day it was last renewed by the device that registered it. None: made by hand.
    renewed: dt.date | None


def _name(data: bytes, at: int) -> tuple[str, int]:
    """A name as length, number of labels, and the labels. Returns it and where it ends."""
    size, labels = data[at], data[at + 1]
    end, at = at + 2 + size, at + 2
    found = []
    for _ in range(labels):
        length = data[at]
        found.append(data[at + 1 : at + 1 + length].decode("utf-8", "replace"))
        at += 1 + length
    return ".".join(found) + ".", end


def _value(kind: int, data: bytes) -> str:
    match kind:
        case 1:
            return str(ipaddress.IPv4Address(data[:4]))
        case 28:
            return str(ipaddress.IPv6Address(data[:16]))
        case 2 | 5 | 12 | 39:
            return _name(data, 0)[0]
        case 15:
            return f"{int.from_bytes(data[:2], 'big')} {_name(data, 2)[0]}"
        case 33:
            priority, weight, port = struct.unpack_from(">3H", data)
            return f"{priority} {weight} {port} {_name(data, 6)[0]}"
        case 6:
            server, at = _name(data, 20)
            return f"{server} {_name(data, at)[0]}"
        case 13 | 16:
            found, at = [], 0
            while at < len(data):
                found.append(data[at + 1 : at + 1 + data[at]].decode("utf-8", "replace"))
                at += 1 + data[at]
            return " ".join(f'"{piece}"' for piece in found)
    return data.hex()


def parse_record(raw: bytes) -> Record | None:
    """One value of the attribute dnsRecord; None for what marks a deleted name, and for
    what is damaged."""
    try:
        size, kind = struct.unpack_from("<HH", raw)
        hours = struct.unpack_from("<I", raw, 20)[0]
        if kind == 0 or len(raw) < 24 + size:
            return None
        value = _value(kind, raw[24 : 24 + size])
        renewed = (_HOURS_FROM + dt.timedelta(hours=hours)).date() if hours else None
    except (struct.error, IndexError, ValueError, OverflowError):
        return None
    return Record(_TYPES.get(kind, f"TYPE{kind}"), value, renewed)


# ---- a zone's own settings ----

_ZONE_TYPES = {1: "Primary", 2: "Secondary", 3: "Stub", 4: "Conditional forwarder"}
_UPDATES = {0: "None", 1: "Nonsecure and secure", 2: "Secure only"}


def _addresses(kind: int, data: bytes) -> list[str]:
    if kind == 0x81:
        count = struct.unpack_from("<I", data)[0]
        return [str(ipaddress.IPv4Address(data[4 + 4 * n : 8 + 4 * n])) for n in range(count)]
    found = []
    for n in range(struct.unpack_from("<I", data, 4)[0]):
        one = data[32 + 64 * n : 96 + 64 * n]
        if struct.unpack_from("<H", one)[0] == 2:
            found.append(str(ipaddress.IPv4Address(one[4:8])))
        else:
            found.append(str(ipaddress.IPv6Address(one[8:24])))
    return found


@dataclass
class ZoneSettings:
    type: str = "Primary"
    updates: str = ""
    # Whether old records that devices registered are cleaned up, and after how long.
    ageing: str = ""
    servers: tuple[str, ...] = ()


def parse_zone(properties: list[bytes]) -> ZoneSettings:
    """The values of the attribute dNSProperty."""
    found = ZoneSettings()
    ageing, hours = False, {}
    for raw in properties:
        try:
            size, _, _, _, kind = struct.unpack_from("<5I", raw)
            data = raw[20 : 20 + size]
            number = int.from_bytes(data[:4], "little")
            if not data:
                continue
            if kind == 0x01:
                found.type = _ZONE_TYPES.get(number, f"Type {number}")
            elif kind == 0x02:
                found.updates = _UPDATES.get(data[0], "")
            elif kind in (0x10, 0x20):
                hours[kind] = number
            elif kind == 0x40:
                ageing = bool(number)
            elif kind in (0x81, 0x91):
                found.servers = tuple(_addresses(kind, data)) or found.servers
        except (struct.error, IndexError, ValueError):
            continue
    if found.type == "Primary":
        days = sum(hours.values()) / 24
        found.ageing = f"Removed after {days:g} days" if ageing else "Kept"
    else:
        found.updates = ""
    return found
