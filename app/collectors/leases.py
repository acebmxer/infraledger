"""The addresses that a DHCP server gave out, from the files that it keeps them in."""

from __future__ import annotations

import csv
import datetime as dt
import re

from app.collectors.values import mac

_MOST = 5000
# (IP address, MAC address, name)
Lease = tuple[str, str, str]


def read(words: str, now: dt.datetime | None = None) -> list[Lease]:
    """``words``: each file behind a line with ``==`` and its name. Without those that ended."""
    clock = (now or dt.datetime.now(dt.UTC)).timestamp()
    found: dict[str, Lease] = {}
    for piece in re.split(r"^== ", words, flags=re.MULTILINE)[1:]:
        name, _, text = piece.partition("\n")
        if name.endswith(".csv"):
            each = _kea(text, clock)
        else:
            each = _isc(text, clock) if name.endswith("dhcpd.leases") else _dnsmasq(text, clock)
        found |= {one[0]: one for one in each if one[1]}
    return sorted(found.values(), key=lambda one: tuple(map(int, one[0].split("."))))[:_MOST]


_IPV4 = re.compile(r"\d{1,3}(\.\d{1,3}){3}")


def _over(ends: str, clock: float) -> bool:
    """0 is for ever."""
    return ends.isdigit() and 0 < int(ends) < clock


def _dnsmasq(text: str, clock: float) -> list[Lease]:
    found = []
    for line in text.splitlines():
        row = line.split()
        if len(row) >= 4 and _IPV4.fullmatch(row[2]) and not _over(row[0], clock):
            found.append((row[2], mac(row[1]), "" if row[3] == "*" else row[3]))
    return found


def _isc(text: str, clock: float) -> list[Lease]:
    """The file only grows: what it says last about an address counts."""
    found: dict[str, Lease] = {}
    for piece in re.split(r"^lease ", text, flags=re.MULTILINE)[1:]:
        address, _, rest = piece.partition(" {\n")
        inside, end, _ = rest.partition("\n}")
        if not end or not _IPV4.fullmatch(address):
            continue
        card = re.search(r"^[ \t]*hardware ethernet ([0-9a-fA-F:]+);", inside, re.MULTILINE)
        name = re.search(r'^[ \t]*client-hostname "([^"]*)";', inside, re.MULTILINE)
        ends = re.search(r"^[ \t]*ends \d (\d+/\d+/\d+ \d+:\d+:\d+);", inside, re.MULTILINE)
        found.pop(address, None)
        if ends:
            try:
                until = dt.datetime.strptime(f"{ends[1]} +0000", "%Y/%m/%d %H:%M:%S %z")
            except ValueError:
                continue
            if until.timestamp() < clock:
                continue
        if card and re.search(r"^[ \t]*binding state active;", inside, re.MULTILINE):
            found[address] = (address, mac(card[1]), name[1] if name else "")
    return list(found.values())


def _kea(text: str, clock: float) -> list[Lease]:
    """This file only grows too, until it is tidied up."""
    found: dict[str, Lease] = {}
    for row in csv.DictReader(text.splitlines()):
        address = row.get("address") or ""
        if not _IPV4.fullmatch(address):
            continue
        found.pop(address, None)
        # State 0 is in use. One that was given back has no time left.
        over = row.get("valid_lifetime") == "0" or _over(row.get("expire") or "", clock)
        if row.get("state", "0") == "0" and not over:
            card = mac(row.get("hwaddr") or "")
            found[address] = (address, card, (row.get("hostname") or "").rstrip("."))
    return list(found.values())
