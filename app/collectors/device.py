"""A device in every way it offers: each is read, and what they tell becomes one record.

- Every detail comes from the best way that tells it (``Way.rank``), and what that one
  lacks from the next. Nothing is there twice.
- A way that does not answer this time counts with what it told last, so nothing seems to
  disappear because of it.
- Ways that turn out to show different devices are never mixed.
- The ways are read one after the other, each with one connection and one sign-in, to not
  look like an attack.
"""

from __future__ import annotations

import datetime as dt
import logging
from collections import Counter
from collections.abc import Callable, Iterable, Mapping
from contextlib import AbstractContextManager
from dataclasses import dataclass, field, replace
from typing import Any

from app.collectors import cli_systems, containers, security
from app.collectors.api_systems import System
from app.collectors.base import (
    CollectorError,
    Listing,
    Neighbour,
    Observed,
    Part,
    Refused,
    Table,
    WayRead,
)
from app.collectors.tls import NotTrusted
from app.collectors.values import contradict, maker_key, tells_apart
from app.collectors.ways import SELF, WAYS, Way

log = logging.getLogger("infraledger.device")

_UNEXPECTED = "Something unexpected went wrong. The log has the details."


@dataclass
class Line:
    """One way of one device."""

    way: str
    # Opens the connection. None: it is not read any more, or not for now.
    open: Callable[[], AbstractContextManager] | None
    # What it told last.
    before: list[Observed] = field(default_factory=list)
    # Why it is not read for now, or empty when nobody wants it to be.
    waits: str = ""


class Client:
    def __init__(self, lines: Iterable[Line]) -> None:
        # What is still read goes before what only told something once.
        self.lines = sorted(
            lines, key=lambda line: (not (line.open or line.waits), WAYS[line.way].rank)
        )
        # Called before a way is read, with None, and after it with how that went. When the
        # rest takes too long and is stopped, a refused login still counts.
        self.progress: Callable[[str, WayRead | WayCheck | None], None] = lambda way, how: None

    def __enter__(self) -> Client:
        return self

    def __exit__(self, *_: object) -> None:
        pass


# ---- reading ----


def _said(line: Line, use: Callable[[Any], Any]) -> tuple[Any, WayRead]:
    """What ``use`` makes of a connection, or how that failed."""
    try:
        with line.open() as client:
            return use(client), WayRead()
    except CollectorError as exc:
        return None, WayRead(error=str(exc), refused=isinstance(exc, Refused))
    except Exception:
        # A fault in one way must not take the others along.
        log.exception("reading over %s failed", WAYS[line.way].label)
        return None, WayRead(error=_UNEXPECTED)


def read(client: Client) -> Listing:
    listing = Listing(scopes={""})
    told: list[tuple[Line, Observed]] = []
    several = sum(bool(line.open or line.waits) for line in client.lines) > 1
    # What was listed whole this time, and the containers that a way told of before and could not
    # list now.
    whole: set[str] = set()
    old: dict[str, set[str]] = {}

    def problem(line: Line, words: str) -> None:
        listing.problems.append(f"{WAYS[line.way].label}: {words}" if several else words)

    for line in client.lines:
        if line.open is None:
            if line.waits:
                problem(line, line.waits)
                listing.complete = False
            continue
        client.progress(line.way, None)
        found, outcome = _said(line, WAYS[line.way].module.read)
        client.progress(line.way, outcome)
        listing.ways[line.way] = outcome
        if found is None:
            problem(line, outcome.error)
            listing.complete = False
            continue
        listed = {SELF, *(one.external_id for one in found.objects)}
        earlier = [
            one
            for one in line.before
            if one.external_id not in listed and _among(one, found.unread)
        ]
        outcome.said = found.objects + earlier
        whole |= found.whole
        listing.complete &= found.complete
        old[line.way] = {one.external_id for one in earlier if one.kind == containers.KIND}
        for words in found.problems:
            problem(line, words)
    if not any(outcome.said for outcome in listing.ways.values()):
        failed = CollectorError(" ".join(listing.problems) or "It has no way to be read.")
        failed.ways = listing.ways
        raise failed
    for line in client.lines:
        if any(not _starts(name, whole) for name in old.get(line.way, ())):
            problem(line, "Not all containers could be listed, so what was there before stays.")

    # A fresh reading decides which device this is.
    fresh = {way for way, outcome in listing.ways.items() if outcome.said}
    others: dict[str, Observed] = {}
    pools: set[str] = set()
    order = [line for line in client.lines if line.way in fresh]
    order += [line for line in client.lines if line.way not in fresh]
    for line in order:
        outcome = listing.ways.get(line.way) or WayRead(tried=False)
        now = _main(outcome.said or [])
        before = _main(line.before)
        if now and before and not _different(before, now):
            now = _filled(now, before)
        now = now or before
        if now is None:
            continue
        if told and _different(told[0][1], now):
            if line.way in fresh:
                best = WAYS[told[0][0].way].label
                problem(
                    line, f"another device answers here than over {best}, so this was left out."
                )
                listing.complete = False
            outcome.outdated, outcome.said = True, None
            listing.ways[line.way] = outcome
            continue
        told.append((line, now))
        pools |= pools_in(outcome.said or line.before)
        for one in outcome.said or line.before:
            if one.external_id != SELF:
                if one.kind == containers.KIND and (
                    line.way not in fresh or one.external_id in old[line.way]
                ):
                    # Unless another way lists these now, and so knows whether it is still there.
                    if not _starts(one.external_id, whole):
                        listing.also_present.add(one.external_id)
                elif line.way in fresh:
                    first = others.get(one.external_id)
                    others[one.external_id] = _more(first, one) if first else one
                else:
                    listing.also_present.add(one.external_id)
    told.sort(key=lambda pair: client.lines.index(pair[0]))
    main = combine([one for _, one in told], pools)
    listing.objects = [main, *_on_it(main, others.values())]
    return listing


def _starts(external_id: str, what: set[str]) -> bool:
    """Whether this is one of those whose ID starts like one of these."""
    return any(":" in start and external_id.startswith(start) for start in what)


def _among(one: Observed, what: set[str]) -> bool:
    """The same, or it is of one of these kinds."""
    return one.kind in what or _starts(one.external_id, what)


def _on_it(main: Observed, others: Iterable[Observed]) -> list[Observed]:
    """What else the device told of, with each container linked to it. The containers of an app
    of TrueNAS are left out: the app stands for them."""
    others = list(others)
    apps = {f"ix-{one.name}" for one in others if one.external_id.startswith(containers.APP)}
    found = []
    for one in others:
        if one.kind == containers.KIND:
            if one.fields.get("project") in apps:
                continue
            fields = one.fields | {"computer": main.fields.get("name") or main.name}
            one = replace(one, fields=fields, links=one.links | {("runs_on", SELF)})
        found.append(one)
    return found


def _main(objects: list[Observed]) -> Observed | None:
    return next((one for one in objects if one.external_id == SELF), None)


def pools_in(objects: Iterable[Observed]) -> set[str]:
    """The names of the storage pools and volumes that are listed by themselves."""
    return {one.name for one in objects if one.kind == "storage"}


def _different(one: Observed, other: Observed) -> bool:
    if one.identifiers & other.identifiers:
        return False
    return contradict(one.identifiers, other.identifiers, one.kind)


def _filled(now: Observed, before: Observed) -> Observed:
    """What it could not tell this time, as it told it before."""
    fields = dict(now.fields)
    for key in now.keep_fields:
        if not fields.get(key) and before.fields.get(key):
            fields[key] = before.fields[key]
    kinds = {part.kind for part in now.parts}
    kept = [part for part in before.parts if part.kind in now.keep_parts - kinds]
    told = {table.title for table in now.tables}
    lists = [table for table in before.tables if table.title in now.keep_tables - told]
    return replace(now, fields=fields, parts=[*now.parts, *kept], tables=[*now.tables, *lists])


def _more(first: Observed, other: Observed) -> Observed:
    """Something of the device, such as a pool, with what only a second way tells of it."""
    facts = dict(other.facts) | {label: value for label, value in first.facts if value}
    titles = {table.title for table in first.tables}
    fields = other.fields | {key: value for key, value in first.fields.items() if value}
    if first.kind == "network" and first.name == dict(first.facts).get("Port"):
        # What a person called it says more than the name of its port.
        fields["name"] = other.name
    return replace(
        first,
        name=fields["name"],
        fields=fields,
        facts=list(facts.items()),
        tables=[*first.tables, *(one for one in other.tables if one.title not in titles)],
        identifiers=first.identifiers | other.identifiers,
        keep_fields={key for key in first.keep_fields | other.keep_fields if key not in fields},
    )


# ---- one record of several ----

# So little said that any other way knows better.
_VAGUE = {("device_type", "Computer"), ("os", "Linux"), ("os", "FreeBSD")}
# A mixed bag, of which each way can know other pieces. Of every other kind of part one way
# lists them all.
_MIXED = "other"
# The fact that names what no way told.
_GAPS = "Not told by the device"
# Two names for one thing.
_STARTED = ("Last started", "Running since")
_PORTS = "Port status"
# Lists of the same disks, each with something of its own, and what one list of them has.
_DISKS = ("Disks now", "Drives", "Disks in pools")
_DISK_COLUMNS = ("Model", "Serial number", "Size", "Pool", "Temperature", "Health")


def combine(told: list[Observed], pools: Iterable[str] = ()) -> Observed:
    """``told`` about one device, the best first. ``pools`` has the names of its storage that
    is listed by itself."""
    if len(told) == 1:
        return _with_gaps(replace(told[0]))
    first = told[0]
    found = Observed(SELF, first.kind, first.name)
    for vague in (False, True):
        for one in told:
            for key, value in one.fields.items():
                if not value or key in found.fields or ((key, value) in _VAGUE) != vague:
                    continue
                found.fields[key] = value
                if key in one.sizes:
                    found.sizes[key] = one.sizes[key]
                    found.exact_sizes |= one.exact_sizes & {key}
                if key in one.fill_fields:
                    found.fill_fields.add(key)
    found.parts = _parts(told)
    found.adds_parts = set().union(*(one.adds_parts for one in told))
    kinds = {part.kind for part in found.parts}
    lines: dict[tuple[str, str], Neighbour] = {}
    tables: dict[str, Table] = {}
    for one in told:
        found.keep_fields |= {key for key in one.keep_fields if key not in found.fields}
        found.keep_parts |= one.keep_parts - kinds
        found.keep_links |= one.keep_links
        found.listed_parts |= one.listed_parts
        found.keep_tables |= one.keep_tables
        found.noted = one.noted | found.noted
        if one.started and not found.started:
            found.started, found.boot_id = one.started, one.boot_id
        found.links |= one.links
        found.quiet_ports |= one.quiet_ports
        found.identifiers |= {
            (kind, value)
            for kind, value in one.identifiers
            if kind != "mac" or tells_apart(value, found.kind)
        }
        found.installed = found.installed or one.installed
        # One way may name it by another of its addresses than the other did.
        better = list(lines.values())
        for line in one.neighbours:
            if not any(b.port == line.port and b.identifiers & line.identifiers for b in better):
                lines.setdefault((line.port, line.name), line)
        for table in one.tables:
            title = _DISKS[0] if table.title in _DISKS else table.title
            before = tables.get(title)
            if before and title == _PORTS:
                tables[title] = _same_ports(before, table)
            elif before and title == _DISKS[0]:
                tables[title] = _same_disks(before, table)
            # The same table with more columns says more.
            elif not before or len(table.columns) > len(before.columns):
                tables[title] = table
    found.neighbours = list(lines.values())
    found.facts = [(label, value) for label, (value, _) in _facts(told, pools).items()]
    found.tables = list(tables.values())
    return _with_gaps(found)


def with_earlier(one: Observed, earlier: Iterable[Observed], pools: Iterable[str]) -> Observed:
    """A device as it was just read, with what ways that are not read any more told of it. What
    they told of another device is left out."""
    same = [before for before in earlier if not _different(one, before)]
    if not same:
        return one
    facts = [fact for fact in one.facts if fact[0] != _GAPS]
    return combine([replace(one, facts=facts), *same], pools)


def _facts(told: list[Observed], pools: Iterable[str]) -> dict[str, tuple[str, int]]:
    """Each fact once: its value, and the place in ``told`` of the way it comes from."""
    pools = set(pools)
    found: dict[str, tuple[str, int]] = {}
    for number, one in enumerate(told):
        for label, value in one.facts:
            if not value or label in found:
                continue
            if label in _STARTED and any(name in found for name in _STARTED):
                continue
            if label.startswith("Pool ") and label.removeprefix("Pool ") in pools:
                continue
            # Linux describes itself with its name and its kernel, Windows with its build.
            kernel, version = (found.get(key, ("", 0))[0] for key in ("Kernel", "Version"))
            build = version.count(".") > 1 and f"Build {version.split('.')[2]}"
            if label == "Description" and any(own and own in value for own in (kernel, build)):
                continue
            found[label] = (value, number)
    return found


def _same_ports(best: Table, other: Table) -> Table:
    """The ports of ``best`` with what only ``other`` tells of them, and the ports that only
    ``other`` knows. A port can have another name there, but then has the same MAC address."""

    def rows(table: Table) -> list[dict[str, str]]:
        return [dict(zip(table.columns, row, strict=True)) for row in table.rows]

    def cards(ports: list[dict[str, str]]) -> Counter[str]:
        return Counter(card for port in ports if (card := port.get("MAC address")))

    ports, more = rows(best), rows(other)
    here, there = cards(ports), cards(more)
    named = {port["Port"]: port for port in more}
    # A switch can have one address for all of its ports, which tells none apart.
    by_card = {card: port for port in more if there[card := port.get("MAC address", "")] == 1}
    names = {port["Port"] for port in ports}
    columns = list(best.columns)
    if set(columns) <= set(other.columns):
        columns = list(other.columns)
    columns += [column for column in other.columns if column not in columns]
    result = []
    for port in ports:
        card = port.get("MAC address", "")
        same = named.get(port["Port"]) or (by_card.get(card) if here[card] == 1 else None) or {}
        filled = {column: port.get(column) or same.get(column, "") for column in columns}
        if port.get("State") != same.get("State"):
            filled["Speed"] = port.get("Speed", "")  # that of a port in another state
        result.append(filled)
    for port in more:
        card = port.get("MAC address")
        if card and card not in here and port["Port"] not in names:
            result.append(port)
    found = [tuple(port.get(column, "") for column in columns) for port in result]
    return Table(best.title, tuple(columns), found)


def _same_disks(best: Table, other: Table) -> Table:
    """The disks of ``best`` with what only ``other`` tells of them, and those that only
    ``other`` sees, such as behind a RAID controller."""
    # Each calls the first column after what it knows: a device, a disk or a place.
    name = best.columns[0]

    def rows(table: Table) -> list[dict[str, str]]:
        return [dict(zip((name, *table.columns[1:]), row, strict=True)) for row in table.rows]

    def same(disk: dict[str, str]) -> dict[str, str]:
        serial = disk.get("Serial number", "")
        for one in left:
            if _same_serial(one.get("Serial number", ""), serial):
                return one
        for one in left:
            sure = other.columns[0] == name or not (serial and one.get("Serial number"))
            if one[name] == disk[name] and sure:
                return one
        return {}

    left = rows(other)
    result = []
    for disk in rows(best):
        if match := same(disk):
            left.remove(match)
        result.append(match | {column: value for column, value in disk.items() if value})
    there = {*best.columns, *other.columns}
    columns = (name, *(column for column in _DISK_COLUMNS if column in there))
    found = [tuple(disk.get(column, "") for column in columns) for disk in [*result, *left]]
    return Table(_DISKS[0], columns, found)


def _parts(told: list[Observed]) -> list[Part]:
    kinds = dict.fromkeys(part.kind for one in told for part in one.parts)
    found: dict[str, Part] = {}
    for kind in kinds:
        lists = [(one, [part for part in one.parts if part.kind == kind]) for one in told]
        (_, best), *rest = [pair for pair in lists if pair[1]]
        for one, parts in rest:
            best, left = _same_parts(best, parts)
            if kind == _MIXED or kind in one.adds_parts:
                best += left
        for part in best:
            found.setdefault(part.key, part)
    return list(found.values())


def _same_serial(one: str, other: str) -> bool:
    """Some ways tell the maker's letters in front of it too: "WD-WX1" and "WX1"."""
    short, long = sorted((one.upper(), other.upper()), key=len)
    return bool(short) and (short == long or len(short) >= 8 and long.endswith(f"-{short}"))


def _same_parts(best: list[Part], other: list[Part]) -> tuple[list[Part], list[Part]]:
    """``best`` with what it lacks from the same parts in ``other``, and the rest of those."""
    left = list(other)
    result = []
    for part in best:
        same = next(
            (one for one in left if _same_serial(one.serial_number, part.serial_number)),
            None,
        ) or next(
            (
                one
                for one in left
                if one.name == part.name and not (one.serial_number and part.serial_number)
            ),
            None,
        )
        if same:
            left.remove(same)
            part = replace(
                part,
                model=part.model or same.model,
                serial_number=part.serial_number or same.serial_number,
                details=part.details or same.details,
            )
        result.append(part)
    return result, left


# ---- which way tells what ----

_NETWORK = {"Switch", "Router", "Access point"}
# What a UniFi console knows of its devices.
_FROM_UNIFI = {"model", "serial", "firmware", "ports", "addresses", "neighbours"}
_SIMPLE = _NETWORK | {"Printer", "UPS", "PDU", "Camera", "Other"}


def _computer(one: Observed) -> bool:
    kind = one.fields.get("device_type")
    if kind == "Firewall":
        # Some are software for any computer, the others a closed box.
        return one.fields.get("os", "").startswith(("OPNsense", "pfSense"))
    return kind not in _SIMPLE


def _physical(one: Observed) -> bool:
    return one.kind == "device"


def _table(title: str) -> Callable[[Observed], bool]:
    return lambda one: any(table.title == title and table.rows for table in one.tables)


def _column(titles: Iterable[str], column: str) -> Callable[[Observed], bool]:
    """Whether a column of one of these tables has anything in it."""
    return lambda one: any(
        dict(zip(table.columns, row, strict=True)).get(column)
        for table in one.tables
        if table.title in titles
        for row in table.rows
    )


def _part(kind: str) -> Callable[[Observed], bool]:
    return lambda one: any(part.kind == kind for part in one.parts)


def fits(way: Way, one: Observed | None) -> bool:
    """Whether a device can offer this way at all, as far as it is known what it is."""
    if one is None:
        return True
    if way.choices:
        return bool(choices(way, one))
    if way.board:
        kind = one.fields.get("device_type", "")
        closed = kind == "Firewall" and not _computer(one)
        return one.kind == "device" and kind in ("", *way.types) and not (closed or is_unifi(one))
    if way.computers:
        return one.kind == "vm" or _computer(one)
    if way.types:
        kind, maker = (one.fields.get(key, "") for key in ("device_type", "manufacturer"))
        if one.kind == "vm":
            # One that runs what a switch, router or firewall runs.
            system = one.fields.get("os", "")
            runs = any(system.startswith(known.name) for known in cli_systems.SYSTEMS)
            return bool(way.makers) and runs
        if kind == "Firewall" and _computer(one):
            return False
        return kind in ("", *way.types) and maker_key(maker) in ("", *way.makers)
    if not way.system:
        return True
    if way.makers and maker_key(one.fields.get("manufacturer", "")) not in ("", *way.makers):
        return False
    system = one.fields.get("os", "")
    if system and ("os", system) not in _VAGUE:
        # TrueNAS is made from Debian, and some versions say only that.
        more = ("Debian",) if way.system == "TrueNAS" else ()
        return system.startswith((way.system, *more))
    return one.fields.get("device_type") not in _SIMPLE - {"Other"} and not is_unifi(one)


def choices(way: Way, one: Observed | None) -> dict[str, System]:
    """Which of the systems of a way this device can run, as far as it is known what it is."""
    return {
        key: choice for key, choice in way.choices.items() if one is None or _can_run(choice, one)
    }


def _can_run(choice: System, one: Observed) -> bool:
    system = one.fields.get("os", "")
    if system and ("os", system) not in _VAGUE:
        return system.startswith(choice.system)
    kind, maker = (one.fields.get(key, "") for key in ("device_type", "manufacturer"))
    if choice.maker:
        # One without a maker is this only while nothing is known.
        same = maker_key(maker) == choice.maker or not (maker or system)
        return same and one.kind == "device" and kind in ("", *_NETWORK, "Firewall", "Other")
    # Software for any computer, made from FreeBSD.
    return system != "Linux" and kind in ("", "Firewall", "Other", "Computer") and not is_unifi(one)


def is_unifi(one: Observed | None) -> bool:
    """Whether a UniFi console can tell more about it."""
    return one is not None and maker_key(one.fields.get("manufacturer", "")) == "ubiquiti"


@dataclass(frozen=True)
class Detail:
    label: str
    there: Callable[[Observed], bool]
    # Whether such a thing should have it. The others are listed only when they are told.
    expected: Callable[[Observed], bool] = lambda one: False
    # Whether a person can type it in.
    typed: bool = False
    # Whether a way lacked the rights for it, rather than the device having none.
    refused: Callable[[Observed], bool] = lambda one: True


DETAILS = {
    "model": Detail(
        "Maker and model",
        lambda one: bool(one.fields.get("model") or one.fields.get("manufacturer")),
        _physical,
        True,
    ),
    "serial": Detail(
        "Serial number",
        lambda one: bool(one.fields.get("serial_number")),
        _physical,
        True,
        lambda one: "serial_number" in one.keep_fields,
    ),
    "os": Detail("Operating system", lambda one: bool(one.fields.get("os")), _computer, True),
    "firmware": Detail("Firmware", lambda one: bool(one.fields.get("firmware"))),
    "processors": Detail(
        "Processors", lambda one: _part("cpu")(one) or bool(one.fields.get("cpus")), _computer, True
    ),
    "memory": Detail("Memory", lambda one: bool(one.fields.get("memory")), _computer, True),
    "modules": Detail(
        "Memory modules",
        _part("memory"),
        lambda one: _physical(one) and _computer(one),
        True,
        lambda one: "memory" in one.keep_parts,
    ),
    "disks": Detail("Disks", _part("disk"), _computer, True),
    "health": Detail(
        "Health of disks",
        _column(_DISKS, "Health"),
        lambda one: _physical(one) and _computer(one),
    ),
    "disk_pools": Detail("Pools of disks", _column(_DISKS, "Pool")),
    "disk_temperatures": Detail("Temperatures of disks", _column(_DISKS, "Temperature")),
    "power": Detail("Power supplies", _part("psu")),
    "transceivers": Detail("Transceivers", _part("transceiver")),
    "ports": Detail("Network ports", _part("port"), lambda one: True, True),
    "port_words": Detail("Descriptions of ports", _column((_PORTS,), "Description")),
    "addresses": Detail(
        "Addresses", lambda one: bool(one.fields.get("ip_address")), lambda one: True, True
    ),
    "neighbours": Detail(
        "Neighbours",
        lambda one: bool(one.neighbours),
        lambda one: one.fields.get("device_type") in _NETWORK,
        True,
    ),
    "vlans": Detail("VLANs", _table("VLANs")),
    "seen": Detail("MAC addresses seen", _table("MAC addresses seen")),
    "temperatures": Detail("Temperatures", _table("Temperatures")),
    "started": Detail(
        "Last started",
        lambda one: any(value for label, value in one.facts if label in _STARTED),
    ),
    "packages": Detail("Packages", _table("Packages"), _computer),
    "accounts": Detail("Local accounts", _part("account")),
    "services": Detail("Services", _part("service")),
    "mounts": Detail("Disks at startup", _part("mount")),
    "jobs": Detail("Scheduled jobs", _part("job")),
    "network": Detail("Network settings", _part("network")),
    "security": Detail(
        "SSH, firewall and sudo settings",
        lambda one: any(part.kind in security.KINDS for part in one.parts),
        refused=lambda one: bool(one.keep_parts & set(security.KINDS)),
    ),
}

# Tables and facts that one of these stands for. Every other one is a detail of its own.
_COVERED_TABLES = {_PORTS, "Neighbours", "VLANs", "MAC addresses seen", "Temperatures", "Packages"}
_COVERED_TABLES |= {*_DISKS, "Power supplies now"}
_COVERED_FACTS = {*_STARTED, "All addresses", "Packages"}


def _missing(one: Observed) -> list[Detail]:
    return [each for each in DETAILS.values() if each.expected(one) and not each.there(one)]


def _with_gaps(found: Observed) -> Observed:
    missing = ", ".join(each.label for each in _missing(found))
    if missing:
        words = f"{missing}. The page of the source says what would tell it"
        found.facts = [*found.facts, (_GAPS, words)]
    return found


@dataclass(frozen=True)
class Origin:
    """One detail, for people: the way it comes from, or else how to get it."""

    label: str
    way: str = ""
    old: bool = False
    # (words, the way whose guide explains it or empty)
    how: tuple[tuple[str, str], ...] = ()


def lists_containers(objects: Iterable[Observed]) -> bool:
    return any(one.kind == containers.KIND for one in objects)


def origins(
    told: list[tuple[str, Observed, bool]],
    pools: Mapping[str, str] | None = None,
    boxes: str = "",
) -> list[Origin]:
    """Where each detail comes from. ``told`` has (way, what it told, whether it told that at
    the last reading), the best way first. ``pools`` has the storage that is listed by itself,
    with the best way that tells it. ``boxes``: the best way that tells its containers."""
    if not told:
        return []
    pools = pools or {}
    whole = combine([one for _, one, _ in told], pools)
    used = {way: one for way, one, _ in told}
    found = []
    for key, detail in DETAILS.items():
        source = next(((way, now) for way, one, now in told if detail.there(one)), None)
        if source:
            found.append(Origin(detail.label, WAYS[source[0]].label, not source[1]))
        elif detail.expected(whole):
            how = []
            for name, way in WAYS.items():
                if not whole.fields.get("os", "").startswith(way.system):
                    continue
                if way.types and not fits(way, whole):
                    continue
                if way.choices and not any(key in c.tells for c in choices(way, whole).values()):
                    continue
                if key in way.tells and name not in used:
                    extra = f", {way.tells[key]}" if way.tells[key] else ""
                    extra += ", if it has a management board" if way.board else ""
                    how.append((f"reading it over {way.label} too{extra}", name))
                elif way.tells.get(key) and detail.refused(used[name]):
                    how.append((f"{way.label} {way.tells[key]}", name))
            if is_unifi(whole) and key in _FROM_UNIFI:
                how.append(("adding its UniFi console as a source", "unifi"))
            if detail.typed:
                how.append(("typing it in on its own page", ""))
            if not how:
                how.append(("this device does not offer it", ""))
            found.append(Origin(detail.label, how=tuple(how)))
    return found + _more_origins(told, pools, boxes)


def _more_origins(
    told: list[tuple[str, Observed, bool]], pools: Mapping[str, str], boxes: str
) -> list[Origin]:
    """The other lists, and the single facts that a further way adds to those of the first."""
    more: dict[str, int] = {}
    covered = _COVERED_TABLES | ({"Storage pools"} if pools else set())
    for number, (way, one, _) in enumerate(told):
        if way in pools.values():
            more.setdefault("Storage", number)
        if way == boxes:
            more["Containers"] = number
        for table in one.tables:
            if table.rows and table.title not in covered:
                more.setdefault(table.title, number)
    for label, (_, number) in _facts([one for _, one, _ in told], pools).items():
        if number and label not in _COVERED_FACTS:
            more.setdefault(label, number)
    return [
        Origin(label, WAYS[told[number][0]].label, not told[number][2])
        for label, number in more.items()
    ]


# ---- the connection test ----


@dataclass
class WayCheck:
    way: str
    label: str
    # (what, how many or in words, or None, what is wrong)
    found: list[tuple[str, int | str | None, str]] = field(default_factory=list)
    error: str = ""
    not_trusted: bool = False
    read: WayRead = field(default_factory=WayRead)


def check(client: Client) -> tuple[list[WayCheck], list[Origin]]:
    """Every way that is set up, tried now, and what they tell together."""
    checks, told = [], []
    pools: dict[str, str] = {}
    boxes = ""
    for line in client.lines:
        if line.open is None:
            continue
        way = WAYS[line.way]
        result = WayCheck(line.way, way.label)
        checks.append(result)

        def use(opened: Any, way=way, result=result) -> Listing:
            try:
                result.found, _ = way.module.check(opened)
                return way.module.read(opened)
            except NotTrusted:
                result.not_trusted = True
                raise

        client.progress(line.way, None)
        listing, result.read = _said(line, use)
        result.error = result.read.error
        client.progress(line.way, result)
        if listing and (one := _main(listing.objects)):
            told.append((line.way, one, True))
            pools = dict.fromkeys(pools_in(listing.objects), line.way) | pools
            if lists_containers(listing.objects):
                boxes = boxes or line.way
    if told and any(_different(told[0][1], one) for _, one, _ in told[1:]):
        for other in checks[1:]:
            other.error = other.error or "Another device answers here than in the first way."
        told = told[:1]
    return checks, origins(told, pools, boxes)


def broken_off(lines: Iterable[Line], exc: CollectorError) -> list[WayCheck]:
    """What is known of a test that was stopped, or ended early. ``exc.ways`` has a WayCheck
    for each way that was done, and a WayRead for the one it ended at."""
    ways: dict[str, Any] = exc.ways or {}
    checks = []
    for line in lines:
        if line.open is None:
            continue
        got = ways.get(line.way)
        if not isinstance(got, WayCheck):
            words = "Not tried, because the test ended before." if ways else str(exc)
            read = got or WayRead(error=words)
            got = WayCheck(line.way, WAYS[line.way].label, error=read.error, read=read)
        checks.append(got)
    if checks and not any(one.error for one in checks):
        checks[-1].error = str(exc)
    return checks


# ---- what is remembered ----


def pack(objects: list[Observed]) -> dict[str, Any]:
    """As the database can keep it."""

    def plain(value: Any) -> Any:
        if isinstance(value, set | frozenset):
            return sorted(plain(one) for one in value)
        if isinstance(value, list | tuple):
            return [plain(one) for one in value]
        if isinstance(value, dict):
            return {key: plain(one) for key, one in value.items()}
        if isinstance(value, Part | Table | Neighbour | Observed):
            return plain(vars(value))
        return value.isoformat() if isinstance(value, dt.date) else value

    return {"objects": [plain(one) for one in objects]}


_SETS = ("quiet_ports", "keep_fields", "keep_parts", "keep_links", "fill_fields", "exact_sizes")
_SETS += ("adds_parts", "listed_parts", "keep_tables", "keep_facts")


def unpack(kept: dict[str, Any] | None) -> list[Observed]:
    def pairs(rows: list[list[str]]) -> list[tuple[str, ...]]:
        return [tuple(row) for row in rows]

    found = []
    for raw in (kept or {}).get("objects", []):
        row = dict(raw)
        row["parts"] = [Part(**one) for one in row["parts"]]
        row["tables"] = [
            Table(one["title"], tuple(one["columns"]), pairs(one["rows"])) for one in row["tables"]
        ]
        row["neighbours"] = [
            Neighbour(**one | {"identifiers": frozenset(pairs(one["identifiers"]))})
            for one in row["neighbours"]
        ]
        row["facts"] = pairs(row["facts"])
        for key in ("links", "identifiers"):
            row[key] = set(pairs(row[key]))
        for key in _SETS:
            row[key] = set(row.get(key, ()))  # what was kept by an older version can lack one
        row["installed"] = dt.date.fromisoformat(row["installed"]) if row["installed"] else None
        row["started"] = dt.datetime.fromisoformat(row["started"]) if row.get("started") else None
        found.append(Observed(**row))
    return found
