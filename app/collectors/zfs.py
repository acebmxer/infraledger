"""A ZFS pool as a storage of its own, the same whichever way told of it."""

from __future__ import annotations

import re
from collections import Counter
from collections.abc import Mapping
from typing import NamedTuple

from app.collectors.base import Observed, Table
from app.collectors.values import size_text


class Group(NamedTuple):
    """Disks that hold the same data together (a vdev), or one disk alone."""

    # "data", or a purpose such as "logs"
    use: str
    # "raidz1", "mirror", or empty for one disk
    kind: str
    # (name, state)
    disks: list[tuple[str, str]]


_KINDS = {"raidz1": "RAIDZ1", "raidz2": "RAIDZ2", "raidz3": "RAIDZ3", "mirror": "Mirror"}
_USES = {
    "log": "Log",
    "logs": "Log",
    "cache": "Cache",
    "spare": "Spare",
    "spares": "Spare",
    "special": "Special",
    "dedup": "Deduplication",
}


def disk_name(device: str) -> str:
    """/dev/sda1 as "sda": the disk that a partition is on."""
    name = device.removeprefix("/dev/")
    found = re.fullmatch(
        r"(sd[a-z]+|x?vd[a-z]+|a?da\d++)(p?\d+)?|(nvme\d+n\d+|nda\d+)(p\d+)?", name
    )
    return (found[1] or found[3]) if found else name


def _layout(groups: list[Group]) -> str:
    """As "2 × RAIDZ1 of 4 disks"."""
    counted = Counter(
        (use, kind, len(disks) if kind else 1) for use, kind, disks in groups if disks
    )
    words = []
    for (use, kind, disks), times in counted.items():
        if kind:
            called = _KINDS.get(kind, "dRAID" if kind.startswith("draid") else kind)
            what = f"{called} of {disks} disks"
            what = f"{times} × {what}" if times > 1 else what
        else:
            what = "1 disk" if times == 1 else f"{times} disks"
        words.append(what if use == "data" else f"{_USES.get(use, use)}: {what}")
    return ", ".join(words)


def pool(
    device: str,
    name: str,
    guid: str,
    size: int,
    free: int,
    state: str,
    groups: list[Group],
    serials: Mapping[str, str],
) -> Observed:
    """``device``: the external ID of what the pool is in. ``serials``: per name of a disk."""
    found = Observed(f"pool:{name}", "storage", name, links={("part_of", device)})
    found.fields = {"name": name, "storage_type": "ZFS pool", "capacity": size_text(size)}
    if size:
        found.sizes["capacity"] = size
    if guid:
        found.identifiers = {("uuid", f"zfs-{guid}")}
    parity = any(kind.startswith(("raidz", "draid")) for use, kind, _ in groups if use == "data")
    found.facts = [
        ("State", state.capitalize()),
        ("Layout", _layout(groups)),
        ("Free", size_text(free)),
        ("Capacity counts", "All disks, with what is used for parity" if parity else ""),
    ]
    rows = [
        (
            disk,
            serials.get(disk, ""),
            _USES.get(use, "Data" if use == "data" else use),
            _KINDS.get(kind, kind),
            state.capitalize(),
        )
        for use, kind, disks in groups
        for disk, state in disks
    ]
    if rows:
        found.tables = [Table("Disks", ("Disk", "Serial number", "Use", "Group", "State"), rows)]
    return found
