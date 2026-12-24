"""Which device a storage is on, worked out from what is recorded each time it is shown."""

from __future__ import annotations

import ipaddress
from collections import defaultdict
from collections.abc import Iterable

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.fields import MACHINE_KINDS
from app.models import Asset, Relationship


def _server(address: str) -> str:
    """The server in "192.0.2.5:/pool/vms", "//nas/share", "[2001:db8::5]:/x" or an iSCSI
    target."""
    first = address.split(",")[0].strip().removeprefix("//")
    if first.startswith("["):
        first = first[1:].split("]")[0]
    else:
        first = first.split("/")[0].split(" ")[0]
        first = first.split(":")[0] if first.count(":") < 2 else first.rstrip(":")
    try:
        return str(ipaddress.ip_address(first))
    except ValueError:
        return first.lower()


def devices_of(db: Session, storages: Iterable[Asset]) -> dict[int, Asset]:
    """Storage: what it is on, for those where that is known. First what a source or a person
    says it is part of. Then the one machine with its address. A storage without an address
    is on the host that uses it, when only one does."""
    storages = [one for one in storages if one.kind == "storage"]
    if not storages:
        return {}
    machines = {
        one.id: one
        for one in db.scalars(
            select(Asset).where(Asset.kind.in_(MACHINE_KINDS), Asset.status == "active")
        )
    }
    ids = [one.id for one in storages]
    inside: dict[int, set[int]] = defaultdict(set)
    used_by: dict[int, set[int]] = defaultdict(set)
    for link in db.scalars(
        select(Relationship).where(
            Relationship.kind.in_(("part_of", "connected_to")),
            Relationship.from_id.in_(ids) | Relationship.to_id.in_(ids),
        )
    ):
        if link.kind == "part_of":
            inside[link.from_id].add(link.to_id)
        else:
            used_by[link.to_id].add(link.from_id)
            used_by[link.from_id].add(link.to_id)
    known: dict[str, set[int]] = defaultdict(set)
    for one in machines.values():
        for address in one.shown.get("ip_address", "").split(", "):
            known[address].add(one.id)
        known[one.name.lower()].add(one.id)
    known.pop("", None)
    found = {}
    for storage in storages:
        on = inside[storage.id] & machines.keys()
        address = storage.shown.get("address", "")
        if not on and address:
            on = known.get(_server(address), set())
        elif not on:
            on = {one for one in used_by[storage.id] if one in machines}
        # More than one: nobody can tell which.
        if len(on) == 1:
            found[storage.id] = machines[next(iter(on))]
    return found


def on_device(db: Session, device: Asset) -> list[Asset]:
    """The storage in service that is on a device, by name."""
    every = db.scalars(select(Asset).where(Asset.kind == "storage", Asset.status == "active")).all()
    on = devices_of(db, every)
    here = [one for one in every if on.get(one.id) is device]
    return sorted(here, key=lambda one: (one.name.lower(), one.id))
