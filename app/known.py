"""What the sources that were read already know about the network around them, for a network
discovery: nothing has to be searched for it."""

from __future__ import annotations

import datetime as dt
import ipaddress

from sqlalchemy import or_, select
from sqlalchemy.orm import Session

from app.collectors.discovery import Seen
from app.models import Source, SourceRecord
from app.security import utcnow

# Tables of a device that say which address belongs to which network card.
ARP = "IP addresses seen"
LEASES = "DHCP leases"
# What was read longer ago says little about now. The slowest schedule is once a day.
_RECENT = dt.timedelta(days=2)


def _address(raw: str) -> str:
    """An IPv4 address, or empty: a discovery knows no others."""
    try:
        one = ipaddress.IPv4Address(raw)
    except ValueError:
        return ""
    nowhere = one.is_unspecified or one.is_loopback or one.is_link_local or one.is_multicast
    return "" if nowhere else str(one)


def seen_by_others(db: Session) -> list[Seen]:
    """The address tables, DHCP leases and neighbours of devices, and the clients of
    controllers."""
    rows = db.execute(
        select(SourceRecord, Source.name)
        .join(Source, Source.id == SourceRecord.source_id)
        .where(Source.enabled, Source.kind != "discovery")
        .where(SourceRecord.gone_at.is_(None), SourceRecord.missing_since.is_(None))
        .where(SourceRecord.last_seen_at > utcnow() - _RECENT)
        .where(
            or_(
                SourceRecord.raw["kind"].astext == "found",
                SourceRecord.raw.has_key("neighbours"),
                SourceRecord.raw["tables"].contains([{"title": ARP}]),
                SourceRecord.raw["tables"].contains([{"title": LEASES}]),
            )
        )
        .order_by(SourceRecord.id)
    )
    found = []
    for record, by in rows:
        raw = record.raw
        if raw.get("kind") == "found":
            facts = dict(raw["facts"])
            told = [facts.get(key, "") for key in ("Address", "MAC address", "Name", "Maker")]
            found.append(Seen(_address(told[0]), *told[1:], by))
        for table in raw.get("tables", ()):
            if table["title"] == LEASES:
                found += [Seen(_address(ip), card, name, by=by) for ip, card, name in table["rows"]]
            elif table["title"] == ARP:
                found += [Seen(_address(ip), card, by=by) for ip, card, _ in table["rows"]]
        for line in raw.get("neighbours", ()):
            kind, _, value = line["key"].partition(":")
            card = value if kind == "mac" else ""
            address = _address(line.get("address", ""))
            # Its name alone does not lead to it, and one that is recorded needs no finding.
            if address or card and not line["asset"]:
                name = "" if line["name"] == card else line["name"]
                found.append(Seen(address, card, name, by=by))
    return [one for one in found if one.address or one.card]
