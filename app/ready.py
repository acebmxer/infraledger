"""What a network discovery found that accepts one of the stored logins it tried: listed on its
page as ready, and added as a device, or as another way to read one, when an admin says so."""

from __future__ import annotations

import datetime as dt
from collections.abc import Sequence
from typing import NamedTuple

from sqlalchemy.orm import Session

from app import sources
from app.collectors import ssh
from app.collectors.base import CollectorError
from app.collectors.ways import WAYS
from app.models import Credential, Source, SourceRecord, SourceWay
from app.sources import KINDS, Found, SourceError


class Ready(NamedTuple):
    found: Found
    # By way, the login that it accepted.
    logins: dict[str, Credential]
    # What its SSH server showed, where a way needs that.
    host_key: ssh.HostKey | None
    # The source that reads this device already.
    reader: Source | None
    # That source reads it at another of its addresses, so a person has to look at it first.
    elsewhere: bool

    @property
    def ways(self) -> list[str]:
        return [WAYS[way].label for way in self.logins]


def ready(db: Session, source: Source, rows: Sequence[Found]) -> list[Ready]:
    """Those of ``rows`` that can be added now, by address."""
    tried_at = source.status.get("tried_at")
    if not tried_at or source.removed_at:
        return []
    at = dt.datetime.fromisoformat(tried_at)
    # One that was changed since is another login, and nobody knows whether it works.
    logins = {str(one.id): one for one in source.logins if one.changed_at <= at}
    found = [one for one in (_ready(db, row, logins) for row in rows) if one]
    return sorted(found, key=lambda one: sources.in_order(one.found.address))


def _ready(db: Session, row: Found, logins: dict[str, Credential]) -> Ready | None:
    if row.record.missing_since or not row.address:
        return None
    unused = sources.suggested(row.ways)
    reader = db.get(Source, row.reader) if row.reader else None
    fitting = sources.fitting_ways(reader)
    accepted, host_key = {}, None
    for way, login_id in row.accepts.items():
        login = logins.get(login_id)
        if way not in unused or way not in fitting or not login:
            continue
        if WAYS[way].proof == "host_key":
            try:
                host_key = ssh.describe(row.host_key)
            except CollectorError:
                continue
        accepted[way] = login
    if not accepted:
        return None
    elsewhere = reader is not None and sources.address(reader) != row.address
    return Ready(row, accepted, host_key, reader, elsewhere)


def add(db: Session, source: Source, record_id: int, fingerprint: str) -> tuple[Source, bool]:
    """Adds it, and trusts the host key that the person was shown and no other. Returns the
    source that reads it now, and whether that is a new one. The caller commits."""
    db.refresh(source, with_for_update=True)  # a second click waits here
    record = db.get(SourceRecord, record_id)
    rows: Sequence[Found] = ()
    if record is not None and record.source_id == source.id and record.raw.get("kind") == "found":
        found = sources.found_devices(db, [record])
        rows = [*found["new"], *found["known"]]
    one = next(iter(ready(db, source, rows)), None)
    if one is None or one.elsewhere:
        raise SourceError(
            "This device is not ready to be added any more. It may have been added already, or "
            "something about it or its login has changed since."
        )
    if one.host_key and one.host_key.fingerprint != fingerprint:
        raise SourceError("The device showed another host key since. Look at it again.")
    reader = one.reader or _create(db, one)
    for way, login in one.logins.items():
        _read(reader, way, login, one.host_key)
    db.flush()  # a way counts as used once it has the ID of its login
    reader.rank = min(WAYS[way.way].rank for way in reader.ways if way.used)
    db.flush()
    return reader, one.reader is None


def _create(db: Session, one: Ready) -> Source:
    given = {f"{way}_credential_id": str(login.id) for way, login in one.logins.items()}
    given |= {"address": one.found.address, "interval_minutes": str(KINDS["device"].interval)}
    behind = f" ({one.found.address})"
    name = one.found.name[: sources.MAX_NAME] or one.found.address
    if sources.named(db, name):
        name = name[: sources.MAX_NAME - len(behind)] + behind
    return sources.create(db, "device", given | {"name": name})


def _read(reader: Source, key: str, login: Credential, host_key: ssh.HostKey | None) -> None:
    way = next((way for way in reader.ways if way.way == key), None)
    if way is None:
        reader.ways.append(way := SourceWay(way=key))
    way.credential, way.error, way.refusals = login, "", 0
    way.settings = {"port": WAYS[key].usual_port()}
    if WAYS[key].proof == "host_key":
        way.settings |= {"host_key": host_key.line}
