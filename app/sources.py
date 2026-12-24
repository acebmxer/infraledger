"""Sources: the systems InfraLedger reads, how each is reached, and how it is doing."""

from __future__ import annotations

import datetime as dt
import uuid
from collections.abc import Mapping
from dataclasses import dataclass
from types import ModuleType
from urllib.parse import urlsplit

from sqlalchemy import Select, exists, func, select
from sqlalchemy.orm import Session

from app import credentials
from app.collectors import xo
from app.collectors.base import CollectorError
from app.config import Settings
from app.crypto import DecryptionError
from app.models import Asset, Credential, Source, SourceRecord, SyncRun
from app.security import utcnow


class SourceError(ValueError):
    """The source cannot be saved or deleted; the message is shown to the person."""


@dataclass(frozen=True)
class Kind:
    label: str
    collector: ModuleType
    # The kind of stored login it signs in with.
    login: str


KINDS = {"xo": Kind("Xen Orchestra", xo, "token")}

INTERVALS = {
    15: "Every 15 minutes",
    30: "Every 30 minutes",
    60: "Every hour",
    240: "Every 4 hours",
    1440: "Every day",
}
_MAX_NAME = 100
_MAX_DAYS = 3650
_TOKEN_WARNING = dt.timedelta(days=14)


def collector(source: Source) -> ModuleType:
    return KINDS[source.kind].collector


def open_client(db: Session, source: Source, settings: Settings):
    """A connection for the collector, signed in with the stored login."""
    login = db.get_one(Credential, source.credential_id)
    try:
        token = credentials.read_secrets(login, settings.secret_key)["token"]
    except DecryptionError as exc:
        raise CollectorError(
            f"The stored login {login.name} cannot be opened with the current key file."
        ) from exc
    return collector(source).Client(
        source.settings["url"], token, source.settings.get("certificate")
    )


# ---- settings ----


def _check_url(raw: str) -> str:
    raw = raw.strip()
    try:
        parts = urlsplit(raw if "://" in raw else f"https://{raw}")
        port = parts.port
    except ValueError as exc:
        raise SourceError("The address is not a web address.") from exc
    host = parts.hostname or ""
    if (
        parts.scheme not in ("http", "https")
        or not host
        or not (raw.isascii() and raw.isprintable())
        or " " in raw
    ):
        raise SourceError("The address must look like https://xo.example.com.")
    if parts.username is not None or parts.query or parts.fragment or parts.path not in ("", "/"):
        raise SourceError("The address must be only the server, like https://xo.example.com.")
    host = f"[{host}]" if ":" in host else host
    return f"{parts.scheme}://{host}" + (f":{port}" if port else "")


def _checked(db: Session, source: Source, given: Mapping[str, str]) -> None:
    """Put a submitted form's values on ``source``, or refuse them all."""
    name = given.get("name", "").strip()
    if not 1 <= len(name) <= _MAX_NAME:
        raise SourceError(f"A name needs 1 to {_MAX_NAME} characters.")
    taken = db.scalar(select(Source.id).where(func.lower(Source.name) == name.lower()))
    if taken is not None and taken != source.id:
        raise SourceError(f"There is already a source named {name}.")
    url = _check_url(given.get("url", ""))
    try:
        login = db.get(Credential, uuid.UUID(given.get("credential_id", "")))
    except ValueError:
        login = None
    if login is None or login.kind != KINDS[source.kind].login:
        raise SourceError("Choose a stored login from the list.")
    interval = given.get("interval_minutes", "")
    if interval not in map(str, INTERVALS):
        raise SourceError("Choose how often to sync from the list.")
    days = given.get("retire_devices_after_days", "").strip()
    if days and not (days.isascii() and days.isdigit() and 1 <= int(days) <= _MAX_DAYS):
        raise SourceError(f"The number of days must be from 1 to {_MAX_DAYS}, or empty.")

    before = source.settings or {}
    changed = {
        "url": url,
        "interval_minutes": int(interval),
        "retire_devices_after_days": int(days) if days else None,
    }
    # A trusted certificate belongs to one address.
    if before.get("certificate") and before.get("url") == url:
        changed["certificate"] = before["certificate"]
    source.name, source.credential_id, source.settings = name, login.id, changed


def create(db: Session, kind: str, given: Mapping[str, str]) -> Source:
    if kind not in KINDS:
        raise SourceError("Choose a kind of source from the list.")
    source = Source(kind=kind)
    with db.no_autoflush:
        _checked(db, source, given)
    db.add(source)
    db.flush()
    return source


def update(db: Session, source: Source, given: Mapping[str, str]) -> None:
    with db.no_autoflush:
        _checked(db, source, given)
    db.flush()


def trust(source: Source, pem: str) -> None:
    source.settings = source.settings | {"certificate": pem}


def has_records(db: Session, source: Source) -> bool:
    return db.scalar(select(exists().where(SourceRecord.source_id == source.id)))


def delete(db: Session, source: Source) -> None:
    """Only a source that never recorded anything: the history refers to the others."""
    if has_records(db, source):
        raise SourceError(
            "This source is part of the history, so it cannot be deleted. Turn it off instead."
        )
    if db.scalar(
        select(exists().where(SyncRun.source_id == source.id, SyncRun.state == "running"))
    ):
        raise SourceError("A sync of this source is running. Try again when it is done.")
    for run in db.scalars(select(SyncRun).where(SyncRun.source_id == source.id)):
        db.delete(run)
    db.flush()
    db.delete(source)


# ---- how it is doing ----


def missing_records(source_id: int) -> Select:
    """Records of things in service that a complete read lacked."""
    return (
        select(SourceRecord)
        .join(Asset, Asset.id == SourceRecord.asset_id)
        .where(
            SourceRecord.source_id == source_id,
            SourceRecord.missing_since.is_not(None),
            SourceRecord.gone_at.is_(None),
            Asset.status == "active",
        )
    )


def waiting_records(source_id: int) -> Select:
    """Those that stay so until a person decides. After one miss a second look follows."""
    return missing_records(source_id).where(SourceRecord.missing_runs != 1)


def last_run(db: Session, source: Source) -> SyncRun | None:
    return db.scalar(
        select(SyncRun).where(SyncRun.source_id == source.id).order_by(SyncRun.id.desc()).limit(1)
    )


def last_finished(db: Session, source: Source) -> SyncRun | None:
    return db.scalar(
        select(SyncRun)
        .where(SyncRun.source_id == source.id, SyncRun.finished_at.is_not(None))
        .order_by(SyncRun.id.desc())
        .limit(1)
    )


def token_expires(source: Source) -> dt.datetime | None:
    raw = source.status.get("token_expires")
    return dt.datetime.fromisoformat(raw) if raw else None


def problems(db: Session, source: Source) -> list[tuple[str, str]]:
    """What needs someone's attention: ("crit" or "warn", words)."""
    if not source.enabled:
        return []
    now = utcnow()
    found = []
    last = last_finished(db, source)
    if last and last.state == "failed":
        found.append(("crit", f"The last sync failed. {last.error}"))
    elif last and last.state == "partial":
        found.append(("warn", f"The last sync did not read everything. {last.error}"))
    allowed = dt.timedelta(minutes=max(3 * source.settings["interval_minutes"], 60))
    if now - (source.last_success_at or source.created_at) > allowed:
        found.append(("crit", "It has not been read completely for a while: what is shown is old."))
    waiting = db.scalar(select(func.count()).select_from(waiting_records(source.id).subquery()))
    if waiting:
        found.append(
            (
                "warn",
                f"{waiting} {'item is' if waiting == 1 else 'items are'} no longer listed there. "
                "They stay in service until someone confirms that they are gone.",
            )
        )
    expires = token_expires(source)
    if expires and expires - now < _TOKEN_WARNING:
        day = expires.date().isoformat()
        words = f"expired on {day}" if expires <= now else f"expires on {day}"
        found.append(("warn", f"Its token {words}. Make a new one and put it in the stored login."))
    return found
