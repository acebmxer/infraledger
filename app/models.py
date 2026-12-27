"""The database tables.

An asset is one real thing. What it shows is worked out from ``asset_values``:
one row per field and origin, where the origin is a source (a sync) or, with no
source, a person. A person's value always wins and a sync never touches it.
``Asset.shown`` keeps the outcome so lists and searches need no recalculation;
only app/assets.py writes it.
"""

from __future__ import annotations

import datetime as dt
import uuid
from typing import Any

from sqlalchemy import (
    BigInteger,
    CheckConstraint,
    Column,
    Date,
    DateTime,
    ForeignKey,
    Identity,
    Index,
    MetaData,
    Table,
    UniqueConstraint,
    func,
    text,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, relationship

from app.fields import PANELS


class Base(DeclarativeBase):
    # Named constraints, so a later migration can refer to them.
    metadata = MetaData(
        naming_convention={
            "ix": "ix_%(column_0_label)s",
            "uq": "uq_%(table_name)s_%(column_0_name)s",
            "ck": "ck_%(table_name)s_%(constraint_name)s",
            "fk": "fk_%(table_name)s_%(column_0_name)s",
            "pk": "pk_%(table_name)s",
        }
    )
    type_annotation_map = {
        dt.datetime: DateTime(timezone=True),
        dt.date: Date,
        dict[str, Any]: JSONB,
    }


def _id() -> Mapped[int]:
    return mapped_column(BigInteger, Identity(always=True), primary_key=True)


def _now() -> Mapped[dt.datetime]:
    return mapped_column(server_default=func.now())


# ---- people ----


class User(Base):
    __tablename__ = "users"
    __table_args__ = (
        CheckConstraint("role IN ('viewer', 'editor', 'admin')", name="role"),
        Index("uq_users_username_lower", text("lower(username)"), unique=True),
    )

    id: Mapped[int] = _id()
    username: Mapped[str]
    password_hash: Mapped[str]
    role: Mapped[str]
    disabled: Mapped[bool] = mapped_column(server_default=text("false"))
    created_at: Mapped[dt.datetime] = _now()
    # How the network map was arranged when this person last chose (app/netmap.py, LAYOUTS).
    map_layout: Mapped[str] = mapped_column(server_default="cables")
    # Whether the network map has the clients too.
    map_clients: Mapped[bool] = mapped_column(server_default=text("false"))
    # Chose "Not now" where the overview recommends multi-factor authentication.
    mfa_later: Mapped[bool] = mapped_column(server_default=text("false"))


class MapView(Base):
    """How one person left the network map, in one of its layouts."""

    __tablename__ = "map_views"

    user_id: Mapped[int] = mapped_column(
        ForeignKey("users.id", ondelete="CASCADE"), primary_key=True, autoincrement=False
    )
    layout: Mapped[str] = mapped_column(primary_key=True)
    # Key of a node of the map, or of the clients of one: its [x, y].
    places: Mapped[dict[str, Any]]
    # Keys of the nodes of which the branch is folded away, each with true.
    folded: Mapped[dict[str, Any]] = mapped_column(server_default=text("'{}'::jsonb"))


class UserSession(Base):
    __tablename__ = "sessions"

    # The SHA-256 of the cookie, so a copy of the database holds no usable session.
    token_hash: Mapped[str] = mapped_column(primary_key=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), index=True)
    created_at: Mapped[dt.datetime]
    expires_at: Mapped[dt.datetime]
    # When the password was last given again in it, for what asks for that.
    confirmed_at: Mapped[dt.datetime | None]

    user: Mapped[User] = relationship()


class SecondFactor(Base):
    """What an account also asks for after the password (app/mfa.py)."""

    __tablename__ = "second_factors"
    __table_args__ = (CheckConstraint("kind IN ('app', 'key')", name="kind"),)

    id: Mapped[int] = _id()
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), index=True)
    kind: Mapped[str]
    name: Mapped[str]
    # An app: the secret it makes its codes from, encrypted. A key: its public key.
    secret: Mapped[str]
    # Only of a key: its ID, and the name InfraLedger was opened with when it was added. A
    # browser uses the key under that name only.
    credential_id: Mapped[str | None] = mapped_column(unique=True)
    site: Mapped[str | None]
    # Goes up with every use, so nothing can be used twice. An app: the half minute of its
    # last code. A key: how often it was used, which many keys leave at 0.
    counter: Mapped[int] = mapped_column(BigInteger, server_default=text("0"))
    added_at: Mapped[dt.datetime] = _now()
    used_at: Mapped[dt.datetime | None]


class RecoveryCode(Base):
    """Gets someone in once without their second factor. Deleted when used."""

    __tablename__ = "recovery_codes"

    # The SHA-256 of the account's ID and the code.
    code_hash: Mapped[str] = mapped_column(primary_key=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), index=True)


class MfaStep(Base):
    """Something begun that waits for its next page: a sign-in with the right password, or
    a second factor that is being added."""

    __tablename__ = "mfa_steps"

    # The SHA-256 of the cookie it belongs to.
    token_hash: Mapped[str] = mapped_column(primary_key=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), index=True)
    purpose: Mapped[str]
    state: Mapped[dict[str, Any]]
    expires_at: Mapped[dt.datetime]

    user: Mapped[User] = relationship()


class LoginAttempt(Base):
    __tablename__ = "login_attempts"

    id: Mapped[int] = _id()
    # Or an account or a browser, for the codes of its app (app/mfa.py, code_attempts_of) and for
    # passwords (app/security.py, password_attempts_of).
    ip: Mapped[str] = mapped_column(index=True)
    attempted_at: Mapped[dt.datetime] = _now()


class AuditEvent(Base):
    """Sign-ins, exports, and changes to users, stored logins and sources. Asset edits are in
    ``changes``."""

    __tablename__ = "audit_events"

    id: Mapped[int] = _id()
    at: Mapped[dt.datetime] = mapped_column(server_default=func.now(), index=True)
    # A name, not a link: the entry outlives the account.
    username: Mapped[str]
    ip: Mapped[str]
    event: Mapped[str]
    detail: Mapped[str] = mapped_column(server_default="")


# ---- where data comes from ----


class Credential(Base):
    """A stored login. ``public`` may be shown; ``secret`` is encrypted (app/credentials.py)."""

    __tablename__ = "credentials"

    id: Mapped[uuid.UUID] = mapped_column(primary_key=True)
    name: Mapped[str] = mapped_column(unique=True)
    kind: Mapped[str]
    public: Mapped[dict[str, Any]]
    secret: Mapped[str]
    created_at: Mapped[dt.datetime] = _now()
    changed_at: Mapped[dt.datetime] = _now()
    changed_by: Mapped[str]


# The stored logins that a network discovery tries on what it finds.
source_logins = Table(
    "source_logins",
    Base.metadata,
    Column("source_id", ForeignKey("sources.id", ondelete="CASCADE"), primary_key=True),
    Column("credential_id", ForeignKey("credentials.id", ondelete="RESTRICT"), primary_key=True),
)


class Source(Base):
    """One configured connection: one Xen Orchestra, one switch, one domain."""

    __tablename__ = "sources"
    __table_args__ = (
        # One that was removed keeps its name, and a new one may have the same.
        Index("uq_sources_name", "name", unique=True, postgresql_where=text("removed_at IS NULL")),
    )

    id: Mapped[int] = _id()
    name: Mapped[str]
    kind: Mapped[str]
    # When two sources disagree on a field, the lowest rank is shown.
    rank: Mapped[int] = mapped_column(server_default="100")
    settings: Mapped[dict[str, Any]] = mapped_column(server_default=text("'{}'::jsonb"))
    credential_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("credentials.id", ondelete="RESTRICT")
    )
    enabled: Mapped[bool] = mapped_column(server_default=text("true"))
    created_at: Mapped[dt.datetime] = _now()
    # The last time its whole list was read.
    last_success_at: Mapped[dt.datetime | None]
    # Set while the worker is being told of changes as they happen.
    live_since: Mapped[dt.datetime | None]
    # What the last sync learned about the source itself, for its page.
    status: Mapped[dict[str, Any]] = mapped_column(server_default=text("'{}'::jsonb"))
    # When someone took it off the list. It is never read again, and what it recorded stays.
    removed_at: Mapped[dt.datetime | None]

    # Only a device has these.
    ways: Mapped[list[SourceWay]] = relationship(
        order_by="SourceWay.id", cascade="all, delete-orphan", passive_deletes=True
    )
    # Only a network discovery has these.
    logins: Mapped[list[Credential]] = relationship(
        secondary=source_logins, order_by="func.lower(Credential.name)"
    )


class SourceWay(Base):
    """One way in which a device is read, such as SNMP. A device can have several, and what
    they tell is combined (app/collectors/device.py)."""

    __tablename__ = "source_ways"
    __table_args__ = (UniqueConstraint("source_id", "way", name="uq_source_ways_way"),)

    id: Mapped[int] = _id()
    source_id: Mapped[int] = mapped_column(ForeignKey("sources.id", ondelete="CASCADE"))
    way: Mapped[str]
    # None: it is read without a login, or no longer. What it told last stays.
    credential_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("credentials.id", ondelete="RESTRICT")
    )
    # Its port, its address where that is not the device's, and the host key or certificate
    # that was trusted. "open": it is read without a login.
    settings: Mapped[dict[str, Any]] = mapped_column(server_default=text("'{}'::jsonb"))
    # What it told last, for when it does not answer, and when that was.
    said: Mapped[dict[str, Any] | None] = mapped_column(JSONB(none_as_null=True))
    read_at: Mapped[dt.datetime | None]
    # What went wrong the last time, or empty.
    error: Mapped[str] = mapped_column(server_default="")
    # How often in a row its login was refused, and when last. It is not tried without end.
    refusals: Mapped[int] = mapped_column(server_default="0")
    refused_at: Mapped[dt.datetime | None]

    credential: Mapped[Credential | None] = relationship()

    @property
    def used(self) -> bool:
        """Whether it is read, with a login or without."""
        return self.credential_id is not None or bool(self.settings.get("open"))


class SyncRun(Base):
    __tablename__ = "sync_runs"
    __table_args__ = (
        CheckConstraint("state IN ('queued', 'running', 'ok', 'partial', 'failed')", name="state"),
        # One sync per source at a time.
        Index(
            "uq_sync_runs_running",
            "source_id",
            unique=True,
            postgresql_where=text("state = 'running'"),
        ),
        # A second request while one is waiting adds nothing.
        Index(
            "uq_sync_runs_queued",
            "source_id",
            unique=True,
            postgresql_where=text("state = 'queued'"),
        ),
        CheckConstraint("cause IN ('schedule', 'request', 'event', 'check')", name="cause"),
    )

    id: Mapped[int] = _id()
    source_id: Mapped[int] = mapped_column(ForeignKey("sources.id"), index=True)
    state: Mapped[str] = mapped_column(server_default="queued")
    # check: a second look, soon after something was missing for the first time.
    cause: Mapped[str] = mapped_column(server_default="schedule")
    # Empty unless a person asked for it.
    requested_by: Mapped[str] = mapped_column(server_default="")
    requested_at: Mapped[dt.datetime] = _now()
    started_at: Mapped[dt.datetime | None]
    finished_at: Mapped[dt.datetime | None]
    # Whether the source's whole list was read. Only then can something count as gone.
    complete: Mapped[bool] = mapped_column(server_default=text("false"))
    counts: Mapped[dict[str, Any]] = mapped_column(server_default=text("'{}'::jsonb"))
    error: Mapped[str] = mapped_column(server_default="")


# ---- what is recorded ----


class _Told:
    """What a source told or a person typed."""

    @property
    def synced(self) -> bool:
        """Whether a sync keeps it up to date, so that nobody has to."""
        return self.source is not None and self.source.removed_at is None


class Asset(Base):
    __tablename__ = "assets"
    __table_args__ = (
        CheckConstraint("status IN ('active', 'retired', 'joined')", name="status"),
        CheckConstraint("(status = 'joined') = (joined_to_id IS NOT NULL)", name="joined"),
        Index("ix_assets_status_kind", "status", "kind"),
    )

    id: Mapped[int] = _id()
    kind: Mapped[str]
    # joined: it turned out to be the same thing as another asset, which now has all of it.
    status: Mapped[str] = mapped_column(server_default="active")
    joined_to_id: Mapped[int | None] = mapped_column(ForeignKey("assets.id"), index=True)
    name: Mapped[str]
    shown: Mapped[dict[str, Any]]
    # Every shown value in lower case, one per line, for the search box.
    search_text: Mapped[str]
    # Goes up with every edit, so a form filled in from an older view is noticed.
    revision: Mapped[int] = mapped_column(server_default="1")
    created_at: Mapped[dt.datetime] = _now()
    changed_at: Mapped[dt.datetime] = _now()

    periods: Mapped[list[LifecyclePeriod]] = relationship(
        order_by="LifecyclePeriod.id", back_populates="asset"
    )
    components: Mapped[list[Component]] = relationship(
        order_by="Component.kind, Component.name, Component.id", back_populates="asset"
    )
    values: Mapped[list[AssetValue]] = relationship(cascade="all, delete-orphan")


class AssetValue(Base):
    __tablename__ = "asset_values"
    __table_args__ = (
        UniqueConstraint(
            "asset_id",
            "field",
            "source_id",
            name="uq_asset_values_origin",
            postgresql_nulls_not_distinct=True,
        ),
    )

    id: Mapped[int] = _id()
    asset_id: Mapped[int] = mapped_column(ForeignKey("assets.id"))
    field: Mapped[str]
    # No source: a person's value.
    source_id: Mapped[int | None] = mapped_column(ForeignKey("sources.id"), index=True)
    value: Mapped[str]

    source: Mapped[Source | None] = relationship()


class LifecyclePeriod(Base):
    """One stretch in service. An asset removed and put back has two."""

    __tablename__ = "lifecycle_periods"
    __table_args__ = (
        CheckConstraint("removed_on IS NULL OR removed_on >= installed_on", name="order"),
        Index(
            "uq_lifecycle_periods_open",
            "asset_id",
            unique=True,
            postgresql_where=text("removed_on IS NULL"),
        ),
    )

    id: Mapped[int] = _id()
    asset_id: Mapped[int] = mapped_column(ForeignKey("assets.id"), index=True)
    installed_on: Mapped[dt.date]
    # True while the date is only when InfraLedger first saw it.
    installed_assumed: Mapped[bool]
    removed_on: Mapped[dt.date | None]

    asset: Mapped[Asset] = relationship(back_populates="periods")


class Component(_Told, Base):
    """A part of a device, with its own dates, so a swapped disk shows in history."""

    __tablename__ = "components"
    __table_args__ = (
        CheckConstraint("removed_on IS NULL OR removed_on >= added_on", name="order"),
        Index(
            "uq_components_reported",
            "asset_id",
            "source_id",
            "external_id",
            unique=True,
            postgresql_where=text("removed_on IS NULL"),
        ),
    )

    id: Mapped[int] = _id()
    asset_id: Mapped[int] = mapped_column(ForeignKey("assets.id"), index=True)
    source_id: Mapped[int | None] = mapped_column(ForeignKey("sources.id"), index=True)
    # The source's own ID for it; empty for a part added by hand.
    external_id: Mapped[str | None]
    kind: Mapped[str]
    name: Mapped[str]
    model: Mapped[str] = mapped_column(server_default="")
    serial_number: Mapped[str] = mapped_column(server_default="")
    details: Mapped[str] = mapped_column(server_default="")
    added_on: Mapped[dt.date]
    added_assumed: Mapped[bool]
    removed_on: Mapped[dt.date | None]

    asset: Mapped[Asset] = relationship(back_populates="components")
    source: Mapped[Source | None] = relationship()


class Relationship(_Told, Base):
    __tablename__ = "relationships"
    __table_args__ = (
        CheckConstraint("from_id <> to_id", name="not_itself"),
        UniqueConstraint(
            "from_id",
            "to_id",
            "kind",
            "source_id",
            name="uq_relationships_link",
            postgresql_nulls_not_distinct=True,
        ),
    )

    id: Mapped[int] = _id()
    from_id: Mapped[int] = mapped_column(ForeignKey("assets.id"))
    to_id: Mapped[int] = mapped_column(ForeignKey("assets.id"), index=True)
    kind: Mapped[str]
    source_id: Mapped[int | None] = mapped_column(ForeignKey("sources.id"), index=True)

    from_asset: Mapped[Asset] = relationship(foreign_keys=[from_id])
    to_asset: Mapped[Asset] = relationship(foreign_keys=[to_id])
    source: Mapped[Source | None] = relationship()


class _Racked:
    """What takes units of a rack. app/assets.py keeps two from having the same ones."""

    @property
    def top(self) -> int:
        return self.unit + self.height - 1

    @property
    def units(self) -> str:
        words = f"units {self.unit}–{self.top}" if self.height > 1 else f"unit {self.unit}"
        # Without a side, it is the front.
        return words + {"front": "", "back": " (back)", "both": " (front and back)"}[self.side]

    def on(self, side: str) -> bool:
        """Whether it is seen on that side, or needs room there."""
        return "both" in (side, self.side) or side == self.side


class RackPlace(_Racked, Base):
    """Where a device is in a rack. Only a person says so."""

    __tablename__ = "rack_places"
    __table_args__ = (
        CheckConstraint("asset_id <> rack_id", name="not_itself"),
        CheckConstraint("unit >= 1 AND height >= 1", name="units"),
        CheckConstraint("side IN ('both', 'front', 'back')", name="side"),
    )

    asset_id: Mapped[int] = mapped_column(
        ForeignKey("assets.id"), primary_key=True, autoincrement=False
    )
    rack_id: Mapped[int] = mapped_column(ForeignKey("assets.id"), index=True)
    # The lowest unit it takes, counted from 1 at the bottom, and how many it takes.
    unit: Mapped[int]
    height: Mapped[int]
    # both: only when someone chose that. It is drawn on the front and on the back.
    side: Mapped[str] = mapped_column(server_default="front")

    asset: Mapped[Asset] = relationship(foreign_keys=[asset_id])
    rack: Mapped[Asset] = relationship(foreign_keys=[rack_id])

    @property
    def called(self) -> str:
        return self.asset.name


class RackPanel(_Racked, Base):
    """A panel in a rack. It is no asset: it has no page, and is only part of its rack."""

    __tablename__ = "rack_panels"
    __table_args__ = (
        CheckConstraint("kind IN ('patch', 'blank', 'passthrough')", name="kind"),
        CheckConstraint("(kind = 'patch') = (ports IS NOT NULL)", name="ports"),
        CheckConstraint("side IN ('front', 'back')", name="side"),
        CheckConstraint("unit >= 1 AND height >= 1", name="units"),
    )

    id: Mapped[int] = _id()
    rack_id: Mapped[int] = mapped_column(ForeignKey("assets.id"), index=True)
    kind: Mapped[str]
    ports: Mapped[int | None]
    # As of a RackPlace.
    unit: Mapped[int]
    height: Mapped[int]
    side: Mapped[str]

    rack: Mapped[Asset] = relationship()

    @property
    def label(self) -> str:
        return PANELS[self.kind]

    @property
    def about(self) -> str:
        if self.ports is None:
            return ""
        return "1 port" if self.ports == 1 else f"{self.ports} ports"

    @property
    def words(self) -> str:
        return ", ".join(filter(None, (self.label, self.about)))

    @property
    def called(self) -> str:
        return f"A {self.label.lower()}"


class SourceRecord(Base):
    """What one source says about one object. Without an asset it is something that is
    only shown on the source's page, such as a pool or a backup job."""

    __tablename__ = "source_records"
    __table_args__ = (
        UniqueConstraint("source_id", "external_id", name="uq_source_records_object"),
    )

    id: Mapped[int] = _id()
    source_id: Mapped[int] = mapped_column(ForeignKey("sources.id"))
    external_id: Mapped[str]
    asset_id: Mapped[int | None] = mapped_column(ForeignKey("assets.id"), index=True)
    raw: Mapped[dict[str, Any]]
    first_seen_at: Mapped[dt.datetime] = _now()
    last_seen_at: Mapped[dt.datetime] = _now()
    # When a complete read first lacked it, and how many in a row have since.
    missing_since: Mapped[dt.datetime | None]
    missing_runs: Mapped[int] = mapped_column(server_default="0")
    # When the source itself said it was deleted.
    delete_seen_at: Mapped[dt.datetime | None]
    # When it was accepted as gone. Only then does its return start a new period.
    gone_at: Mapped[dt.datetime | None]

    source: Mapped[Source] = relationship()
    asset: Mapped[Asset | None] = relationship()


class Identifier(Base):
    """A serial number, UUID or MAC address a source reported, for recognising a device. The
    kind "board" is the MAC address of a server's management board."""

    __tablename__ = "identifiers"
    __table_args__ = (
        UniqueConstraint("source_record_id", "kind", "value", name="uq_identifiers_value"),
        Index("ix_identifiers_kind_value", "kind", "value"),
    )

    id: Mapped[int] = _id()
    source_record_id: Mapped[int] = mapped_column(
        ForeignKey("source_records.id", ondelete="CASCADE")
    )
    kind: Mapped[str]
    value: Mapped[str]


class Join(Base):
    """Two assets that are one thing: all of ``absorbed`` went to ``kept``. It holds what is
    needed to take them apart again."""

    __tablename__ = "joins"
    __table_args__ = (
        CheckConstraint("kept_id <> absorbed_id", name="not_itself"),
        Index(
            "uq_joins_absorbed",
            "absorbed_id",
            unique=True,
            postgresql_where=text("undone_at IS NULL"),
        ),
    )

    id: Mapped[int] = _id()
    kept_id: Mapped[int] = mapped_column(ForeignKey("assets.id"), index=True)
    absorbed_id: Mapped[int] = mapped_column(ForeignKey("assets.id"))
    at: Mapped[dt.datetime] = _now()
    # A name, not a link: the entry outlives the account.
    actor: Mapped[str]
    reason: Mapped[str]
    moved: Mapped[dict[str, Any]]
    undone_at: Mapped[dt.datetime | None]
    undone_by: Mapped[str] = mapped_column(server_default="")

    absorbed: Mapped[Asset] = relationship(foreign_keys=[absorbed_id])


class AssetPair(Base):
    """Two assets that may be the same thing, or that a person said are not."""

    __tablename__ = "asset_pairs"
    __table_args__ = (
        CheckConstraint("first_id < second_id", name="order"),
        CheckConstraint("state IN ('open', 'rejected')", name="state"),
        UniqueConstraint("first_id", "second_id", name="uq_asset_pairs_pair"),
    )

    id: Mapped[int] = _id()
    first_id: Mapped[int] = mapped_column(ForeignKey("assets.id"))
    second_id: Mapped[int] = mapped_column(ForeignKey("assets.id"), index=True)
    state: Mapped[str] = mapped_column(server_default="open")
    reason: Mapped[str]
    created_at: Mapped[dt.datetime] = _now()
    decided_at: Mapped[dt.datetime | None]
    decided_by: Mapped[str] = mapped_column(server_default="")

    first: Mapped[Asset] = relationship(foreign_keys=[first_id])
    second: Mapped[Asset] = relationship(foreign_keys=[second_id])


class Change(Base):
    """The history. The database itself refuses to alter or delete a row."""

    __tablename__ = "changes"
    __table_args__ = (
        CheckConstraint("actor_kind IN ('user', 'source')", name="actor_kind"),
        CheckConstraint("num_nonnulls(asset_id, source_id) = 1", name="about"),
    )

    id: Mapped[int] = _id()
    at: Mapped[dt.datetime] = mapped_column(server_default=func.now(), index=True)
    asset_id: Mapped[int | None] = mapped_column(ForeignKey("assets.id"), index=True)
    # Instead of an asset, for what is only on the page of a source: a template or backup job.
    source_id: Mapped[int | None] = mapped_column(ForeignKey("sources.id"), index=True)
    action: Mapped[str]
    # What changed, in words: a field's label, a part or a link.
    subject: Mapped[str] = mapped_column(server_default="")
    old_value: Mapped[str] = mapped_column(server_default="")
    new_value: Mapped[str] = mapped_column(server_default="")
    actor_kind: Mapped[str]
    # A name, not a link: the entry outlives the account.
    actor: Mapped[str]
    sync_run_id: Mapped[int | None] = mapped_column(ForeignKey("sync_runs.id"), index=True)

    asset: Mapped[Asset | None] = relationship()
    source: Mapped[Source | None] = relationship()


# ---- exports ----


class Export(Base):
    """A file that someone asked for (app/exports/make.py). Deleted a day after it is done."""

    __tablename__ = "exports"
    __table_args__ = (
        CheckConstraint("state IN ('queued', 'running', 'done', 'failed')", name="state"),
    )

    id: Mapped[int] = _id()
    # Only this person can get it.
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), index=True)
    # Their name at that moment, for in the file.
    made_by: Mapped[str]
    form: Mapped[str]
    paper: Mapped[str]
    # A Choice of app/exports/collect.py.
    choice: Mapped[dict[str, Any]]
    # What it is of, in words.
    title: Mapped[str]
    state: Mapped[str] = mapped_column(server_default="queued")
    error: Mapped[str] = mapped_column(server_default="")
    # Of the file, once there is one.
    name: Mapped[str] = mapped_column(server_default="")
    size: Mapped[int] = mapped_column(BigInteger, server_default=text("0"))
    asked_at: Mapped[dt.datetime] = _now()
    finished_at: Mapped[dt.datetime | None]


class ExportPiece(Base):
    """A part of the file, so that a large one is never in memory whole."""

    __tablename__ = "export_pieces"

    export_id: Mapped[int] = mapped_column(
        ForeignKey("exports.id", ondelete="CASCADE"), primary_key=True
    )
    number: Mapped[int] = mapped_column(primary_key=True, autoincrement=False)
    data: Mapped[bytes]


# ---- InfraLedger itself ----


class UpdateCheck(Base):
    """What GitHub told about newer versions (app/updates.py). One row, or none at first."""

    __tablename__ = "update_check"
    __table_args__ = (CheckConstraint("id = 1", name="one"),)

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=False)
    enabled: Mapped[bool] = mapped_column(server_default=text("true"))
    # Nothing until somebody chooses.
    betas: Mapped[bool | None]
    # When GitHub was last asked, whether or not that worked.
    checked_at: Mapped[dt.datetime | None]
    error: Mapped[str] = mapped_column(server_default="")
    # "release" and "beta": the newest of each.
    found: Mapped[dict[str, Any]] = mapped_column(server_default=text("'{}'::jsonb"))


class Preferences(Base):
    """What an admin chose for everyone in the web pages. One row, or none at first."""

    __tablename__ = "preferences"
    __table_args__ = (CheckConstraint("id = 1", name="one"),)

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=False)
    # Goes before INFRALEDGER_TIMEZONE (app/zone.py).
    timezone: Mapped[str | None]
    # Older lines of the activity log are deleted (app/audit.py). Nothing: all are kept.
    activity_days: Mapped[int | None]
