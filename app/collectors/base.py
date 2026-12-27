"""What every collector returns. app/sync.py is the only reader, and does all the writing."""

from __future__ import annotations

import datetime as dt
from dataclasses import dataclass, field
from typing import Any

# What a reader wants to know the next time, for as long as the worker runs. Each reading has a
# process of its own, and app/reading.py carries this from one to the next.
remembered: dict[tuple, Any] = {}


class CollectorError(Exception):
    """The source could not be read at all; the message is shown to people."""

    # For a device: what went wrong, for each way that was tried.
    ways: dict[str, WayRead] | None = None


class Refused(CollectorError):
    """The login was not accepted. Trying it again and again would set off locks."""


@dataclass
class WayRead:
    """How reading a device in one of its ways went (app/collectors/device.py)."""

    # Everything it told this time, or None when it did not answer.
    said: list[Observed] | None = None
    error: str = ""
    refused: bool = False
    # What it told before is about another device.
    outdated: bool = False
    # False: it was left alone this time.
    tried: bool = True


@dataclass(frozen=True)
class Part:
    """A part of a device or virtual machine, under the source's own ID for it."""

    key: str
    kind: str
    name: str
    model: str = ""
    serial_number: str = ""
    details: str = ""


@dataclass(frozen=True)
class Neighbour:
    """What a device says is at the other end of one of its cables."""

    port: str
    name: str = ""
    remote_port: str = ""
    # As in Observed.identifiers. Only these lead to a link; a name is never enough.
    identifiers: frozenset[tuple[str, str]] = frozenset()
    # The address that it can be managed at.
    address: str = ""


@dataclass(frozen=True)
class Table:
    """Something to look up on the asset's page, as it is now, without a history."""

    title: str
    columns: tuple[str, ...]
    rows: list[tuple[str, ...]]


@dataclass
class Observed:
    """One object as a source reports it."""

    external_id: str
    # One of the asset kinds, or another word for something only the source's page shows.
    kind: str
    name: str
    # The part of the source it belongs to, such as a pool. See Listing.scopes.
    scope: str = ""
    fields: dict[str, str] = field(default_factory=dict)
    parts: list[Part] = field(default_factory=list)
    # (kind of link, the other object's external ID)
    links: set[tuple[str, str]] = field(default_factory=set)
    # Shown as it is now, without a history: (label, value).
    facts: list[tuple[str, str]] = field(default_factory=list)
    tables: list[Table] = field(default_factory=list)
    neighbours: list[Neighbour] = field(default_factory=list)
    # Ports without a signal: whatever was last seen there may only be switched off.
    quiet_ports: set[str] = field(default_factory=set)
    # (kind, value), for recognising the same thing in another source. Kinds: uuid,
    # smbios, serial (made by values.serial_key) and mac.
    identifiers: set[tuple[str, str]] = field(default_factory=set)
    installed: dt.date | None = None
    # What could not be told this time and so stays as it was.
    keep_fields: set[str] = field(default_factory=set)
    keep_parts: set[str] = field(default_factory=set)
    keep_links: set[str] = field(default_factory=set)
    # Titles of tables.
    keep_tables: set[str] = field(default_factory=set)
    # When the computer started, and what tells one start from another, if it has that.
    started: dt.datetime | None = None
    boot_id: str = ""
    # Facts of which a change is written to the history: label and value.
    noted: dict[str, str] = field(default_factory=dict)
    # Of those whose words can change without a change, such as the names of what a backup job
    # is for: what a change is recognised by instead.
    noted_by: dict[str, str] = field(default_factory=dict)
    # Labels of facts that could not be told this time.
    keep_facts: set[str] = field(default_factory=set)
    # Kinds of part that were listed, also when there were none. A new one is news then.
    listed_parts: set[str] = field(default_factory=set)
    # Kinds of part of which it can see some that no other way sees.
    adds_parts: set[str] = field(default_factory=set)
    # Fields used only while there is no value yet.
    fill_fields: set[str] = field(default_factory=set)
    # field: its size in bytes. It has to move by some percent to count as a change.
    sizes: dict[str, int] = field(default_factory=dict)
    # It cannot tell whether it is a computer or a virtual machine. One that is known already
    # decides that.
    unsure: bool = False
    # Which of these are exact, and not a count that moves a little by itself.
    exact_sizes: set[str] = field(default_factory=set)
    # Of a client: "device", the external ID of what it is connected to, its "port" there,
    # and "wireless".
    behind: dict[str, str | bool] = field(default_factory=dict)
    # It has a name that nobody gave it, so it may only be there for a moment. It is recorded once
    # it is there at a second reading.
    passing: bool = False


@dataclass
class Listing:
    objects: list[Observed] = field(default_factory=list)
    # Whether everything was listed. Only then can something count as missing.
    complete: bool = True
    # IDs that were there but are not in ``objects``. They are not missing.
    also_present: set[str] = field(default_factory=set)
    # Of some of those: what is known of them all the same, as in Observed.noted.
    noted: dict[str, dict[str, str]] = field(default_factory=dict)
    # Which kinds of app.fields.ON_SOURCE were listed whole, also when there were none.
    told: set[str] = field(default_factory=set)
    # Of a way to read a device: kinds of object that it may not list, so what it told of them
    # before stays. With a colon in it: how the IDs of such objects start.
    unread: set[str] = field(default_factory=set)
    # Of a way to read a device: how the IDs start of those objects that it listed all of.
    whole: set[str] = field(default_factory=set)
    # The parts of the source that answered. What belongs to another is left alone.
    scopes: set[str] = field(default_factory=set)
    # Those that are there and did not answer. All that belongs to them counts as there.
    silent: set[str] = field(default_factory=set)
    # What went wrong, for people.
    problems: list[str] = field(default_factory=list)
    # About the source itself, for its page.
    status: dict = field(default_factory=dict)
    # For a device: each way that was tried this time.
    ways: dict[str, WayRead] = field(default_factory=dict)
