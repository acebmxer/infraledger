"""Sources: the systems InfraLedger reads, how each is reached, and how it is doing."""

from __future__ import annotations

import datetime as dt
import ipaddress
import re
import uuid
from collections import defaultdict
from collections.abc import Callable, Collection, Mapping, Sequence
from contextlib import AbstractContextManager
from dataclasses import dataclass, field
from functools import partial
from types import ModuleType
from typing import Any, NamedTuple
from urllib.parse import urlsplit

from sqlalchemy import ColumnElement, Select, exists, func, or_, select
from sqlalchemy import delete as sql_delete
from sqlalchemy.orm import Session, aliased, joinedload

from app import assets as ledger
from app import credentials, reading, sample
from app.collectors import (
    ad,
    arcane,
    device,
    discovery,
    dockhand,
    komodo,
    kubernetes,
    ldap,
    nut,
    portainer,
    proxmox,
    ssh,
    tls,
    tries,
    unifi,
    vmware,
    xo,
)
from app.collectors.api_systems import System
from app.collectors.base import CollectorError, Observed, WayRead
from app.collectors.ways import WAYS, Way
from app.config import Settings
from app.crypto import DecryptionError
from app.fields import CONTAINER, MACHINE_KINDS
from app.known import seen_by_others
from app.models import (
    Asset,
    Change,
    Credential,
    Identifier,
    Source,
    SourceRecord,
    SourceWay,
    SyncRun,
)
from app.security import utcnow


class SourceError(ValueError):
    """The source cannot be saved or removed; the message is shown to the person."""


@dataclass(frozen=True)
class Kind:
    label: str
    # What adding one is called, and what it is for.
    action: str
    about: str
    collector: ModuleType
    # The kinds of stored login it can sign in with. None: it needs no login.
    logins: tuple[str, ...]
    # The page in docs/ that explains it.
    guide: str
    interval: int = 60
    # When sources disagree on a field, the lowest rank is shown.
    rank: int = 100
    # Reports changes as they happen.
    live: bool = False
    # One device per source, which may just be switched off.
    single: bool = False
    # Where its web address looks like this. Without: it is reached in a way of its own.
    url: str = ""
    # May also be read unencrypted.
    plain: bool = False
    url_hint: str = "The server's own web page on your network."
    # Without a web address: the port that it usually has.
    port: int = 0
    # Which stored login it needs.
    login_hint: str = ""
    # It records assets, which are retired some days after they are no longer listed.
    retires: bool = True
    # It knows people, and what is kept about them can be deleted after some days.
    people: bool = False
    # What a sync learns about the source itself, by its name in the status, for its page.
    shows: Mapping[str, str] = field(default_factory=dict)
    # What it lists is really there. An account of a computer says nothing about that: it
    # stays behind when the computer is gone.
    proof: bool = True
    # What an admin has to know before storing such a login, when it can do more than read.
    warning: str = ""


# Of what manages containers on several computers.
_MANAGED = {
    "version": "Version",
    "computers": "Computers",
    "offline": "Computers that could not be read",
}

KINDS = {
    "xo": Kind(
        "Xen Orchestra",
        "Add Xen Orchestra",
        "Hosts, virtual machines, storage, networks and backup jobs of XCP-ng pools.",
        xo,
        ("token",),
        "xen-orchestra.md",
        live=True,
        url="https://xo.example.com",
        plain=True,
        url_hint="With http:// the token travels unencrypted.",
        login_hint="The token of a user that may only read.",
    ),
    "proxmox": Kind(
        "Proxmox VE",
        "Add Proxmox VE",
        "The nodes of a Proxmox VE cluster or of a single server, with their virtual machines, "
        "containers, storage, networks and backup jobs.",
        proxmox,
        ("token",),
        "proxmox.md",
        url="https://192.0.2.1:8006",
        url_hint="Any node of the cluster, on your network. Its web page usually has :8006 at the "
        "end.",
        login_hint='An API token, stored as "API token or key" in the form user@realm!name=secret.',
        shows={"cluster": "Cluster", "version": "Version", "offline": "Nodes that are offline"},
    ),
    "vmware": Kind(
        "VMware",
        "Add VMware",
        "Hosts, virtual machines, storage and networks of a vCenter Server or a single ESXi host.",
        vmware,
        ("password",),
        "vmware.md",
        url="https://vcenter.example.com",
        url_hint="The vCenter Server, which knows all of its hosts, or a single ESXi host.",
        login_hint="A user with the role Read-only.",
        shows={"product": "Product", "offline": "Hosts that do not answer"},
    ),
    "kubernetes": Kind(
        "Kubernetes",
        "Add Kubernetes",
        "The nodes of a Kubernetes cluster, and what runs on it.",
        kubernetes,
        ("token",),
        "kubernetes.md",
        # The nodes tell more about themselves in any other way.
        rank=370,
        url="https://192.0.2.1:6443",
        url_hint="The API server of the cluster, usually with :6443 at the end.",
        login_hint='The token of a service account that may only view, stored as "API token or '
        'key".',
        shows={"version": "Version", "pods": "Pods", "volumes": "Persistent volumes"},
    ),
    "portainer": Kind(
        "Portainer",
        "Add Portainer",
        "The containers on every computer that Portainer manages with Docker or Podman.",
        portainer,
        ("token",),
        "container-managers.md",
        rank=380,
        url="https://192.0.2.1:9443",
        url_hint="The web page of Portainer on your network, usually with :9443 at the end.",
        login_hint='An access token of an administrator, stored as "API token or key".',
        retires=False,
        shows=_MANAGED,
        warning="The free edition of Portainer has no token that sees every container and may only "
        "look. InfraLedger only reads, but whoever steals this token can change every container, "
        "and through that take over the computers they run on.",
    ),
    "komodo": Kind(
        "Komodo",
        "Add Komodo",
        "The containers on every server that Komodo manages.",
        komodo,
        ("password",),
        "container-managers.md",
        rank=381,
        url="https://komodo.example.com",
        plain=True,
        url_hint="The web page of Komodo on your network. With http:// the key and its secret "
        "travel unencrypted.",
        login_hint='An API key of a user that may only read, stored as "Username and password": '
        "the key as the username, and its secret as the password.",
        retires=False,
        shows=_MANAGED,
    ),
    "dockhand": Kind(
        "Dockhand",
        "Add Dockhand",
        "The containers in every environment that Dockhand manages.",
        dockhand,
        ("token",),
        "container-managers.md",
        rank=382,
        url="https://dockhand.example.com",
        plain=True,
        url_hint="The web page of Dockhand on your network. With http:// the token travels "
        "unencrypted.",
        login_hint='An API token, stored as "API token or key".',
        retires=False,
        shows=_MANAGED,
        warning="The free edition of Dockhand has no user that may only look. InfraLedger only "
        "reads, but whoever steals this token can change every container, and through that take "
        "over the computers they run on.",
    ),
    "arcane": Kind(
        "Arcane",
        "Add Arcane",
        "The containers in every environment that Arcane manages.",
        arcane,
        ("token",),
        "container-managers.md",
        rank=383,
        url="https://arcane.example.com",
        plain=True,
        url_hint="The web page of Arcane on your network. With http:// the key travels "
        "unencrypted.",
        login_hint='An API key that may only list environments and containers, stored as "API '
        'token or key".',
        retires=False,
        shows=_MANAGED,
    ),
    "unifi": Kind(
        "UniFi",
        "Add UniFi",
        "Every gateway, switch and access point that a UniFi console manages, with its networks, "
        "Wi-Fi and connected clients.",
        unifi,
        ("token",),
        "unifi.md",
        # What a device tells itself, over SSH or SNMP, is fuller where both have it.
        rank=350,
        url="https://192.0.2.1",
        url_hint="The console's own web page on your network, not unifi.ui.com. A UniFi Network "
        "server of your own usually has :8443 at the end.",
        login_hint='An API key, stored as "API token or key". Make it as an admin that may only '
        "view.",
    ),
    "device": Kind(
        "Device",
        "Add a device",
        "A computer, server, NAS, switch, access point, printer or other device, read in every "
        "way it offers.",
        device,
        (),
        "devices.md",
        interval=240,
        rank=200,
        single=True,
    ),
    "ad": Kind(
        "Active Directory",
        "Add an Active Directory domain",
        "Users, groups, computers, organisational units, group policies and DNS of a domain.",
        ad,
        ("password",),
        "active-directory.md",
        rank=400,
        proof=False,
        login_hint="An ordinary user of the domain without any other rights, as name@example.com.",
        people=True,
    ),
    "nut": Kind(
        "UPS units (NUT)",
        "Add UPS units",
        "Every UPS that a server with Network UPS Tools looks after, such as a NAS or a computer "
        "with a UPS on its USB port.",
        nut,
        (),
        "ups.md",
        interval=240,
        rank=360,
        port=3493,
        shows={"version": "Version of the server"},
    ),
    "discovery": Kind(
        "Network discovery",
        "Look for devices in a network",
        "Lists what is in the address ranges you enter and how each device can be read, to set it "
        "up from there.",
        discovery,
        (),
        "discovery.md",
        interval=1440,
        rank=900,
        retires=False,
    ),
}

# In the form of a network discovery, before the ID of a login that it tries.
TRY = "try_"
# In the form, for a way that is read without a login.
NO_LOGIN = "none"

# How a domain controller is reached. Both are encrypted.
DIRECTORY_WAYS = {
    "signed": "LDAP, encrypted by the sign-in (port 389)",
    "ldaps": "LDAPS, with the server's certificate (port 636)",
}

# How to sign in where Kerberos can be used.
SIGN_INS = {"": "Kerberos where it works", "kerberos": "Only Kerberos"}
# What of the settings of a way has nothing to do with which device it is.
_CHOICES = ("open", "only_kerberos")

INTERVALS = {
    15: "Every 15 minutes",
    30: "Every 30 minutes",
    60: "Every hour",
    240: "Every 4 hours",
    1440: "Every day",
}
# Two settings, in days. The first once counted for hosts alone, hence its name.
RETIRE_AFTER = "retire_devices_after_days"
FORGET_AFTER = "forget_people_after_days"
# Without a number for the first. A source from before it had one counts as such.
RETIRE_DAYS = 15
# Filled in for a new source. Without a number, all is kept.
FORGET_DAYS = 30
# When more than this many would be retired at once, and more than this share, a person decides.
_HOLD_NUMBER = 3
_HOLD_SHARE = 0.2
MAX_NAME = 100
_MAX_DAYS = 3650
_TOKEN_WARNING = dt.timedelta(days=14)
# Of a source that was removed: after every other one.
_LAST_RANK = 10_000


def listed() -> Select:
    """The sources that there are, by name: all but those that were removed."""
    return select(Source).where(Source.removed_at.is_(None)).order_by(func.lower(Source.name))


def named(db: Session, name: str) -> Source | None:
    return db.scalar(listed().where(func.lower(Source.name) == name.lower()))


def collector(source: Source) -> ModuleType:
    return KINDS[source.kind].collector


def opening(
    db: Session, source: Source, settings: Settings
) -> Callable[[], AbstractContextManager]:
    """Makes the connection for the collector, signed in with the stored login. It needs
    nothing from here any more, so app/reading.py can send it to another process."""
    if source.kind == "device":
        return partial(device.Client, [_line(source, way, settings) for way in source.ways])
    if source.kind == "discovery":
        given = source.settings | {"seen": seen_by_others(db)} | _to_try(db, source, settings)
        return partial(discovery.connect, given, {})
    given: dict[str, str] = {}
    if source.credential_id is not None:
        given = _login(db.get_one(Credential, source.credential_id), settings)
    return partial(collector(source).connect, source.settings, given)


def open_client(db: Session, source: Source, settings: Settings):
    """That connection, in this process."""
    return opening(db, source, settings)()


def read_now[Found](
    db: Session, source: Source, settings: Settings, reader: Callable[[Any], Found]
) -> Found:
    """What ``reader`` finds, for a page that waits for it. As in a sync, app/reading.py does it
    in another process, which is stopped when it takes too long."""
    connect = opening(db, source, settings)
    db.commit()  # nothing stays open or locked during a long read
    try:
        return reading.read(connect, reader)
    finally:
        db.expire_all()  # a sync may have changed the source meanwhile


def take_sample(db: Session, source: Source, settings: Settings) -> str:
    """Reads a device once more, and gives what it answered as a text, without names,
    addresses, serial numbers and logins. Nothing of it is kept."""
    try_again(source)
    logins, before = [], []
    for way in source.ways:
        before += device.unpack(way.said)
        if way.used and way.credential:
            try:
                logins.append(_login(way.credential, settings))
            except CollectorError:
                pass  # then it is not read either
    reader = partial(
        sample.take,
        source_words=kind_words(source),
        before=before,
        logins=logins,
        names=[source.name, *(way_host(source, way) for way in source.ways)],
    )
    # A refused login counts here too, so that the next sync does not try it at once.
    try:
        words, refused = read_now(db, source, settings, reader)
    except CollectorError as exc:
        remember(source, {way: one for way, one in (exc.ways or {}).items() if one.refused})
        raise
    remember(source, refused)
    return words


def _login(login: Credential, settings: Settings) -> dict[str, str]:
    try:
        return login.public | credentials.read_secrets(login, settings.secret_key)
    except DecryptionError as exc:
        raise CollectorError(
            f"The stored login {login.name} cannot be opened with the current key file."
        ) from exc


# ---- the logins that a network discovery tries ----


def _to_try(db: Session, source: Source, settings: Settings) -> dict[str, object]:
    """What it needs for that: nothing, unless an admin chose some."""
    if not source.logins:
        return {}
    logins, problems = [], []
    for one in sorted(source.logins, key=lambda one: tries.KINDS.index(one.kind)):
        try:
            logins.append(tries.Login(str(one.id), one.name, one.kind, _login(one, settings)))
        except CollectorError as exc:
            problems.append(str(exc))
    return {
        "logins": logins,
        "tried": _tried(db, source),
        "read": _Used(db).places(db),
        "at": utcnow().isoformat(),
        "problems": problems,
    }


def _tried(db: Session, source: Source) -> dict[str, dict[str, Any]]:
    """How it ended when the logins were tried before, for those that did not change since and
    where something was found."""
    before = source.status.get("tried")
    if not before:
        return {}
    changed = {str(one.id): one.changed_at for one in source.logins}
    last = dt.datetime.fromisoformat(source.status["tried_at"])

    def counts(login_id: str, at: dt.datetime) -> bool:
        return login_id in changed and changed[login_id] <= at

    records = db.scalars(select(SourceRecord.raw).where(SourceRecord.source_id == source.id))
    there = {dict(raw["facts"]).get("Address") for raw in records}
    return {
        address: {
            "card": one["card"],
            "refused": {
                login_id: at
                for login_id, at in one["refused"].items()
                if counts(login_id, dt.datetime.fromisoformat(at))
            },
            "accepted": [login_id for login_id in one["accepted"] if counts(login_id, last)],
        }
        for address, one in before.items()
        if address in there
    }


# ---- the ways of a device ----

# A refused login is tried once more after this, and then not again by itself: devices and
# firewalls lock out who keeps trying.
_AFTER_REFUSAL = dt.timedelta(days=1)
_REFUSALS = 2


def _line(source: Source, way: SourceWay, settings: Settings) -> device.Line:
    before = device.unpack(way.said)
    if not way.used:
        return device.Line(way.way, None, before)
    if waits := waiting_login(way):
        return device.Line(way.way, None, before, waits)
    how = {"host": source.settings["host"]} | way.settings
    try:
        login = _login(way.credential, settings) if way.credential else {}
    except CollectorError as exc:
        return device.Line(way.way, None, before, str(exc))
    return device.Line(way.way, partial(WAYS[way.way].module.connect, how, login), before)


def waiting_login(way: SourceWay) -> str:
    """Why this login is not tried now, or empty when it can be."""
    if not way.refusals or way.credential is None:
        return ""
    return _waits(way.error, way.refusals, way.refused_at, way.credential)


def _waits(error: str, refusals: int, refused_at: dt.datetime, login: Credential) -> str:
    if login.changed_at > refused_at:
        return ""
    if refusals < _REFUSALS:
        if utcnow() - refused_at >= _AFTER_REFUSAL:
            return ""
        return (
            f"{error} To not get locked out, it is tried again only a day later, or when "
            "someone changes the login or syncs by hand."
        )
    return (
        f"{error} To not get locked out, it is not tried again by itself. Change the login, "
        "or sync by hand."
    )


def note_refusal(source: Source, error: str) -> None:
    """A source with one login: it was refused. The next good read clears this."""
    before = source.status.get("refused") or {"times": 0}
    source.status = source.status | {
        "refused": {
            "times": before["times"] + 1,
            "at": utcnow().isoformat(),
            "error": error,
        }
    }


def forget_refusal(source: Source) -> None:
    source.status = {key: value for key, value in source.status.items() if key != "refused"}


def waiting_source(db: Session, source: Source) -> str:
    """Why a source with one login is not read by itself now, or empty when it is."""
    refused = source.status.get("refused")
    if not refused or source.credential_id is None:
        return ""
    login = db.get_one(Credential, source.credential_id)
    at = dt.datetime.fromisoformat(refused["at"])
    return _waits(refused["error"], refused["times"], at, login)


def try_again(source: Source) -> None:
    """A person asked for it, so logins that were refused are tried too."""
    forget_refusal(source)
    source.status = {key: value for key, value in source.status.items() if key != "tried"}
    for way in source.ways:
        way.refusals = 0


def remember(
    source: Source,
    outcomes: Mapping[str, WayRead],
    tidy: Callable[[object], object] = lambda value: value,
) -> None:
    """Keep what each way told, or how it failed."""
    now = utcnow()
    for way in source.ways:
        outcome = outcomes.get(way.way)
        if outcome is None:
            continue
        if outcome.outdated:
            way.said = way.read_at = None
        if not outcome.tried:
            continue
        way.error = str(tidy(outcome.error))[:2000]
        if outcome.said is not None:
            way.said, way.read_at = tidy(device.pack(outcome.said)), now
        if outcome.refused:
            way.refusals, way.refused_at = way.refusals + 1, now
        elif not outcome.error:
            way.refusals = 0


def origins(source: Source) -> list[device.Origin]:
    """Where each detail of a device comes from, by what its ways told last."""
    ways = sorted(source.ways, key=lambda way: (not way.used, WAYS[way.way].rank))
    told: list[tuple[str, Observed, bool]] = []
    pools: dict[str, str] = {}
    boxes = ""
    for way in ways:
        said = device.unpack(way.said)
        one = next((o for o in said if o.external_id == device.SELF), None)
        if one:
            told.append((way.way, one, way.used and not way.error))
            pools = dict.fromkeys(device.pools_in(said), way.way) | pools
            if device.lists_containers(said):
                boxes = boxes or way.way
    return device.origins(told, pools, boxes)


def kind_words(source: Source) -> str:
    """What kind of source it is; for a device with the ways in which it is read."""
    label = KINDS[source.kind].label
    used = [way_words(way) for way in source.ways if way.used]
    return f"{label} ({', '.join(sorted(used))})" if used else label


def way_words(way: SourceWay) -> str:
    """What a way is called, with the system that was chosen for it."""
    known = WAYS[way.way]
    chosen = known.choices.get(way.settings.get("system", ""))
    return f"{known.label} for {chosen.label}" if chosen else known.label


def way_host(source: Source, way: SourceWay) -> str:
    """Where this way is asked: at the address of the device, or one of its own."""
    return way.settings.get("host") or source.settings["host"]


def address(source: Source) -> str:
    """Where it is, as an admin typed it."""
    given = source.settings
    if "url" in given:
        return given["url"]
    if source.kind == "discovery":
        return given["ranges"]
    if source.kind == "device":
        return given["host"]
    host = f"[{given['host']}]" if ":" in given["host"] else given["host"]
    usual = KINDS[source.kind].port or ldap.PORTS[given["secure"]]
    return given["host"] if given["port"] == usual else f"{host}:{given['port']}"


# ---- settings ----


def sign_ins(source: Source) -> set[tuple[object, ...]]:
    """Which stored login is sent to which address, for a source that is saved."""
    given = source.settings
    found: set[tuple[object, ...]] = {
        (way.credential_id, way_host(source, way), way.settings["port"])
        for way in source.ways
        if way.credential_id
    }
    if source.credential_id:
        where = (given.get(key) for key in ("url", "host", "port", "secure"))
        found.add((source.credential_id, *where))
    # A search sends each of these to whatever it finds in these ranges.
    found |= {(login.id, given["ranges"]) for login in source.logins}
    return found


def _check_url(raw: str, example: str, schemes: Sequence[str]) -> str:
    raw = raw.strip()
    try:
        parts = urlsplit(raw if "://" in raw else f"https://{raw}")
        port = parts.port
    except ValueError as exc:
        raise SourceError("The address is not a web address.") from exc
    host = parts.hostname or ""
    if (
        parts.scheme not in schemes
        or not host
        or not (raw.isascii() and raw.isprintable())
        or " " in raw
    ):
        raise SourceError(f"The address must look like {example}.")
    if parts.username is not None or parts.query or parts.fragment or parts.path not in ("", "/"):
        raise SourceError(f"The address must be only the server, like {example}.")
    host = f"[{host}]" if ":" in host else host
    return f"{parts.scheme}://{host}" + (f":{port}" if port else "")


_HOST = re.compile(r"[A-Za-z0-9]([A-Za-z0-9._-]{0,251}[A-Za-z0-9])?")


def _check_host(raw: str, port: int) -> tuple[str, int]:
    """A name or address, with a port behind it if it is not the usual one."""
    raw = raw.strip()
    wrong = SourceError("The address must be a name or an IP address, like 192.0.2.10.")
    try:
        return str(ipaddress.ip_address(raw.strip("[]"))), port
    except ValueError:
        pass
    host, colon, number = raw.rpartition(":")
    if colon:
        if not (number.isascii() and number.isdigit() and 1 <= int(number) <= 65535):
            raise wrong
        raw, port = host, int(number)
        try:
            return str(ipaddress.ip_address(raw.strip("[]"))), port
        except ValueError:
            pass
    if not _HOST.fullmatch(raw) or re.fullmatch(r"[\d.]+", raw):
        raise wrong
    return raw.lower(), port


def _where(source: Source, given: Mapping[str, str]) -> dict[str, object]:
    """How this kind of source is reached, from a submitted form."""
    kind = KINDS[source.kind]
    if kind.url:
        schemes = ("http", "https") if kind.plain else ("https",)
        return {"url": _check_url(given.get("url", ""), kind.url, schemes)}
    if source.kind == "discovery":
        look = given.get("look", "search")
        if look not in discovery.LOOKS:
            raise SourceError("Choose how to look from the list.")
        try:
            found = discovery.parse_ranges(given.get("ranges", ""), look)
        except ValueError as exc:
            raise SourceError(str(exc)) from exc
        return {"ranges": ", ".join(map(str, found)), "look": look}
    if source.kind == "device":
        host, port = _check_host(given.get("address", ""), 0)
        if port:
            raise SourceError("Enter only the address there, and the port with its way below.")
        return {"host": host}
    if kind.port:
        host, port = _check_host(given.get("address", ""), kind.port)
        return {"host": host, "port": port}
    secure = given.get("secure", "")
    if secure not in DIRECTORY_WAYS:
        raise SourceError("Choose how to connect from the list.")
    host, port = _check_host(given.get("address", ""), ldap.PORTS[secure])
    return {"host": host, "port": port, "secure": secure}


def told_device(source: Source | None) -> Observed | None:
    """What a device is, as far as its ways have told."""
    told = []
    for way in sorted(source.ways if source else (), key=lambda way: WAYS[way.way].rank):
        told += [one for one in device.unpack(way.said) if one.external_id == device.SELF]
    return device.combine(told) if told else None


def fitting_ways(source: Source | None) -> dict[str, Way]:
    """The ways that this device can offer: all of them while nothing is known about it."""
    one = told_device(source)
    return {key: way for key, way in WAYS.items() if device.fits(way, one)}


def fitting_choices(source: Source | None) -> dict[str, dict[str, System]]:
    """By way: the systems that this device can run, and the one that is chosen now."""
    one = told_device(source)
    chosen = {way.way: way.settings.get("system") for way in (source.ways if source else ())}
    return {
        key: {
            name: choice
            for name, choice in way.choices.items()
            if name in device.choices(way, one) or name == chosen.get(key)
        }
        for key, way in WAYS.items()
        if way.choices
    }


def _check_ways(
    db: Session, source: Source, given: Mapping[str, str]
) -> dict[str, tuple[Credential | None, dict[str, object]]]:
    """The login of each way that was filled in, and how the device is reached there."""
    found = {}
    source_host, _ = _check_host(given.get("address", ""), 0)
    # Another address can be another device.
    moved = (source.settings or {}).get("host") != given.get("address", "").strip()
    for key, way in (WAYS if moved else fitting_ways(source)).items():
        chosen = given.get(f"{key}_credential_id", "")
        if not chosen:
            continue
        alone = way.open and chosen == NO_LOGIN
        login = None if alone else _chosen_login(db, chosen, way.logins)
        system = _check_system(way, given.get(f"{key}_system", ""), login)
        settings: dict[str, object] = {"port": _check_port(given, key, way.usual_port(system))}
        if way.board and (own := given.get(f"{key}_address", "").strip()):
            host, port = _check_host(own, 0)
            if port:
                raise SourceError(f"Enter the port for {way.label} in its own field.")
            if host != source_host:
                settings["host"] = host
        if system:
            settings["system"] = system
        if alone:
            settings["open"] = True
        if way.kerberos and _only_kerberos(given, f"{key}_sign_in"):
            settings["only_kerberos"] = True
        found[key] = (login, settings)
    if not found:
        raise SourceError("Choose at least one way to read it.")
    return found


def _chosen_login(db: Session, chosen: str, kinds: Sequence[str]) -> Credential:
    login = None
    try:
        login = db.get(Credential, uuid.UUID(chosen))
    except ValueError:
        pass
    if login is None or login.kind not in kinds:
        raise SourceError("Choose a stored login from the list.")
    return login


def _check_tries(db: Session, given: Mapping[str, str]) -> list[Credential]:
    """The logins that were ticked for a network discovery to try."""
    ticked = [key.removeprefix(TRY) for key in given if key.startswith(TRY)]
    logins = [_chosen_login(db, one, tries.KINDS) for one in ticked]
    if sum(login.kind == "ssh_key" for login in logins) > tries.MOST_KEYS:
        raise SourceError(
            f"Choose {tries.MOST_KEYS} SSH keys at most. Many computers lock out who fails more "
            "often than that."
        )
    return logins


def _check_system(way: Way, chosen: str, login: Credential | None) -> str:
    if not way.choices or login is None:
        return ""
    if chosen not in way.choices:
        raise SourceError(f"Choose the system for {way.label} from the list.")
    system = way.choices[chosen]
    if login.kind not in system.logins:
        kinds = " or ".join(f'"{credentials.KINDS[kind][0]}"' for kind in system.logins)
        raise SourceError(f"{system.label} needs a stored login of the kind {kinds}.")
    return chosen


def _only_kerberos(given: Mapping[str, str], field: str) -> bool:
    chosen = given.get(field, "")
    if chosen not in SIGN_INS:
        raise SourceError("Choose how to sign in from the list.")
    return bool(chosen)


def _check_port(given: Mapping[str, str], key: str, usual: int) -> int:
    raw = given.get(f"{key}_port", "").strip()
    if not raw:
        return usual
    if not (raw.isascii() and raw.isdigit() and len(raw) < 6 and 1 <= int(raw) <= 65535):
        raise SourceError(f"The port for {WAYS[key].label} must be from 1 to 65535.")
    return int(raw)


def _set_ways(
    source: Source,
    chosen: Mapping[str, tuple[Credential | None, dict[str, object]]],
    moved: bool,
) -> None:
    here = {way.way: way for way in source.ways}
    for key, way in here.items():
        if key in chosen:
            continue
        if moved or way.said is None:
            source.ways.remove(way)
        else:
            _stop_reading(way)
    for key, (login, settings) in chosen.items():
        way = here.get(key)
        if way is None:
            source.ways.append(way := SourceWay(way=key, settings={}, error="", refusals=0))
        # A management board can have an address of its own.
        elsewhere = way.settings.get("host") != settings.get("host")
        if moved or elsewhere:
            way.said = way.read_at = None
        other = elsewhere or way.settings.get("system") != settings.get("system")
        choice = any(way.settings.get(name) != settings.get(name) for name in _CHOICES)
        if moved or other or way.settings.get("port") != settings["port"]:
            way.settings = settings  # what was trusted belongs to one address
        elif choice:
            way.settings = _without_choices(way) | settings
        if moved or other or choice or way.credential is not login:
            way.error, way.refusals = "", 0
        way.credential = login
    source.rank = min(WAYS[key].rank for key in chosen)


def _stop_reading(way: SourceWay) -> None:
    """What it told stays recorded: that it is not read says nothing about the device."""
    way.credential, way.error, way.refusals = None, "", 0
    way.settings = _without_choices(way)


def _without_choices(way: SourceWay) -> dict[str, object]:
    return {name: value for name, value in way.settings.items() if name not in _CHOICES}


def _days(given: Mapping[str, str], key: str) -> int | None:
    raw = given.get(key, "").strip()
    if not raw:
        return None
    if not (raw.isascii() and raw.isdigit() and 1 <= int(raw) <= _MAX_DAYS):
        raise SourceError(f"The number of days must be from 1 to {_MAX_DAYS}, or empty.")
    return int(raw)


def _checked(db: Session, source: Source, given: Mapping[str, str]) -> None:
    """Put a submitted form's values on ``source``, or refuse them all."""
    name = given.get("name", "").strip()
    if not 1 <= len(name) <= MAX_NAME:
        raise SourceError(f"A name needs 1 to {MAX_NAME} characters.")
    taken = named(db, name)
    if taken is not None and taken is not source:
        raise SourceError(f"There is already a source named {name}.")
    kind = KINDS[source.kind]
    where = _where(source, given)
    login = None
    if kind.logins:
        login = _chosen_login(db, given.get("credential_id", ""), kind.logins)
    ways = _check_ways(db, source, given) if source.kind == "device" else {}
    to_try = _check_tries(db, given) if source.kind == "discovery" else []
    interval = given.get("interval_minutes", "")
    if interval not in map(str, INTERVALS):
        raise SourceError("Choose how often to sync from the list.")

    before = source.settings or {}
    changed = where | {"interval_minutes": int(interval)}
    if kind.retires:
        changed[RETIRE_AFTER] = _days(given, RETIRE_AFTER) or RETIRE_DAYS
    if kind.people:
        changed[FORGET_AFTER] = _days(given, FORGET_AFTER)
    if source.kind == "ad" and _only_kerberos(given, "sign_in"):
        changed["only_kerberos"] = True
    same = all(before.get(key) == value for key, value in where.items())
    # A trusted certificate belongs to one address.
    if same and before.get("certificate"):
        changed["certificate"] = before["certificate"]
    if ways:
        _set_ways(source, ways, moved=not same)
    source.name, source.settings = name, changed
    source.credential_id = login.id if login else None
    source.logins = to_try


def create(db: Session, kind: str, given: Mapping[str, str]) -> Source:
    if kind not in KINDS:
        raise SourceError("Choose a kind of source from the list.")
    source = Source(kind=kind, rank=KINDS[kind].rank)
    with db.no_autoflush:
        _checked(db, source, given)
    db.add(source)
    db.flush()
    return source


def update(db: Session, source: Source, given: Mapping[str, str]) -> None:
    def sign_in() -> tuple[object, ...]:
        return address(source), source.credential_id, source.settings.get("only_kerberos")

    before = sign_in()
    with db.no_autoflush:
        _checked(db, source, given)
    if sign_in() != before:
        forget_refusal(source)
    db.flush()


@dataclass(frozen=True)
class Offer:
    """What a server shows to prove who it is, for an admin to look at."""

    # The setting it is kept in once trusted.
    key: str
    value: str
    fingerprint: str
    about: tuple[tuple[str, str], ...]


def way_of(source: Source, key: str) -> SourceWay | None:
    """One of its ways that can be read now."""
    return next((way for way in source.ways if way.way == key and way.used), None)


def offer(source: Source, way: SourceWay | None = None) -> Offer:
    """What the server shows now, for one way of a device. No login is sent to it."""
    if way is not None and WAYS[way.way].proof == "host_key":
        found = ssh.fetch_key(source.settings["host"], way.settings["port"])
        return Offer("host_key", found.line, found.fingerprint, (("Kind of key", found.kind),))
    if "url" in source.settings:
        cert = tls.fetch(source.settings["url"])
    else:
        host = way_host(source, way) if way else source.settings["host"]
        port = (way or source).settings["port"]
        cert = tls.fetch(f"tls://{f'[{host}]' if ':' in host else host}:{port}")
    about = (("For", cert.subject), ("Valid until", cert.expires))
    return Offer("certificate", cert.pem, cert.fingerprint, about)


def trust(source: Source, offered: Offer, way: SourceWay | None = None) -> None:
    into = source if way is None else way
    into.settings = into.settings | {offered.key: offered.value}


def trusted(what: Source | SourceWay) -> str:
    """In words, what it must show, or empty when nothing was trusted by hand."""
    if what.settings.get("certificate"):
        cert = tls.describe(what.settings["certificate"])
        return f"{cert.subject}, valid until {cert.expires}"
    if what.settings.get("host_key"):
        found = ssh.describe(what.settings["host_key"])
        return f"{found.kind}, {found.fingerprint}"
    return ""


def has_records(db: Session, source: Source) -> bool:
    """Whether anything recorded came from it. A list of what was found does not count."""
    return db.scalar(
        select(
            exists().where(SourceRecord.source_id == source.id, SourceRecord.asset_id.is_not(None))
        )
    )


def in_history(db: Session, source: Source) -> bool:
    """Whether something recorded, or a line of the history, refers to it."""
    told = select(Change.id).join(SyncRun, SyncRun.id == Change.sync_run_id)
    return has_records(db, source) or db.scalar(
        select(told.where(SyncRun.source_id == source.id).exists())
    )


def only_there(db: Session, source: Source) -> int:
    """How many things in service no other source reads."""
    other, by = aliased(SourceRecord), aliased(Source)
    also = exists().where(
        other.asset_id == SourceRecord.asset_id,
        other.gone_at.is_(None),
        other.source_id == by.id,
        by.id != source.id,
        by.enabled,
    )
    return db.scalar(
        select(func.count(Asset.id.distinct()))
        .join(SourceRecord, SourceRecord.asset_id == Asset.id)
        .where(SourceRecord.source_id == source.id, SourceRecord.gone_at.is_(None))
        .where(Asset.status == "active", ~also)
    )


def remove(db: Session, source: Source, actor: ledger.Actor) -> bool:
    """Take it off the list for good. What it recorded stays, and the history refers to it.
    When there is nothing of that, it is deleted completely, and this returns False."""
    # A sync that is writing now is waited for, and one that still reads finds it removed.
    ledger.hold_syncs(db)
    if not in_history(db, source):
        _delete(db, source)
        return False
    forget_refusal(source)
    source.removed_at, source.enabled, source.live_since = utcnow(), False, None
    source.credential_id, source.rank, source.logins = None, _LAST_RANK, []
    for way in source.ways:
        _stop_reading(way)
    db.execute(sql_delete(SyncRun).where(SyncRun.source_id == source.id, SyncRun.state == "queued"))
    db.flush()
    ledger.give_way(db, source, actor)
    return True


def _delete(db: Session, source: Source) -> None:
    if db.scalar(
        select(exists().where(SyncRun.source_id == source.id, SyncRun.state == "running"))
    ):
        raise SourceError("A sync of this source is running. Try again when it is done.")
    for table in (SourceRecord, SyncRun):
        db.execute(sql_delete(table).where(table.source_id == source.id))
    db.flush()
    db.delete(source)


# ---- how it is doing ----


def seen_elsewhere() -> ColumnElement[bool]:
    """For a query of records: whether another source has seen the same thing since. Only
    an account in a directory proves an account, and it proves nothing else."""
    other, by, own = aliased(SourceRecord), aliased(Source), aliased(Source)
    proof = [key for key, kind in KINDS.items() if kind.proof]
    return exists().where(
        other.asset_id == SourceRecord.asset_id,
        other.source_id != SourceRecord.source_id,
        other.source_id == by.id,
        by.enabled,
        own.id == SourceRecord.source_id,
        or_(by.kind.in_(proof), by.kind == own.kind),
        other.missing_since.is_(None),
        other.gone_at.is_(None),
        other.last_seen_at > SourceRecord.missing_since,
    )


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
            ~seen_elsewhere(),
        )
    )


def waiting_records(source_id: int) -> Select:
    """Those that stay so for days, or until a person decides. After one miss a second look
    follows."""
    return missing_records(source_id).where(SourceRecord.missing_runs != 1)


def retire_days(source: Source) -> int:
    """How long something may be missing before it is retired."""
    return source.settings.get(RETIRE_AFTER) or RETIRE_DAYS


def too_many(gone: int, in_service: int) -> bool:
    """Whether that many at once look more like lost permissions than like a clean-up."""
    return gone > _HOLD_NUMBER and gone > in_service * _HOLD_SHARE


def built_in(template: SourceRecord) -> bool:
    """Whether it comes with the system, and nobody made it."""
    return dict(template.raw["facts"]).get("Built in") == "Yes"


def templates(records: Sequence[SourceRecord]) -> dict[str, list[SourceRecord]]:
    """The templates among what a source lists, by name: those that someone made, and those that
    come with the system."""
    found: dict[str, list[SourceRecord]] = {"own": [], "built_in": []}
    rows = [row for row in records if row.raw.get("kind") == "template"]
    for row in sorted(rows, key=lambda row: (row.raw["name"].casefold(), row.id)):
        found["built_in" if built_in(row) else "own"].append(row)
    return found


def overdue(source: Source, now: dt.datetime) -> bool:
    """Whether it was not read completely for longer than its schedule explains."""
    allowed = dt.timedelta(minutes=max(3 * source.settings["interval_minutes"], 60))
    return now - (source.last_success_at or source.created_at) > allowed


def is_account(record: SourceRecord, source: Source) -> bool:
    """Whether it is only the account of a machine, whose end says nothing about the machine."""
    return record.asset.kind in MACHINE_KINDS and not KINDS[source.kind].proof


def waiting(db: Session, source_id: int) -> list[SourceRecord]:
    """What is missing and still in service, by name."""
    return list(
        db.scalars(
            waiting_records(source_id)
            .options(joinedload(SourceRecord.asset))
            .order_by(func.lower(Asset.name), Asset.id)
        )
    )


class Outlook(NamedTuple):
    """What becomes of something that its source no longer lists."""

    record: SourceRecord
    words: str
    # The day that it is settled by itself, in words. Empty: a person decides.
    when: str = ""
    # It is only the account of a machine, which stays in service.
    account: bool = False


def outlook(db: Session, source: Source, zone: dt.tzinfo) -> list[Outlook]:
    """Everything that is waiting, each with what happens next."""
    rows = waiting(db, source.id)
    if not source.enabled:
        why = "because this source was removed" if source.removed_at else ""
        why = why or "while this source is turned off"
        return [Outlook(row, f"Nothing, {why}") for row in rows]
    now, days = utcnow(), dt.timedelta(days=retire_days(source))
    due = {row.id: max(now, row.delete_seen_at or row.missing_since + days) for row in rows}
    # What was missed by the same reading comes due at the same one.
    together: dict[dt.datetime, set[int]] = defaultdict(set)
    for row in rows:
        if not (is_account(row, source) or _stays(row) or row.asset.kind == CONTAINER):
            together[due[row.id]].add(row.id)
    held: set[int] = set()
    left = _in_service(db, source) if together else 0
    for moment in sorted(together):
        ripe = held | together[moment]
        if too_many(len(ripe), left):
            held = ripe
        else:
            left -= len(ripe)
    found = []
    for row in rows:
        day = due[row.id].astimezone(zone).date().isoformat()
        when = f"on {day}" if due[row.id] > now else "at the next complete reading"
        if is_account(row, source):
            words = f"Only the account is gone. What it says is dropped {when}"
            found.append(Outlook(row, words, when, account=True))
        elif why := _stays(row) or ("Many disappeared at once" if row.id in held else ""):
            found.append(Outlook(row, f"{why}, so someone has to confirm it"))
        elif row.asset.kind == CONTAINER:
            when = "once no other source lists it either"
            found.append(Outlook(row, f"Retired {when}", when))
        else:
            found.append(Outlook(row, f"Retired {when}, unless it comes back", when))
    return found


def _in_service(db: Session, source: Source) -> int:
    return db.scalar(
        select(func.count(Asset.id.distinct()))
        .join(SourceRecord, SourceRecord.asset_id == Asset.id)
        .where(SourceRecord.source_id == source.id, Asset.status == "active")
        .where(Asset.kind != CONTAINER)
    )


def _stays(record: SourceRecord) -> str:
    """Why no number of days settles this one, or empty."""
    if record.raw.get("replaced"):
        return "Another device answers at its address now"
    if record.missing_runs:
        return ""
    if record.source.kind == "ad":
        return "Another domain is read now"
    if record.source.kind == "unifi":
        return "Its site is not listed now"
    if record.asset.kind == CONTAINER:
        return f"{record.asset.shown.get('computer', 'Its computer')} is not listed now"
    return "Its pool is not connected"


def _retired(db: Session, source: Source) -> bool:
    """Whether everything it ever reported is out of service."""
    states = db.scalars(
        select(Asset.status)
        .join(SourceRecord, SourceRecord.asset_id == Asset.id)
        .where(SourceRecord.source_id == source.id)
        .where(Asset.kind.not_in(("network", "storage", CONTAINER)))
        .where(~SourceRecord.external_id.startswith("vm:"))
    ).all()
    return bool(states) and "active" not in states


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


def _about_missing(rows: Sequence[Outlook]) -> list[str]:
    def many(number: int, what: str = "item") -> str:
        return f"{number} {what} is" if number == 1 else f"{number} {what}s are"

    accounts = [row for row in rows if row.account]
    dated = [row for row in rows if row.when and not row.account]
    found = []
    if left := len(rows) - len(accounts) - len(dated):
        found.append(
            f"{many(left)} no longer listed there. "
            "They stay in service until someone confirms that they are gone."
        )
    if dated:
        # The words for a day sort by it, and "at the next" goes before "on".
        first, last = min(row.when for row in dated), max(row.when for row in dated)
        when = first if first == last else f"in turn, the first {first}"
        found.append(
            f"{many(len(dated))} no longer listed there. What does not come back is retired {when}."
        )
    if accounts:
        first = min(row.when for row in accounts)
        found.append(
            f"{many(len(accounts), 'computer account')} no longer listed there. What the "
            f"directory said is dropped {first}, and the computer stays in service."
        )
    return found


def problems(db: Session, source: Source, zone: dt.tzinfo) -> list[tuple[str, str]]:
    """What needs someone's attention: ("crit" or "warn", words). ``zone``: that of the dates."""
    if not source.enabled:
        return []
    now = utcnow()
    found = []
    last = last_finished(db, source)
    kind = KINDS[source.kind]
    if kind.single and _retired(db, source):
        return []  # what it reads is gone, and someone said so
    old = "crit"
    if last and last.state == "failed":
        # A single device that does not answer is often only switched off.
        old = "warn" if kind.single else "crit"
        why = waiting_source(db, source) or last.error
        found.append((old, f"The last sync failed. {why}"))
    elif last and last.state == "partial":
        found.append(("warn", f"The last sync did not read everything. {last.error}"))
    if overdue(source, now):
        found.append((old, "It has not been read completely for a while: what is shown is old."))
    found += [("warn", words) for words in _about_missing(outlook(db, source, zone))]
    expires = token_expires(source)
    if expires and expires - now < _TOKEN_WARNING:
        day = expires.date().isoformat()
        words = f"expired on {day}" if expires <= now else f"expires on {day}"
        found.append(("warn", f"Its token {words}. Make a new one and put it in the stored login."))
    return found


def how_it_looks(source: Source) -> str:
    """For a network discovery."""
    return source.settings.get("look", "search")


# ---- what was found, and how it can be read ----


def suggested(raw: str) -> dict[str, str]:
    """The ways in a list like ``ssh,api:opnsense``, each with its system or nothing. What
    is not known is left out: the list can come from a web address."""
    found = {}
    for one in raw.split(","):
        key, _, system = one.partition(":")
        if key in WAYS and (not system or system in WAYS[key].choices):
            found[key] = system
    return found


class Suggestion(NamedTuple):
    """A kind of source that fits something that was found."""

    kind: str
    label: str
    # With the port, when it is not the usual one of the web.
    address: str


class Found(NamedTuple):
    """Something that answered, or that a controller sees."""

    record: SourceRecord
    address: str
    name: str
    ports: str
    # (its page, its name) when it is recorded already
    owner: tuple[str, str] | None
    card: str = ""
    maker: str = ""
    model: str = ""
    # In words, all that fit.
    fitting: str = ""
    # Those of them that nothing uses yet: ways of a device, as suggested() reads them, and
    # sources of their own.
    ways: str = ""
    kinds: tuple[Suggestion, ...] = ()
    # The source of the kind "device" that reads it already.
    reader: int | None = None
    # Its IPv6 addresses, besides the address above.
    sixes: str = ""
    # By way, the ID of the stored login that it accepted there.
    accepts: Mapping[str, str] = {}
    # What its SSH server showed then.
    host_key: str = ""

    @property
    def lets_in(self) -> str:
        """In words, where it accepted a stored login."""
        return ", ".join(sorted(WAYS[way].label for way in self.accepts if way in WAYS))


class _Used:
    """What is read already, by address, by name and by asset."""

    def __init__(self, db: Session) -> None:
        self._used: dict[object, set[str]] = {}
        self._readers: dict[object, int] = {}
        sources = {
            source.id: source for source in db.scalars(listed().order_by(None).order_by(Source.id))
        }
        for source in sources.values():
            given = source.settings
            host = urlsplit(given.get("url", "")).hostname or given.get("host", "")
            self._add(host, source)
            for way in source.ways:
                self._add(way_host(source, way), source)
        # Something with several addresses is read at one of them.
        rows = db.execute(
            select(SourceRecord.asset_id, SourceRecord.source_id, SourceRecord.external_id)
            .join(Asset, Asset.id == SourceRecord.asset_id)
            .where(Asset.kind == "device", SourceRecord.gone_at.is_(None))
        )
        for asset_id, source_id, external_id in rows:
            source = sources.get(source_id)
            if source is None:
                continue
            if source.kind != "device" or external_id == device.SELF:
                self._add(asset_id, source)

    def _add(self, key: object, source: Source) -> None:
        if not key:
            return
        ways = {way.way for way in source.ways if way.used}
        self._used.setdefault(key, set()).update(ways or {f"kind:{source.kind}"})
        if source.kind == "device":
            self._readers.setdefault(key, source.id)

    def there(self, *keys: object) -> tuple[set[str], int | None]:
        """The ways and kinds in use, and the source that reads it as a device."""
        used = set().union(*(self._used.get(key, ()) for key in keys))
        return used, next((self._readers[key] for key in keys if key in self._readers), None)

    def places(self, db: Session) -> dict[str, list[str]]:
        """The ways of devices in use, by address, name and network card, for app/collectors/
        tries.py. A device that is read counts with all of its addresses."""
        found: dict[str, set[str]] = defaultdict(set)
        ids = [key for key in self._used if isinstance(key, int)]
        for key, ways in self._used.items():
            if isinstance(key, str):
                found[key.lower()] |= ways
        told = select(
            Asset.id, Asset.shown["ip_address"].astext, Asset.shown["mac_address"].astext
        ).where(Asset.id.in_(ids))
        cards = (
            select(SourceRecord.asset_id, Identifier.value)
            .join(SourceRecord, SourceRecord.id == Identifier.source_record_id)
            .where(Identifier.kind == "mac", SourceRecord.gone_at.is_(None))
            .where(SourceRecord.asset_id.in_(ids))
        )
        for asset_id, *all_of_it in (*db.execute(told), *db.execute(cards)):
            for key in ", ".join(filter(None, all_of_it)).split(", "):
                found[key] |= self._used[asset_id]
        return {
            key: sorted(ways & WAYS.keys()) for key, ways in found.items() if ways & WAYS.keys()
        }


def _suggest(
    fitting: str, address: str, used: Collection[str]
) -> tuple[str, str, tuple[Suggestion, ...]]:
    """(all in words, the ways that nothing uses yet, the kinds that nothing uses yet)"""
    words, ways, kinds = [], [], []
    for one in filter(None, fitting.split(",")):
        key, _, more = one.partition(":")
        if key == "kind":
            kind, _, port = more.partition(":")
            if kind not in KINDS:
                continue
            words.append(KINDS[kind].label)
            if address and f"kind:{kind}" not in used:
                where = f"{address}:{port}" if port else address
                kinds.append(Suggestion(kind, KINDS[kind].label, where))
        elif key in suggested(one):
            chosen = WAYS[key].choices.get(more)
            words.append(f"{WAYS[key].label} for {chosen.label}" if chosen else WAYS[key].label)
            if key not in used:
                ways.append(one)
    return ", ".join(sorted(words, key=str.lower)), ",".join(ways), tuple(kinds)


def found_devices(db: Session, records: Sequence[SourceRecord]) -> dict[str, list]:
    """What a network discovery or a controller found: ``new``, and ``known`` with the asset
    or the source that already has the address or the network card."""
    owners: dict[str, tuple[str, str]] = {}
    for source in db.scalars(listed().order_by(None).order_by(Source.id)):
        if host := source.settings.get("host"):
            for one in (host, *(way_host(source, way) for way in source.ways)):
                owners[one] = (f"/sources/{source.id}", source.name)
    rows = db.execute(
        select(
            Asset.id,
            Asset.name,
            Asset.shown["ip_address"].astext,
            Asset.shown["mac_address"].astext,
        ).where(
            Asset.status == "active",
            or_(Asset.shown.has_key("ip_address"), Asset.shown.has_key("mac_address")),
        )
    )
    for asset_id, name, *addresses in rows:
        for one in ", ".join(filter(None, addresses)).split(", "):
            owners[one] = (f"/assets/{asset_id}", name)
    used = _Used(db)
    cards = db.execute(
        select(Identifier.value, Asset.id, Asset.name)
        .join(SourceRecord, SourceRecord.id == Identifier.source_record_id)
        .join(Asset, Asset.id == SourceRecord.asset_id)
        .where(Identifier.kind.in_(("mac", "board")))
        .where(Asset.status == "active", SourceRecord.gone_at.is_(None))
    )
    for card, asset_id, name in cards:
        owners.setdefault(card, (f"/assets/{asset_id}", name))
    result: dict[str, list] = {"new": [], "known": []}
    for record in records:
        facts = dict(record.raw["facts"])
        card = facts.get("MAC address", "")
        address = facts.get("Address") or ("" if card else record.external_id)
        name, sixes = facts.get("Name", ""), facts.get("IPv6 addresses", "")
        accepts = facts.get("Accepts", "")
        if card and "Ways" not in facts:
            owner = owners.get(card)  # a controller always knows it
        else:
            keys = (address, card, *sixes.split(", "), name.lower())
            owner = next((owners[key] for key in keys if key and key in owners), None)
        asset = owner[0].removeprefix("/assets/") if owner else ""
        there, reader = used.there(address, name.lower(), int(asset) if asset.isdigit() else None)
        fitting, ways, kinds = _suggest(facts.get("Ways", ""), address, there)
        result["known" if owner else "new"].append(
            Found(
                record,
                address,
                name,
                facts.get("Ports", ""),
                owner,
                card,
                facts.get("Maker", ""),
                facts.get("Model", ""),
                fitting,
                ways,
                kinds,
                reader,
                sixes,
                dict(one.split(":", 1) for one in accepts.split(",") if one),
                facts.get("Host key", ""),
            )
        )
    for rows in result.values():
        rows.sort(key=lambda one: (not one.address, in_order(one.address), one.name.lower()))
    return result


def in_order(address: str) -> tuple[int, int]:
    """IPv4 before IPv6, and each by number."""
    found = ipaddress.ip_address(address) if address else ipaddress.ip_address(0)
    return found.version, int(found)
