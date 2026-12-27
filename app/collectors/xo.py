"""Xen Orchestra: pools, hosts, virtual machines with their snapshots, storage, networks,
templates and backup jobs.

Uses the REST API with a token. Everything is a GET, apart from choosing which
events to be told about, which changes nothing in Xen Orchestra.
"""

from __future__ import annotations

import datetime as dt
import ipaddress
import json
import re
from collections import defaultdict
from collections.abc import Callable, Iterator
from typing import Any

import httpx

from app.collectors import web
from app.collectors.base import CollectorError, Listing, Observed, Part
from app.collectors.values import digest, moment_text, real, serial_key, size_text
from app.collectors.values import text as _text
from app.collectors.web import Unavailable

API = "/rest/v0"

# Without these the picture is not whole, so nothing may be counted as missing.
_NEEDED = {
    "pools": "id,name_label",
    "hosts": "id,$pool,name_label,name_description,hostname,address,version,productBrand,"
    "bios_strings,CPUs,cpus,memory,tags,power_state,enabled",
    "vms": "id,$pool,$container,name_label,name_description,tags,power_state,CPUs,memory,"
    "os_version,addresses,boot,secureBoot,VTPMs,snapshots,high_availability,auto_poweron,"
    "installTime,creation,other,blockedOperations",
    "vbds": "id,VM,VDI,position,is_cd_drive",
    "vdis": "id,$SR,name_label,size",
    "vifs": "id,$VM,$network,device,MAC",
    "networks": "id,$pool,name_label,name_description,bridge,other_config,MTU,tags",
    "pifs": "id,$host,$network,device,deviceName,vlan,physical,mac,ip,netmask,gateway,"
    "management,isBondMaster",
    "srs": "id,$pool,name_label,name_description,SR_type,content_type,shared,is_tools_sr,size,tags",
    "pbds": "id,SR,host,device_config",
}
# These only add detail.
_EXTRA = {
    "pcis": "id,$host,class_name,device_name",
    "users": "id,name",
    "servers": "label,host,status,enabled",
    "vm-snapshots": "id,$snapshot_of,snapshot_time,name_label,name_description,other",
    "vm-templates": "id,$pool,name_label,name_description,isDefaultTemplate,other,"
    "blockedOperations",
    "backup-jobs": "id,name,mode,vms,type,compression,proxy,remotes,sourceRemote,srs,settings",
    "schedules": "id,jobId,cron,timezone,enabled",
}
_WORDS = {
    "pools": "Pools",
    "hosts": "Hosts",
    "vms": "Virtual machines",
    "vbds": "Disk connections",
    "vdis": "Disks",
    "vifs": "Network cards of virtual machines",
    "networks": "Networks",
    "pifs": "Network cards of hosts",
    "srs": "Storage",
    "pbds": "Storage connections",
    "pcis": "Expansion cards of hosts",
    "users": "User names",
    "servers": "Connections to pools",
    "vm-snapshots": "Snapshots",
    "vm-templates": "Templates",
    "backup-jobs": "Backup jobs",
    "schedules": "Backup schedules",
}
# What to be told about. Xen Orchestra leaves out changes that touch none of the fields,
# so nothing here may be a figure that moves by itself, such as memory in use.
_WATCHED = {
    "pool": ["id", "name_label"],
    "host": ["id", "name_label", "address", "version", "bios_strings", "tags", "power_state"],
    "VM": [
        "id",
        "name_label",
        "name_description",
        "tags",
        "power_state",
        "$container",
        "CPUs",
        "memory",
        "os_version",
        "addresses",
        "$VBDs",
        "VIFs",
    ],
    "VBD": ["id", "VM", "VDI"],
    "VDI": ["id", "size", "name_label", "$SR"],
    "VIF": ["id", "$VM", "$network", "MAC"],
    "network": ["id", "name_label", "PIFs"],
    "PIF": ["id", "ip", "netmask", "vlan", "mac", "$network"],
    "SR": ["id", "name_label", "$PBDs"],
    "PBD": ["id", "device_config"],
}
# An older version may not offer these.
_WATCHED_TOO = {
    "VM-snapshot": ["id", "name_label", "name_description", "other"],
    "VM-template": ["id", "name_label", "name_description"],
    "backup-job": ["id", *_EXTRA["backup-jobs"].split(",")[1:]],
    "schedule": _EXTRA["schedules"].split(","),
}
# Backups make and remove disks all the time. A disk that matters comes with a VBD.
_ONLY_UPDATES = {"VDI"}
# What a backup calls its snapshot until it is marked as one.
_NOT_MARKED_YET = "xo-backup-temp-snapshot-name"


# ---- talking to Xen Orchestra ----


class Client:
    def __init__(self, url: str, token: str, certificate: str | None = None) -> None:
        self.url = url
        self._token = web.checked_token(token)
        cookie = {"Cookie": f"authenticationToken={token}"}
        self._web = web.Web(url, cookie, certificate)
        self._http = self._web.http

    def __enter__(self) -> Client:
        return self

    def __exit__(self, *_: object) -> None:
        self._web.close()

    def _get(self, path: str, fields: str = "") -> httpx.Response:
        answer = self._web.get(API + path, {"fields": fields} if fields else {})
        if answer.status_code == 401:
            raise CollectorError(
                "Xen Orchestra does not accept the token. It may have expired or been revoked."
            )
        return answer

    def collection(self, name: str, fields: str) -> list[dict[str, Any]]:
        answer = self._get(f"/{name}", fields)
        if answer.status_code == 403:
            raise Unavailable("this account may not read it")
        if answer.is_redirect:
            raise self._web.elsewhere(answer)
        if answer.status_code != 200:
            raise Unavailable(f"Xen Orchestra answered with error {answer.status_code}")
        try:
            rows = answer.json()
        except ValueError as exc:
            raise Unavailable("the answer is not from Xen Orchestra's REST API") from exc
        if not isinstance(rows, list) or not all(isinstance(row, dict) for row in rows):
            raise Unavailable("the answer is not a list")
        return rows

    def token_expires(self) -> dt.datetime | None:
        """When the token stops working, if Xen Orchestra will say."""
        try:
            # /users/me answers with a redirect to the user's own address.
            where = self._get("/users/me").headers.get("location", "")
            found = re.fullmatch(rf"{API}/users/([\w-]+)", where)
            if not found:
                return None
            for row in self.collection(f"users/{found[1]}/authentication_tokens", ""):
                # The list has every token of the user, each usable: none leaves this loop.
                if row.get("id") == self._token:
                    return dt.datetime.fromtimestamp(row["expiration"] / 1000, dt.UTC)
        except (Unavailable, KeyError, TypeError, ValueError, OverflowError, OSError):
            pass
        return None

    def events(self) -> Iterator[tuple[str, str]]:
        """("ready", "") once listening, then ("changed", "") and ("removed", ID) as they
        happen, and ("ping", "") in between. Ends when Xen Orchestra closes the stream."""
        try:
            # A ping comes every 30 seconds, so a longer silence means the line is dead.
            patient = httpx.Timeout(90, connect=10)
            with self._http.stream("GET", f"{API}/events", timeout=patient) as got:
                if got.status_code != 200:
                    raise CollectorError(
                        f"Xen Orchestra offers no live changes (error {got.status_code})."
                    )
                kind = ""
                for line in got.iter_lines():
                    name, _, value = line.partition(":")
                    if name == "event":
                        kind = value.strip()
                    elif name == "data":
                        yield from self._event(kind, value)
        except httpx.HTTPError as exc:
            raise self._web.explain(exc) from exc

    def _event(self, kind: str, data: str) -> Iterator[tuple[str, str]]:
        if kind == "ping":
            yield "ping", ""
            return
        try:
            content = json.loads(data)
            if kind == "init":
                self._subscribe(str(content["id"]))
                yield "ready", ""
            elif kind in ("add", "update", "remove"):
                about = content.get("$subscription")
                if about in _ONLY_UPDATES and kind != "update":
                    return
                if about == "VM-snapshot" and _of_a_backup(content):
                    return
                if kind == "remove":
                    yield "removed", (_TEMPLATE if about == "VM-template" else "") + content["id"]
                else:
                    yield "changed", ""
        except (ValueError, KeyError, TypeError, AttributeError) as exc:
            raise CollectorError("Xen Orchestra sent an event that cannot be read.") from exc

    def _subscribe(self, connection: str) -> None:
        """The only thing ever sent: which events this one connection wants."""
        if not re.fullmatch(r"[\w-]+", connection):
            raise CollectorError("Xen Orchestra sent an event that cannot be read.")
        for collection, fields in (_WATCHED | _WATCHED_TOO).items():
            answer = self._http.post(
                f"{API}/events/{connection}/subscriptions",
                json={"collection": collection, "fields": fields},
            )
            if answer.status_code != 201 and collection in _WATCHED:
                raise CollectorError(
                    f"Xen Orchestra refused to report live changes (error {answer.status_code})."
                )


def connect(settings: dict, login: dict[str, str]) -> Client:
    return Client(settings["url"], login["token"], settings.get("certificate"))


# ---- what the button "Test connection" shows ----


def check(client: Client) -> tuple[list[tuple[str, int | None, str]], dt.datetime | None]:
    """Per thing to read (what, how many, or why not), and when the token expires."""
    found: list[tuple[str, int | None, str]] = []
    for name, fields in (_NEEDED | _EXTRA).items():
        try:
            found.append((_WORDS[name], len(client.collection(name, fields)), ""))
        except Unavailable as exc:
            found.append((_WORDS[name], None, str(exc)))
    return found, client.token_expires()


# ---- reading everything ----


def read(client: Client) -> Listing:
    listing = Listing()
    rows: dict[str, list[dict]] = {}
    failed: set[str] = set()
    for name, fields in (_NEEDED | _EXTRA).items():
        try:
            rows[name] = client.collection(name, fields)
        except Unavailable as exc:
            rows[name] = []
            failed.add(name)
            listing.problems.append(f"{_WORDS[name]}: {exc}.")
            if name in _NEEDED:
                listing.complete = False
    if {"hosts", "vms", "networks", "srs"} <= failed:
        raise CollectorError(" ".join(listing.problems))
    # A pool can drop out halfway, and then the later lists lack what it holds. Only a
    # pool that is there before and after was read whole.
    pools = {row["id"]: _text(row.get("name_label")) for row in rows["pools"] if row.get("id")}
    try:
        still = {row.get("id") for row in client.collection("pools", _NEEDED["pools"])}
    except Unavailable:
        still = set()
    listing.scopes = {pool for pool in pools if pool in still}
    if not listing.scopes and "pools" not in failed:
        listing.problems.append(
            "Xen Orchestra lists no pool: it is not connected to one, or this account may see none."
        )
    _Reader(rows, failed, pools, listing).run()
    expires = client.token_expires()
    listing.status = {
        "pools": sorted(pools.values()),
        "not_connected": sorted(
            _text(row.get("label")) or _text(row.get("host")) or "a server without a name"
            for row in rows["servers"]
            if row.get("enabled") and row.get("status") != "connected"
        ),
        "token_expires": expires.isoformat() if expires else "",
    }
    return listing


def _dict(value: object) -> dict:
    return value if isinstance(value, dict) else {}


def _tags(row: dict) -> str:
    tags = row.get("tags")
    return ", ".join(sorted(filter(None, map(_text, tags)))) if isinstance(tags, list) else ""


def _from_unix(value: object) -> dt.date | None:
    if not isinstance(value, int | float) or value <= 0:
        return None
    try:
        return dt.datetime.fromtimestamp(value, dt.UTC).date()
    except (ValueError, OverflowError, OSError):
        return None


# Of a backup job, what only the fact that it changed is kept of: it can hold addresses.
_SETTINGS = ("type", "compression", "proxy", "remotes", "sourceRemote", "srs", "settings")
_STORAGE_TYPES = {
    "ext": "Local (EXT)",
    "xfs": "Local (XFS)",
    "lvm": "Local (LVM)",
    "largeblock": "Local (large block)",
    "zfs": "Local (ZFS)",
    "file": "Local (file)",
    "nfs": "NFS",
    "smb": "SMB",
    "cifs": "SMB",
    "iso": "ISO library",
    "lvmoiscsi": "iSCSI",
    "lvmohba": "Fibre Channel",
    "lvmofcoe": "FCoE",
    "linstor": "XOSTOR",
    "cephfs": "CephFS",
    "glusterfs": "GlusterFS",
    "moosefs": "MooseFS",
}
_CARDS = {
    "VGA compatible controller": "Graphics",
    "3D controller": "Graphics",
    "Display controller": "Graphics",
    "Non-Volatile memory controller": "NVMe drive or controller",
    "RAID bus controller": "RAID controller",
    "Serial Attached SCSI controller": "SAS controller",
    "Fibre Channel": "Fibre Channel card",
}


# A virtual machine that is made a template keeps its ID.
_TEMPLATE = "template:"


def _of_a_backup(row: dict) -> bool:
    """Whether a backup job made this, also when a person started that."""
    marked = any(key.startswith("xo:backup:") for key in _dict(row.get("other")))
    return marked or row.get("name_label") == _NOT_MARKED_YET


def _copy(vm: dict) -> bool:
    """A replica a backup job keeps, or a virtual machine still being imported. Neither
    counts. A replica that was cloned to be used can be started, and then it does."""
    if _text(vm.get("name_label")).startswith("[Importing"):
        return True
    return _of_a_backup(vm) and "start" in _dict(vm.get("blockedOperations"))


def _address(config: dict) -> str:
    """Where a storage is, from its connection. Only these parts: the rest can hold
    passwords."""
    server, path = _text(config.get("server")), _text(config.get("serverpath"))
    where = f"{server}:{path}" if server and path else server
    if not where:
        where = _text(config.get("target"))
        if where and _text(config.get("targetIQN")):
            where += f" {_text(config['targetIQN'])}"
    if not where:
        where = _text(config.get("location"))
        if where.startswith("/") and not where.startswith("//"):
            where = ""  # a folder on the host itself
    return re.sub(r"//[^/@]*@", "//", where)


class _Reader:
    """Turns the rows of every collection into objects, each with what belongs to it."""

    def __init__(
        self, rows: dict[str, list[dict]], failed: set[str], pools: dict[str, str], listing: Listing
    ) -> None:
        self.rows = rows
        self.failed = failed
        self.pools = pools
        self.listing = listing
        self.names = {
            row.get("id"): _text(row.get("name_label"))
            for name in ("hosts", "networks", "srs", "vms")
            for row in rows[name]
        }
        self.host_ids = {row.get("id") for row in rows["hosts"]}
        self.disks = {row.get("id"): row for row in rows["vdis"]}
        self.users = {row.get("id"): _text(row.get("name")) for row in rows["users"]}
        self.vbds = self._group("vbds", "VM")
        self.vifs = self._group("vifs", "$VM")
        self.host_pifs = self._group("pifs", "$host")
        self.network_pifs = self._group("pifs", "$network")
        self.host_pbds = self._group("pbds", "host")
        self.sr_pbds = self._group("pbds", "SR")
        self.pcis = self._group("pcis", "$host")
        self.snapshots = self._group("vm-snapshots", "$snapshot_of")

    def _group(self, name: str, key: str) -> dict[str, list[dict]]:
        result: dict[str, list[dict]] = defaultdict(list)
        for row in self.rows[name]:
            result[row.get(key)].append(row)
        return result

    def run(self) -> None:
        for name, make in (
            ("hosts", self.host),
            ("vms", self.vm),
            ("networks", self.network),
            ("srs", self.storage),
            ("vm-templates", self.template),
            ("backup-jobs", self.backup_job),
        ):
            for row in self.rows[name]:
                self._one(name, row, make)
        for name, kind in (("vm-templates", "template"), ("backup-jobs", "backup_job")):
            if name not in self.failed:
                self.listing.told.add(kind)

    def _one(self, name: str, row: dict, make: Callable[[dict], Observed | None]) -> None:
        if not isinstance(row.get("id"), str):
            self.listing.complete = False
            self.listing.problems.append(f"{_WORDS[name]}: one has no ID.")
            return
        try:
            found = make(row)
        except (KeyError, TypeError, ValueError, AttributeError, IndexError):
            # One odd object must not stop the rest, nor pass for a deleted one.
            found = None
            label = _text(row.get("name_label")) or _text(row.get("name")) or row["id"]
            self.listing.problems.append(f"{_WORDS[name]}: {label} could not be read.")
        if found is None:
            self.listing.also_present.add((_TEMPLATE if name == "vm-templates" else "") + row["id"])
        else:
            self.listing.objects.append(found)

    def _start(self, row: dict, kind: str) -> Observed:
        found = Observed(
            external_id=row["id"],
            kind=kind,
            name=_text(row.get("name_label")) or row["id"],
            scope=_text(row.get("$pool")),
        )
        found.fields["name"] = found.name
        # The same one when the pool is also read another way.
        found.identifiers.add(("uuid", row["id"]))
        if self.pools.get(found.scope):
            found.facts.append(("Pool", self.pools[found.scope]))
        return found

    # -- hosts --

    def host(self, row: dict) -> Observed:
        found = self._start(row, "device")
        bios = _dict(row.get("bios_strings"))
        maker, model = real(bios.get("system-manufacturer")), real(bios.get("system-product-name"))
        board_maker = real(bios.get("baseboard-manufacturer"))
        board = real(bios.get("baseboard-product-name"))
        serial = real(bios.get("system-serial-number"))
        pifs = [pif for pif in self.host_pifs[row["id"]] if isinstance(pif.get("id"), str)]
        pifs.sort(key=lambda pif: (not pif.get("management"), _text(pif.get("device"))))
        physical = [pif for pif in pifs if pif.get("physical")]
        brand = _text(row.get("productBrand"))
        found.fields |= {
            "device_type": "Server",
            "manufacturer": maker or board_maker,
            "model": model or board,
            # Self-built: the mainboard is the model, so its number goes with it.
            "serial_number": serial or ("" if model else real(bios.get("baseboard-serial-number"))),
            "os": f"{brand} {_text(row.get('version'))}".strip(),
            "firmware": _text(bios.get("bios-version")),
            "memory": size_text(_dict(row.get("memory")).get("size")),
            "ip_address": ", ".join(
                filter(None, [_text(row.get("address")), *(_text(pif.get("ip")) for pif in pifs)])
            ),
            "mac_address": ", ".join(_text(pif.get("mac")) for pif in physical),
        }
        found.identifiers |= {("mac", _text(pif.get("mac")).lower()) for pif in physical}
        if number := serial_key(found.fields["manufacturer"], serial):
            found.identifiers.add(("serial", number))

        chip = _dict(row.get("CPUs"))
        sockets = _dict(row.get("cpus")).get("sockets")
        if _text(chip.get("modelname")):
            threads = chip.get("cpu_count", "")
            for number in range(1, min(sockets if isinstance(sockets, int) else 1, 64) + 1):
                found.parts.append(
                    Part(
                        f"cpu:{number}",
                        "cpu",
                        str(number),
                        model=re.sub(r"\s+", " ", chip["modelname"]),
                        details=f"{threads} threads in this host" if threads else "",
                    )
                )
        if board:
            found.parts.append(
                Part(
                    "board",
                    "other",
                    "Mainboard",
                    model=f"{board_maker} {board}".strip(),
                    serial_number=real(bios.get("baseboard-serial-number")),
                )
            )
        for card in self.pcis[row["id"]]:
            what = _CARDS.get(_text(card.get("class_name")))
            if what and _text(card.get("device_name")):
                found.parts.append(
                    Part(card["id"], "other", _text(card["device_name"]), details=what)
                )
        for pif in physical:
            found.parts.append(
                Part(
                    pif["id"],
                    "port",
                    _text(pif.get("device")),
                    model=_text(pif.get("deviceName")),
                    details=_text(pif.get("mac")),
                )
            )

        found.links = {("connected_to", _text(pif.get("$network"))) for pif in pifs}
        found.links |= {("connected_to", _text(pbd.get("SR"))) for pbd in self.host_pbds[row["id"]]}
        if self.failed & {"pifs", "pbds"}:
            found.keep_links.add("connected_to")
        if "pifs" in self.failed:
            found.keep_parts.add("port")
            found.keep_fields |= {"ip_address", "mac_address"}
        if "pcis" in self.failed:
            found.keep_parts.add("other")
        found.facts += [
            ("Description", _text(row.get("name_description"))),
            ("Tags", _tags(row)),
            ("Host name", _text(row.get("hostname"))),
            ("Power", _text(row.get("power_state"))),
            ("In maintenance", "Yes" if row.get("enabled") is False else ""),
        ]
        self._power(found, row)
        return found

    @staticmethod
    def _power(found: Observed, row: dict) -> None:
        if (state := _text(row.get("power_state"))) not in ("", "Unknown"):
            found.noted["Power"] = state

    # -- virtual machines --

    def vm(self, row: dict) -> Observed | None:
        if _copy(row):
            return None
        found = self._start(row, "vm")
        cards = [vif for vif in self.vifs[row["id"]] if isinstance(vif.get("id"), str)]
        cards.sort(key=lambda vif: (len(_text(vif.get("device"))), _text(vif.get("device"))))
        memory = _dict(row.get("memory"))
        limits = memory.get("dynamic")
        v4, v6 = self._addresses(row)
        cpus = _dict(row.get("CPUs")).get("number")
        found.fields |= {
            "os": _text(_dict(row.get("os_version")).get("name")),
            "cpus": str(cpus) if isinstance(cpus, int) else "",
            # What it is given, not what it uses: that moves.
            "memory": size_text(
                limits[1] if isinstance(limits, list) and len(limits) > 1 else memory.get("size")
            ),
            "ip_address": ", ".join(v4 or v6),
            "mac_address": ", ".join(_text(vif.get("MAC")) for vif in cards),
            "uuid": row["id"],
            "description": _text(row.get("name_description")),
            "tags": _tags(row),
        }
        found.identifiers |= {("mac", _text(vif.get("MAC")).lower()) for vif in cards}
        # Known only while the guest tools report them, so mostly not when it is off.
        for key in ("os", "ip_address"):
            if not found.fields[key]:
                found.keep_fields.add(key)
        # At a start IPv6 can be there before IPv4, and it changes by itself every day.
        if not v4:
            found.fill_fields.add("ip_address")

        disks_total = 0
        for vbd in self.vbds[row["id"]]:
            disk = self.disks.get(vbd.get("VDI"))
            if vbd.get("is_cd_drive") or not isinstance(vbd.get("id"), str) or disk is None:
                continue
            where = _text(disk.get("$SR"))
            size = disk.get("size")
            disks_total += size if isinstance(size, int) else 0
            found.links.add(("stored_on", where))
            about = [size_text(size), f"on {self.names[where]}" if self.names.get(where) else ""]
            found.parts.append(
                Part(
                    vbd["id"],
                    "disk",
                    self._disk_name(vbd.get("position")),
                    model=_text(disk.get("name_label")),
                    details=" ".join(filter(None, about)),
                )
            )
        found.fields["disk"] = size_text(disks_total)
        for vif in cards:
            network = _text(vif.get("$network"))
            found.links.add(("connected_to", network))
            about = [_text(vif.get("MAC"))]
            if self.names.get(network):
                about.append(f"on {self.names[network]}")
            found.parts.append(
                Part(vif["id"], "port", _text(vif.get("device")), details=" ".join(about))
            )
        if self.failed & {"vbds", "vdis"}:
            found.keep_fields.add("disk")
            found.keep_parts.add("disk")
            found.keep_links.add("stored_on")
        if "vifs" in self.failed:
            found.keep_fields.add("mac_address")
            found.keep_parts.add("port")
            found.keep_links.add("connected_to")
        where = _text(row.get("$container"))
        if where in self.host_ids:
            found.links.add(("runs_on", where))
        else:
            # Switched off, it belongs to the pool: it still last ran where it ran.
            found.keep_links.add("runs_on")

        creation = _dict(row.get("creation"))
        try:
            found.installed = dt.datetime.fromisoformat(_text(creation.get("date"))).date()
        except ValueError:
            found.installed = _from_unix(row.get("installTime"))
        firmware = _text(_dict(row.get("boot")).get("firmware")).upper()
        by_backups = self._snapshots(found, row)
        self._power(found, row)
        found.facts += [
            ("Power", _text(row.get("power_state"))),
            ("All addresses", ", ".join(v4 + v6)),
            ("Created by", self.users.get(creation.get("user"), "")),
            ("Starts with the host", "Yes" if row.get("auto_poweron") else "No"),
            ("High availability", _text(row.get("high_availability"))),
            ("Boot", f"{firmware}, secure boot" if row.get("secureBoot") else firmware),
            ("Virtual TPM", "Yes" if row.get("VTPMs") else "No"),
            by_backups,
        ]
        return found

    def _snapshots(self, found: Observed, row: dict) -> tuple[str, str]:
        """Adds those that someone made, and returns the fact that counts the others."""
        if "vm-snapshots" in self.failed:
            found.keep_parts.add("snapshot")
            known = row.get("snapshots")
            return "Snapshots", str(len(known)) if isinstance(known, list) else ""
        found.listed_parts.add("snapshot")
        others = 0
        for one in self.snapshots[row["id"]]:
            if _of_a_backup(one):
                others += 1
            elif isinstance(one.get("id"), str):
                made, name = moment_text(one.get("snapshot_time")), _text(one.get("name_label"))
                words = _text(one.get("name_description"))
                found.parts.append(Part(one["id"], "snapshot", name, made, details=words))
        return "Snapshots made by backup jobs", str(others or "")

    @staticmethod
    def _addresses(row: dict) -> tuple[list[str], list[str]]:
        """Its IPv4 and IPv6 addresses, without those that only work on one cable."""
        v4: list[str] = []
        v6: list[str] = []
        given = _dict(row.get("addresses"))
        for key in sorted(given, key=lambda key: [part.zfill(4) for part in key.split("/")]):
            try:
                address = ipaddress.ip_address(_text(given[key]))
            except ValueError:
                continue
            if not address.is_link_local:
                into = v4 if address.version == 4 else v6
                if str(address) not in into:
                    into.append(str(address))
        return v4, v6

    @staticmethod
    def _disk_name(position: object) -> str:
        # The device name itself is missing until a virtual machine first starts.
        text = str(position)
        if text.isascii() and text.isdigit() and int(text) < 26:
            return "xvd" + chr(ord("a") + int(text))
        return text

    # -- networks and storage --

    def network(self, row: dict) -> Observed | None:
        if _dict(row.get("other_config")).get("is_host_internal_management_network") == "true":
            return None
        found = self._start(row, "network")
        subnets, gateways, vlans = set(), set(), set()
        for pif in self.network_pifs[row["id"]]:
            vlan = pif.get("vlan")
            if isinstance(vlan, int) and vlan > 0:
                vlans.add(str(vlan))
            if _text(pif.get("ip")) and _text(pif.get("netmask")):
                try:
                    net = ipaddress.ip_network(f"{pif['ip']}/{pif['netmask']}", strict=False)
                except ValueError:
                    continue
                subnets.add(str(net))
                gateways.add(_text(pif.get("gateway")))
        for key, values in (("vlan", vlans), ("subnet", subnets), ("gateway", gateways - {""})):
            # Hosts that disagree leave it for a person to fill in.
            if len(values) == 1:
                found.fields[key] = values.pop()
        if "pifs" in self.failed:
            found.keep_fields |= {"vlan", "subnet", "gateway"}
        mtu = row.get("MTU")
        found.facts += [
            ("Description", _text(row.get("name_description"))),
            ("Tags", _tags(row)),
            ("Bridge", _text(row.get("bridge"))),
            ("MTU", str(mtu) if isinstance(mtu, int) else ""),
        ]
        return found

    def storage(self, row: dict) -> Observed | None:
        kind = _text(row.get("SR_type"))
        # Disc drives, USB ports and the built-in tools image.
        if kind == "udev" or row.get("is_tools_sr"):
            return None
        found = self._start(row, "storage")
        configs = [_dict(pbd.get("device_config")) for pbd in self.sr_pbds[row["id"]]]
        places = sorted({_address(config) for config in configs} - {""})
        found.fields |= {
            "storage_type": _STORAGE_TYPES.get(kind, kind),
            "capacity": size_text(row.get("size")),
            "address": ", ".join(places),
        }
        if isinstance(row.get("size"), int) and row["size"] > 0:
            # Storage shared with other uses reports a size that moves all the time.
            found.sizes["capacity"] = row["size"]
        if "pbds" in self.failed:
            found.keep_fields.add("address")
        found.facts += [
            ("Description", _text(row.get("name_description"))),
            ("Tags", _tags(row)),
            ("Shared between hosts", "Yes" if row.get("shared") else "No"),
        ]
        return found

    # -- templates and backup jobs, for the source's page --

    def template(self, row: dict) -> Observed | None:
        if _copy(row):
            return None
        scope, words = _text(row.get("$pool")), _text(row.get("name_description"))
        name = _text(row.get("name_label")) or row["id"]
        found = Observed(_TEMPLATE + row["id"], "template", name, scope)
        found.facts = [
            ("Description", words),
            ("Where", self.pools.get(scope, "")),
            ("Built in", "Yes" if row.get("isDefaultTemplate") else ""),
        ]
        found.noted = {"Name": name, "Description": words}
        return found

    def backup_job(self, row: dict) -> Observed:
        found = Observed(row["id"], "backup_job", _text(row.get("name")) or row["id"])
        chosen = row.get("vms")
        if isinstance(chosen, dict) and "id" in chosen and len(chosen) == 1:
            ids = chosen["id"]
            chosen = sorted(ids.get("__or", []) if isinstance(ids, dict) else [ids])
            what = ", ".join(sorted(self.names.get(item) or "one that is gone" for item in chosen))
        elif isinstance(chosen, str):
            what = f"All that match {chosen}"
        elif chosen is None:
            what = ""  # a job for something else, such as the settings of a pool
        else:
            what = "Chosen by a rule in Xen Orchestra"
        times = sorted(
            f"{_text(item.get('cron'))} ({_text(item.get('timezone')) or 'server time'}"
            f"{'' if item.get('enabled') else ', off'})"
            for item in self.rows["schedules"]
            if item.get("jobId") == row["id"]
        )
        found.facts = [
            ("Mode", _text(row.get("mode"))),
            ("Virtual machines", what),
            ("Schedule", "; ".join(times)),
        ]
        found.noted = {"Name": found.name} | dict(found.facts) | {"Other settings": ""}
        found.noted_by = {
            "Virtual machines": digest(chosen),
            "Other settings": digest([row.get(key) for key in _SETTINGS]),
        }
        # Which they are is known by their IDs, but not what those are called.
        for name, label in (("vms", "Virtual machines"), ("schedules", "Schedule")):
            if name in self.failed:
                found.keep_facts.add(label)
                found.facts = [fact for fact in found.facts if fact[0] != label]
                del found.noted[label]
                found.noted_by.pop(label, None)
        return found
