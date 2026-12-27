"""Proxmox VE: the nodes of a cluster or a single server, with their virtual machines,
containers, their snapshots, storage, networks, templates and backup jobs.

Uses its API with a token. Everything is a GET. Of the settings of a guest only the values named
here are used: others can hold passwords.
"""

from __future__ import annotations

import datetime as dt
import ipaddress
import re
from collections import defaultdict
from collections.abc import Callable
from typing import Any

from app.collectors import web
from app.collectors.base import CollectorError, Listing, Observed, Part, Refused, Table
from app.collectors.values import (
    INSIDE,
    digest,
    mac,
    moment_text,
    real,
    size_text,
    tells_apart,
)
from app.collectors.values import text as _text
from app.collectors.web import Unavailable

API = "/api2/json"
# What it lists besides the nodes and guests themselves: (path, what it is called).
_EXTRA = {
    "stores": ("/storage", "Settings of storage"),
    "jobs": ("/cluster/backup", "Backup jobs"),
    "ha": ("/cluster/ha/resources", ""),
    "vnets": ("/cluster/sdn/vnets", ""),
    "zones": ("/cluster/sdn/zones", ""),
}
_OF_A_NODE = {
    "status": ("", "System"),
    "network": ("", "Network cards"),
    "disks/list": ("disk", "Disks"),
    "hardware/pci": ("other", "Expansion cards"),
}
_STORAGE_TYPES = {
    "btrfs": "Local (Btrfs)",
    "cephfs": "CephFS",
    "cifs": "SMB",
    "dir": "Local (folder)",
    "esxi": "ESXi",
    "glusterfs": "GlusterFS",
    "iscsi": "iSCSI",
    "iscsidirect": "iSCSI",
    "lvm": "LVM",
    "lvmthin": "LVM (thin)",
    "nfs": "NFS",
    "pbs": "Proxmox Backup Server",
    "rbd": "Ceph RBD",
    "zfs": "ZFS over iSCSI",
    "zfspool": "ZFS",
}
# The start of the class of a PCI card.
_CARDS = {
    "0x03": "Graphics",
    "0x0104": "RAID controller",
    "0x0107": "SAS controller",
    "0x0c04": "Fibre Channel card",
    "0x12": "Accelerator",
}
_SYSTEMS = {
    "alpine": "Alpine Linux",
    "archlinux": "Arch Linux",
    "centos": "CentOS",
    "debian": "Debian",
    "devuan": "Devuan",
    "fedora": "Fedora",
    "gentoo": "Gentoo",
    "nixos": "NixOS",
    "opensuse": "openSUSE",
    "ubuntu": "Ubuntu",
}
# In a list of snapshots, what a guest is now, and what a backup of a container makes.
_NO_SNAPSHOT = ("current", "vzdump")
# Of a backup job, what is told in words, and what moves by itself. Of the rest, only the fact
# that it changed is kept: it can hold addresses.
_IN_WORDS = ("id", "comment", "mode", "vmid", "all", "exclude", "pool", "storage", "enabled")
_IN_WORDS += ("schedule", "starttime", "dow", "type", "next-run", "digest")
# The part of the source that networks belong to. See Listing.scopes.
_NETWORKS = "networks"
_DISK = re.compile(r"(scsi|sata|ide|virtio|mp)\d+|rootfs")
_UNITS = {"": 1, "K": 1024, "M": 1024**2, "G": 1024**3, "T": 1024**4}


class _NotAllowed(Unavailable):
    """The token has no rights for it."""


# ---- talking to it ----


class Client:
    def __init__(self, url: str, token: str, certificate: str | None = None) -> None:
        token = web.checked_token(token.strip().removeprefix("PVEAPIToken="))
        if not re.fullmatch(r"[^@!=]+@[^@!=]+![^@!=]+=[^=]+", token):
            raise CollectorError(
                "The stored token is not whole. It looks like user@realm!name=secret, with both "
                "parts that Proxmox shows when it is made."
            )
        self.url = url
        self._web = web.Web(url, {"Authorization": f"PVEAPIToken={token}"}, certificate)

    def __enter__(self) -> Client:
        return self

    def __exit__(self, *_: object) -> None:
        self._web.close()

    def get(self, path: str) -> Any:
        answer = self._web.get(API + path)
        if answer.status_code == 401:
            raise Refused(
                "Proxmox does not accept the token. It may be wrong, expired or deleted, or its "
                "user is turned off."
            )
        if answer.status_code == 403:
            raise _NotAllowed("this token may not read it")
        if answer.is_redirect:
            raise self._web.elsewhere(answer)
        if answer.status_code != 200:
            raise Unavailable(f"Proxmox answered with error {answer.status_code}")
        try:
            return answer.json()["data"]
        except (ValueError, KeyError, TypeError) as exc:
            raise Unavailable("the answer is not from Proxmox's API") from exc

    def rows(self, path: str) -> list[dict[str, Any]]:
        found = self.get(path)
        return [row for row in found if isinstance(row, dict)] if isinstance(found, list) else []

    def everything(self) -> list[dict[str, Any]]:
        """Nodes, guests and storage, as the cluster itself lists them."""
        try:
            found = self.rows("/cluster/resources")
        except Unavailable as exc:
            raise CollectorError(f"{self.url} does not answer as Proxmox VE does: {exc}.") from exc
        if not any(row.get("type") == "node" for row in found):
            raise CollectorError(
                "Proxmox shows this token nothing. Give the role PVEAuditor on / to its user, "
                "and also to the token itself where it has Privilege Separation."
            )
        return found


def connect(settings: dict, login: dict[str, str]) -> Client:
    return Client(settings["url"], login["token"], settings.get("certificate"))


def check(client: Client) -> tuple[list[tuple[str, int | None, str]], None]:
    rows = client.everything()
    kinds = [row.get("type") for row in rows]
    found: list[tuple[str, int | None, str]] = [
        ("Nodes", kinds.count("node"), ""),
        ("Virtual machines", kinds.count("qemu"), ""),
        ("Containers", kinds.count("lxc"), ""),
        ("Storage", kinds.count("storage"), ""),
    ]
    node = next(row["node"] for row in rows if row.get("type") == "node")
    node = next((r["node"] for r in rows if r.get("status") == "online" and "node" in r), node)
    checks = [(path, what) for path, what in _EXTRA.values() if what]
    checks += [(f"/nodes/{node}/{path}", what) for path, (_, what) in _OF_A_NODE.items()]
    for path, what in checks:
        try:
            answer = client.get(path)
            found.append((what, len(answer) if isinstance(answer, list) else 1, ""))
        except Unavailable as exc:
            found.append((what, None, str(exc)))
    return found, None


# ---- reading everything ----


def read(client: Client) -> Listing:
    listing = Listing(scopes={""})
    rows = client.everything()
    extra: dict[str, list[dict[str, Any]]] = {}
    for key, (path, what) in _EXTRA.items():
        try:
            extra[key] = client.rows(path)
        except Unavailable as exc:
            if what:
                listing.problems.append(f"{what}: {exc}.")
    _Reader(client, rows, extra, listing).run()
    return listing


def _pieces(value: object) -> dict[str, str]:
    """ "virtio=BC:24:11:00:00:01,bridge=vmbr0" by name. What has none is under ""."""
    found = {}
    for piece in str(value or "").split(","):
        name, equals, rest = piece.partition("=")
        found[name if equals else ""] = rest if equals else name
    return found


def _bytes(size: str) -> int:
    found = re.fullmatch(r"(\d+(?:\.\d+)?)([KMGT]?)", size)
    return int(float(found[1]) * _UNITS[found[2]]) if found else 0


def _number(value: object) -> int:
    return int(value) if isinstance(value, int | float) else int(value) if _digits(value) else 0


def _digits(value: object) -> bool:
    return isinstance(value, str) and value.isascii() and value.isdigit()


def _tags(value: object) -> str:
    return ", ".join(sorted(filter(None, re.split(r"[;, ]+", _text(value)))))


def _card(row: dict[str, Any]) -> str:
    """The address of a network card. It is only told as another name for the card."""
    names = row.get("altnames") if isinstance(row.get("altnames"), list) else []
    named = (re.fullmatch(r"enx([0-9a-f]{12})", _text(name)) for name in [*names, row.get("iface")])
    return next((mac(name[1]) for name in named if name), "")


class _Reader:
    def __init__(
        self,
        client: Client,
        rows: list[dict[str, Any]],
        extra: dict[str, list[dict[str, Any]]],
        listing: Listing,
    ) -> None:
        self.client, self.listing, self.extra = client, listing, extra
        self.rows: dict[str, list[dict[str, Any]]] = defaultdict(list)
        for row in rows:
            self.rows[_text(row.get("type"))].append(row)
        self.online = {row["node"] for row in self.rows["node"] if row.get("status") == "online"}
        self.stores = {_text(row.get("storage")): row for row in extra.get("stores", [])}
        self.shared = {
            _text(row.get("storage")) for row in self.rows["storage"] if row.get("shared")
        }
        self.guarded = {_text(row.get("sid")): row for row in extra.get("ha", [])}
        self.names = {str(row.get("vmid")): _text(row.get("name")) for row in self._guests()}
        # (bridge, VLAN): what is known of it.
        self.networks: dict[tuple[str, int], dict[str, set[str]]] = {}
        # Whether the programs in guests may be asked, as far as it is known.
        self.agents = True
        # Networks are only known from the nodes and guests that use them. When one of those
        # did not answer, a network that is not named may still be there.
        self.told_all = len(self.online) == len(self.rows["node"])

    def _guests(self) -> list[dict[str, Any]]:
        return [*self.rows["qemu"], *self.rows["lxc"]]

    def run(self) -> None:
        about, version = [], ""
        try:
            about = self.client.rows("/cluster/status")
            version = _text(self.client.get("/version").get("version"))
        except (Unavailable, AttributeError):
            pass
        self.addresses = {_text(row.get("name")): _text(row.get("ip")) for row in about}
        for row in self.rows["node"]:
            self._one(f"node:{row['node']}", row["node"], row, self.node)
        for row in self._guests():
            key, make = self._guest_key(row), self.guest
            if row.get("template"):
                key, make = f"template:{key}", self.template
            self._one(key, _text(row.get("name")), row, make)
        seen = set()
        for row in self.rows["storage"]:
            if (key := self._store_key(row.get("storage"), row.get("node"))) not in seen:
                seen.add(key)
                self._one(key, _text(row.get("storage")), row, self.storage)
        self.listing.objects += [self._network(*pair) for pair in sorted(self.networks)]
        self.listing.scopes |= {_NETWORKS} if self.told_all else set()
        self.listing.objects += [self._job(row) for row in self.extra.get("jobs", [])]
        self.listing.told = {"template"} | ({"backup_job"} if "jobs" in self.extra else set())
        self.listing.status = {
            "cluster": next(
                (_text(r.get("name")) for r in about if r.get("type") == "cluster"), ""
            ),
            "version": version,
            "offline": ", ".join(sorted({row["node"] for row in self.rows["node"]} - self.online)),
        }

    def _one(self, key: str, name: str, row: dict, make: Callable[..., Observed | None]) -> None:
        problems = len(self.listing.problems)
        try:
            found = make(key, row)
        except Refused:
            raise
        except Unavailable as exc:
            found = None
            self.listing.problems.append(f"{name}: {exc}.")
        except (KeyError, TypeError, ValueError, AttributeError, IndexError):
            # One odd object must not stop the rest, nor pass for a deleted one.
            found = None
            self.listing.problems.append(f"{name} could not be read.")
        if found is None:
            self.told_all &= len(self.listing.problems) == problems
            self.listing.also_present.add(key)
        else:
            self.listing.objects.append(found)

    # The number of a guest is used again after it was deleted. Its other IDs then tell that it
    # is another one.
    @staticmethod
    def _guest_key(row: dict[str, Any]) -> str:
        return f"{row.get('type')}:{row.get('vmid')}"

    def _store_key(self, name: object, node: object) -> str:
        return f"storage:{name}" if name in self.shared else f"storage:{node}:{name}"

    def _uses(self, bridge: str, tag: int = 0, **about: str) -> tuple[str, str]:
        """The link to a network, of which one more thing may be known now."""
        known = self.networks.setdefault((bridge, tag), defaultdict(set))
        for key, value in about.items():
            known[key].add(value)
        return "connected_to", f"network:{bridge}:{tag}"

    # -- nodes --

    def node(self, key: str, row: dict[str, Any]) -> Observed | None:
        name = row["node"]
        # Only whether the others can reach it is told, and not whether it is on.
        state = {"online": "Online", "offline": "Offline"}.get(_text(row.get("status")), "")
        noted = {"Cluster status": state} if state else {}
        if name not in self.online:
            self.listing.noted[key] = noted
            return None
        told: dict[str, Any] = {}
        found = Observed(key, "device", name, noted=noted)
        for path, (kind, what) in _OF_A_NODE.items():
            try:
                told[path] = self.client.get(f"/nodes/{name}/{path}")
            except Unavailable as exc:
                self.listing.problems.append(f"{what} of {name}: {exc}.")
                found.keep_parts |= {kind} if kind else {"port" if path == "network" else "cpu"}
        status = told.get("status") or {}
        chip = status.get("cpuinfo") or {}
        # A node that is itself a guest of something else.
        if "hypervisor" in _text(chip.get("flags")).split():
            found.kind = "vm"
        cards = [one for one in told.get("network") or [] if isinstance(one, dict)]
        version = re.search(r"/([\d.]+)/", _text(status.get("pveversion")))
        memory = _number((status.get("memory") or {}).get("total") or row.get("maxmem"))
        ports = [one for one in cards if one.get("type") == "eth"]
        macs = list(dict.fromkeys(filter(None, map(_card, ports))))
        addresses = [self.addresses.get(name, "")]
        for one in cards:
            addresses += [_text(one.get("address"))]
        found.fields = {
            "name": name,
            "os": f"Proxmox VE {version[1] if version else ''}".strip(),
            "memory": size_text(memory),
            "ip_address": ", ".join(dict.fromkeys(filter(None, addresses))),
            "mac_address": ", ".join(macs),
        }
        found.sizes["memory"] = memory
        if found.kind == "vm":
            found.fields["cpus"] = str(chip.get("cpus") or "")
        else:
            found.fields["device_type"] = "Server"
            model = " ".join(_text(chip.get("model")).split())
            threads = f"{chip.get('cpus')} threads in this host" if chip.get("cpus") else ""
            for number in range(1, min(_number(chip.get("sockets")) or 1, 64) + 1):
                if model:
                    part = Part(f"cpu:{number}", "cpu", str(number), model, details=threads)
                    found.parts.append(part)
        found.identifiers = {("mac", one) for one in macs if tells_apart(one, found.kind)}
        found.parts += [
            Part(f"port:{one['iface']}", "port", one["iface"], details=_card(one)) for one in ports
        ]
        disks = self._disks(told.get("disks/list") or [], found.kind == "vm")
        found.parts += [part for part, _ in disks]
        for card in told.get("hardware/pci") or []:
            what = next(
                (w for c, w in _CARDS.items() if _text(card.get("class")).startswith(c)), ""
            )
            called = f"{_text(card.get('vendor_name'))} {_text(card.get('device_name'))}".strip()
            if what and called and found.kind == "device":
                found.parts.append(Part(f"pci:{card['id']}", "other", called, details=what))
        self._bridges(found, cards)
        for one in self.rows["storage"]:
            if one.get("node") == name:
                found.links.add(("connected_to", self._store_key(one.get("storage"), name)))
        if "network" not in told:
            self.told_all = False
            found.keep_links.add("connected_to")
            found.keep_fields |= {"mac_address"}
        boot = status.get("boot-info") or {}
        firmware = {"efi": "UEFI", "legacy-bios": "BIOS"}.get(_text(boot.get("mode")), "")
        found.facts = [
            ("Kernel", _text((status.get("current-kernel") or {}).get("release"))),
            ("Boot", f"{firmware}, secure boot" if boot.get("secureboot") else firmware),
            ("Running since", _since(status.get("uptime"))),
        ]
        rows = [(p.name, p.model, p.serial_number, p.details, health) for p, health in disks]
        if rows:
            columns = ("Disk", "Model", "Serial number", "Size", "Health")
            found.tables.append(Table("Disks now", columns, rows))
        return found

    @staticmethod
    def _disks(rows: list[dict[str, Any]], virtual: bool) -> list[tuple[Part, str]]:
        found = []
        for row in rows:
            serial, model = real(row.get("serial")), real(row.get("model")).replace("_", " ")
            place = _text(row.get("devpath")).removeprefix("/dev/")
            kind = {"hdd": "HDD", "ssd": "SSD", "nvme": "NVMe"}.get(_text(row.get("type")), "Disk")
            if row.get("type") == "usb" or not (serial or place):
                continue
            # The keys and names are those of SSH: it is the same disk in either way.
            health = {"PASSED": "Healthy", "OK": "Healthy"}.get(_text(row.get("health")), "")
            health = health or _text(row.get("health")).capitalize()
            part = Part(
                f"disk:{serial or place}",
                "disk",
                kind if serial and not virtual else place,
                model,
                serial,
                size_text(_number(row.get("size"))),
            )
            found.append((part, "" if health == "Unknown" else health))
        return found

    def _bridges(self, found: Observed, cards: list[dict[str, Any]]) -> None:
        """The networks of the node: its bridges, and what else has an address."""
        for one in cards:
            name, bridge = _text(one.get("iface")), "bridge" in _text(one.get("type")).lower()
            ranges = [_text(one.get(key)) for key in ("cidr", "cidr6")]
            if not (bridge or any(ranges)) or INSIDE.match(name):
                continue
            tag = _number(one.get("vlan-id"))
            on = re.fullmatch(r"(vmbr\w*)\.(\d+)", name)
            place = (on[1], int(on[2])) if on else (name, tag)
            link = self._uses(*place, words=_text(one.get("comments")))
            for raw in filter(None, ranges):
                net = ipaddress.ip_interface(raw).network
                if not net.is_link_local:
                    self._uses(*place, **{f"subnet{net.version}": str(net)})
            for key in ("gateway", "gateway6"):
                if _text(one.get(key)):
                    self._uses(*place, **{key: _text(one[key])})
            found.links.add(link)

    # -- virtual machines and containers --

    def guest(self, key: str, row: dict[str, Any]) -> Observed | None:
        node, contained = row["node"], row["type"] == "lxc"
        # What it would show of a guest whose node is off is only what it remembers.
        if node not in self.online:
            return None
        place = f"/nodes/{node}/{row['type']}/{row['vmid']}"
        config = self.client.get(f"{place}/config")
        if config.get("template"):
            return self.template(f"template:{key}", row)
        name = _text(row.get("name")) or _text(config.get("name")) or str(row["vmid"])
        found = Observed(key, "vm", name)
        found.links.add(("runs_on", f"node:{node}"))
        cards = [
            (one, _pieces(config[one])) for one in sorted(config) if re.fullmatch(r"net\d+", one)
        ]
        macs = []
        for one, about in cards:
            kinds = [value for name, value in about.items() if mac(value)]
            address = mac(kinds[0]) if kinds else ""
            macs.append(address)
            bridge, tag = about.get("bridge", ""), _number(about.get("tag", ""))
            where = f"on {bridge}" + (f", VLAN {tag}" if tag else "") if bridge else ""
            if bridge:
                found.links.add(self._uses(bridge, tag))
            called = about.get("name", one) if contained else one
            details = " ".join(filter(None, [address, where]))
            found.parts.append(Part(one, "port", called, details=details))
        running = row.get("status") == "running"
        system, v4, v6 = self._inside(place, contained, running, config)
        total = 0
        for one in sorted(config):
            if not _DISK.fullmatch(one):
                continue
            about = _pieces(config[one])
            store, colon, volume = about.get("", "").partition(":")
            if about.get("media") == "cdrom" or not colon or "cloudinit" in volume:
                continue
            size = _bytes(about.get("size", ""))
            total += size
            found.links.add(("stored_on", self._store_key(store, node)))
            details = " ".join(filter(None, [size_text(size), f"on {store}"]))
            model = "" if not contained else about.get("mp", "/" if one == "rootfs" else "")
            found.parts.append(Part(one, "disk", one, model, details=details))
        cores = _number(config.get("cores")) * (_number(config.get("sockets")) or 1)
        # Its number is no use to find it by: the ID in its mainboard is.
        ident = _pieces(config.get("smbios1")).get("uuid", "").lower()
        found.fields = {
            "name": name,
            "os": system,
            "cpus": str(cores or row.get("maxcpu") or ""),
            "memory": size_text((_number(_pieces(config.get("memory")).get("")) or 512) * 1024**2),
            "disk": size_text(total),
            "ip_address": ", ".join(v4 or v6),
            "mac_address": ", ".join(filter(None, macs)),
            "uuid": ident,
            "description": _text(config.get("description")),
            "tags": _tags(config.get("tags")),
        }
        found.identifiers = {("mac", one) for one in macs if tells_apart(one, "vm")}
        found.identifiers |= {("uuid", ident)} if ident else set()
        # Known only while it runs, and of a virtual machine only from the program in it.
        found.keep_fields = {one for one in ("os", "ip_address") if not found.fields[one]}
        if not v4:
            found.fill_fields.add("ip_address")
        made = re.search(r"ctime=(\d+)", _text(config.get("meta")))
        if made:
            found.installed = dt.datetime.fromtimestamp(int(made[1]), dt.UTC).date()
        sid = f"{'ct' if contained else 'vm'}:{row['vmid']}"
        found.facts = [
            ("Kind of guest", "Container (LXC)" if contained else "Virtual machine (QEMU)"),
            ("Number", str(row["vmid"])),
            ("Power", _text(row.get("status")).capitalize()),
            ("All addresses", ", ".join(v4 + v6)),
            ("Starts with the host", "Yes" if config.get("onboot") else "No"),
            ("High availability", _text(self.guarded.get(sid, {}).get("state"))),
            ("Boot", "" if contained else "UEFI" if config.get("bios") == "ovmf" else "BIOS"),
            ("Virtual TPM", "Yes" if config.get("tpmstate0") else ""),
            ("Pool", _text(row.get("pool"))),
            ("Privileged", "" if not contained else "No" if config.get("unprivileged") else "Yes"),
        ]
        state = _text(row.get("status")).capitalize()
        if state not in ("", "Unknown"):
            found.noted["Power"] = state
        self._snapshots(found, place)
        return found

    def _snapshots(self, found: Observed, place: str) -> None:
        try:
            rows = self.client.rows(f"{place}/snapshot")
        except Refused:
            raise
        except Unavailable as exc:
            self.listing.problems.append(f"Snapshots of {found.name}: {exc}.")
            found.keep_parts.add("snapshot")
            return
        found.listed_parts.add("snapshot")
        for row in rows:
            name, made = _text(row.get("name")), row.get("snaptime")
            if name and name not in _NO_SNAPSHOT:
                # A name can be used again after the first one was removed.
                key, words = f"snapshot:{name}:{made or ''}", _text(row.get("description"))
                part = Part(key, "snapshot", name, moment_text(made), details=words)
                found.parts.append(part)

    def template(self, key: str, row: dict[str, Any]) -> Observed | None:
        node = row["node"]
        if node not in self.online:
            return None
        config = self.client.get(f"/nodes/{node}/{row['type']}/{row['vmid']}/config")
        name = _text(row.get("name")) or _text(config.get("name")) or str(row["vmid"])
        words = _text(config.get("description"))
        found = Observed(key, "template", name)
        found.facts = [("Description", words), ("Where", f"{node}, number {row['vmid']}")]
        found.noted = {"Name": name, "Description": words}
        return found

    def _inside(
        self, place: str, contained: bool, running: bool, config: dict[str, Any]
    ) -> tuple[str, list[str], list[str]]:
        """The system in it, and its IPv4 and IPv6 addresses."""
        system = _SYSTEMS.get(_text(config.get("ostype")), "") if contained else ""
        rows: list[dict[str, Any]] = []
        agent = _text(str(config.get("agent", ""))).split(",")[0] in ("1", "enabled=1")
        try:
            if contained and running:
                rows = self.client.rows(f"{place}/interfaces")
            elif running and agent and self.agents:
                answer = self.client.get(f"{place}/agent/network-get-interfaces")
                rows = answer.get("result") or []
                about = self.client.get(f"{place}/agent/get-osinfo").get("result") or {}
                system = _text(about.get("pretty-name")) or _text(about.get("name"))
        except _NotAllowed:
            self.agents = contained
        except (Unavailable, AttributeError):
            pass  # the program in it does not run
        found: dict[int, list[str]] = {4: [], 6: []}
        for row in rows:
            if INSIDE.match(_text(row.get("name"))):
                continue
            for one in row.get("ip-addresses") or []:
                try:
                    address = ipaddress.ip_address(_text(one.get("ip-address")))
                except ValueError:
                    continue
                into = found[address.version]
                if not (address.is_loopback or address.is_link_local) and str(address) not in into:
                    into.append(str(address))
        return system, found[4], found[6]

    # -- storage and networks --

    def storage(self, key: str, row: dict[str, Any]) -> Observed | None:
        name = row["storage"]
        if not row.get("shared") and row["node"] not in self.online:
            return None
        about, kind = self.stores.get(name, {}), _text(row.get("plugintype"))
        found = Observed(key, "storage", name)
        server = _text(about.get("server")) or _text(about.get("portal"))
        path = next(
            (_text(about.get(one)) for one in ("export", "share", "datastore", "target", "pool")
             if about.get(one)),
            "",
        )  # fmt: skip
        found.fields = {
            "name": name,
            "storage_type": _STORAGE_TYPES.get(kind, kind),
            "capacity": size_text(row.get("maxdisk")),
            "address": f"{server}:{path}" if server and path else server,
        }
        if _number(row.get("maxdisk")):
            found.sizes["capacity"] = row["maxdisk"]
        if not found.fields["capacity"]:
            found.keep_fields.add("capacity")
        if "stores" not in self.extra:
            found.keep_fields.add("address")
        found.facts = [
            ("Used for", ", ".join(sorted(_text(row.get("content")).split(",")))),
            ("Folder", _text(about.get("path")) if not server else ""),
            ("Shared between hosts", "Yes" if row.get("shared") else "No"),
        ]
        return found

    def _network(self, bridge: str, tag: int) -> Observed:
        known = self.networks[bridge, tag]
        zones = {
            _text(one.get("zone")): _text(one.get("type")) for one in self.extra.get("zones", [])
        }
        vnet = next((one for one in self.extra.get("vnets", []) if one.get("vnet") == bridge), {})
        alias, words = _text(vnet.get("alias")), known["words"] - {""}
        name = alias or (min(words) if len(words) == 1 and not tag else bridge)
        found = Observed(
            f"network:{bridge}:{tag}",
            "network",
            f"{name}, VLAN {tag}" if tag else name,
            scope=_NETWORKS,
        )
        inner = _number(vnet.get("tag"))
        vlan = tag or (inner if zones.get(_text(vnet.get("zone"))) == "vlan" else 0)
        subnets = known["subnet4"] or known["subnet6"]
        gateways = known["gateway"] or known["gateway6"]
        found.fields = {"name": found.name, "vlan": str(vlan or "")}
        # Hosts that disagree leave it for a person to fill in.
        found.fields["subnet"] = min(subnets) if len(subnets) == 1 else ""
        found.fields["gateway"] = min(gateways) if len(gateways) == 1 else ""
        found.facts = [("Bridge", bridge), ("SDN zone", _text(vnet.get("zone")))]
        return found

    # -- backup jobs, for the source's page --

    def _job(self, row: dict[str, Any]) -> Observed:
        key, comment, store = (_text(row.get(one)) for one in ("id", "comment", "storage"))
        words = comment or f"Backup to {store or 'a folder'}"
        found = Observed(f"job:{key}", "backup_job", words)
        chosen = [one for one in _text(str(row.get("vmid", ""))).split(",") if one]
        what = ", ".join(sorted(self.names.get(one) or one for one in chosen))
        if row.get("all"):
            what = "All of them"
            if left := _text(str(row.get("exclude", ""))):
                what += f", without {', '.join(self.names.get(o) or o for o in left.split(','))}"
        elif row.get("pool"):
            what = f"All in the pool {row['pool']}"
        when = _text(row.get("schedule")) or _text(row.get("starttime"))
        found.facts = [
            ("Mode", _text(row.get("mode")).capitalize()),
            ("Virtual machines", what),
            ("Schedule", when + ("" if row.get("enabled", 1) else " (off)")),
        ]
        found.noted = {"Name": words} | dict(found.facts) | {"Storage": store, "Other settings": ""}
        left = {name: value for name, value in row.items() if name not in _IN_WORDS}
        found.noted_by = {
            # The name says where it goes when nobody wrote anything about it.
            "Name": comment,
            "Virtual machines": digest(
                [row.get(one) for one in ("vmid", "all", "exclude", "pool")]
            ),
            "Other settings": digest(left),
        }
        return found


def _since(seconds: object) -> str:
    if not isinstance(seconds, int) or seconds <= 0:
        return ""
    started = dt.datetime.now(dt.UTC) - dt.timedelta(seconds=seconds)
    return started.strftime("%Y-%m-%d %H:%M UTC")
