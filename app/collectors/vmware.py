"""VMware: the hosts, virtual machines with their snapshots, templates, storage and networks of
a vCenter Server or one ESXi host.

Uses its web service, which both have. It signs in, reads the values named here and signs out.
What is asked for makes a list on the server for as long as the session lasts, and changes
nothing else.
"""

from __future__ import annotations

import datetime as dt
import ipaddress
import re
from collections.abc import Callable, Iterable
from xml.etree import ElementTree
from xml.etree.ElementTree import Element
from xml.sax.saxutils import escape

from app.collectors import web
from app.collectors.base import CollectorError, Listing, Observed, Part, Refused, Table
from app.collectors.values import (
    HYPERVISORS,
    id_orders,
    mac,
    real,
    serial_key,
    size_text,
    tells_apart,
)
from app.collectors.web import Unavailable
from app.collectors.xml import child, children, every, first, value, words

_PATH = "/sdk"
_SPACE = "urn:vim25"
_PAGE = 100
_MOST = 100_000  # objects
# By kind of object, what is read of it.
_WANTED = {
    "HostSystem": (
        "name",
        "parent",
        "datastore",
        "network",
        "config.network.pnic",
        "config.network.portgroup",
        "config.network.vnic",
        "config.product",
        "config.storageDevice.scsiLun",
        "hardware.biosInfo",
        "hardware.cpuInfo",
        "hardware.cpuPkg",
        "hardware.memorySize",
        "hardware.pciDevice",
        "hardware.systemInfo",
        "runtime.bootTime",
        "runtime.connectionState",
        "runtime.inMaintenanceMode",
        "runtime.powerState",
    ),
    "VirtualMachine": (
        "name",
        "datastore",
        "network",
        "config.annotation",
        "config.firmware",
        "config.guestFullName",
        "config.hardware",
        "config.template",
        "config.uuid",
        "guest.guestFullName",
        "guest.hostName",
        "guest.net",
        "guest.toolsRunningStatus",
        "runtime.host",
        "runtime.powerState",
        "snapshot",
    ),
    "Datastore": ("name", "info", "summary"),
    "Network": ("name",),
    "DistributedVirtualPortgroup": ("name", "config", "tag"),
    "ComputeResource": ("name",),
}
_WORDS = {
    "HostSystem": "Hosts",
    "VirtualMachine": "Virtual machines",
    "Datastore": "Storage",
    "Network": "Networks",
}
_STORAGE_TYPES = {
    "VMFS": "VMFS",
    "NFS": "NFS",
    "NFS41": "NFS 4.1",
    "CIFS": "SMB",
    "vsan": "vSAN",
    "VVOL": "vVols",
}
_POWER = {"poweredOn": "Running", "poweredOff": "Off", "suspended": "Suspended"}
_POWER |= {"standBy": "Standby"}
# What Veeam calls the snapshot that each of its backups makes and removes.
_BY_BACKUPS = "VEEAM BACKUP TEMPORARY SNAPSHOT"
# A virtual machine that is made a template keeps its ID.
_TEMPLATE = "template:"
# The class of a PCI card, without its last byte.
_CARDS = {
    0x0300: "Graphics",
    0x0302: "Graphics",
    0x0104: "RAID controller",
    0x0107: "SAS controller",
    0x0C04: "Fibre Channel card",
}


class _Fault(Unavailable):
    """The service said no. ``kind``: its own word for why."""

    def __init__(self, kind: str, text: str) -> None:
        super().__init__(text)
        self.kind = kind


class Thing:
    """An object of the service, with the values that it told."""

    def __init__(self, raw: Element) -> None:
        where = child(raw, "obj")
        self.id = value(raw, "obj")
        self.kind = where.get("type", "") if where is not None else ""
        self._values = {value(one, "name"): child(one, "val") for one in children(raw, "propSet")}

    def get(self, name: str) -> Element | None:
        return self._values.get(name)

    def text(self, name: str, *inside: str) -> str:
        found = self.get(name)
        return value(found, *inside) if found is not None else ""

    def rows(self, name: str) -> list[Element]:
        """Of a value that is a list."""
        found = self.get(name)
        return list(found) if found is not None else []

    def ids(self, name: str) -> list[str]:
        return [(one.text or "").strip() for one in self.rows(name)]


# ---- talking to it ----


class Client:
    def __init__(self, url: str, login: dict[str, str], certificate: str | None = None) -> None:
        self.url = url
        self._login = login
        self._web = web.Web(url, {}, certificate)
        # Which edition of the service is meant. A newer one tells more.
        self._action = _SPACE
        self._manager = ""
        self.product = ""
        self.whole = False  # a vCenter Server, and not one host

    def __enter__(self) -> Client:
        return self

    def __exit__(self, *_: object) -> None:
        try:
            if self._manager:
                self._call("Logout", "SessionManager", self._manager)
        except (Unavailable, CollectorError):
            pass  # the session then ends by itself
        finally:
            self._web.close()

    def _call(self, name: str, kind: str, on: str, inside: str = "") -> Element:
        body = (
            '<?xml version="1.0" encoding="UTF-8"?>'
            '<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/" '
            'xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"><s:Body>'
            f'<{name} xmlns="{_SPACE}"><_this type="{kind}">{escape(on)}</_this>{inside}</{name}>'
            "</s:Body></s:Envelope>"
        )
        headers = {"Content-Type": "text/xml; charset=utf-8", "SOAPAction": f'"{self._action}"'}
        got = self._web.ask("POST", _PATH, content=body.encode(), headers=headers)
        if got.is_redirect:
            raise self._web.elsewhere(got)
        try:
            found = ElementTree.fromstring(got.content)
        except ElementTree.ParseError as exc:
            raise Unavailable("the answer is not from VMware") from exc
        if (fault := first(found, "Fault")) is not None:
            detail = child(fault, "detail")
            what = next(iter(detail), None) if detail is not None else None
            kind = what.tag.rpartition("}")[2].removesuffix("Fault") if what is not None else ""
            raise _Fault(kind, f"it answered with {kind or 'an error'}")
        answer = first(found, f"{name}Response")
        if answer is None:
            raise Unavailable("the answer is not from VMware")
        return answer

    def sign_in(self) -> Element:
        """What the service consists of."""
        try:
            answer = self._call("RetrieveServiceContent", "ServiceInstance", "ServiceInstance")
            content = child(answer, "returnval")
            about = child(content, "about")
            if about is None:
                raise Unavailable("the answer is not from VMware")
        except Unavailable as exc:
            raise CollectorError(f"{self.url} does not answer as VMware does: {exc}.") from exc
        self.product = value(about, "fullName")
        self.whole = value(about, "apiType") == "VirtualCenter"
        if re.fullmatch(r"[\d.]+", value(about, "apiVersion")):
            self._action = f"{_SPACE}/{value(about, 'apiVersion')}"
        manager = value(content, "sessionManager")
        name, password = (escape(self._login[key]) for key in ("username", "password"))
        inside = f"<userName>{name}</userName><password>{password}</password>"
        try:
            self._call("Login", "SessionManager", manager, inside)
        except _Fault as exc:
            if exc.kind == "InvalidLogin":
                raise Refused(f"{self.url} does not accept the username or password.") from exc
            why = "the user has no rights there" if exc.kind == "NoPermission" else str(exc)
            raise CollectorError(f"{self.url} did not let this login in: {why}.") from exc
        except Unavailable as exc:
            raise CollectorError(f"{self.url} did not let this login in: {exc}.") from exc
        self._manager = manager
        return content

    def everything(self) -> dict[str, list[Thing]]:
        content = self.sign_in()
        kinds = "".join(f"<type>{kind}</type>" for kind in _WANTED)
        root = escape(value(content, "rootFolder"))
        inside = f'<container type="Folder">{root}</container>{kinds}<recursive>true</recursive>'
        try:
            view = value(
                self._call(
                    "CreateContainerView", "ViewManager", value(content, "viewManager"), inside
                ),
                "returnval",
            )
            things = list(self._things(value(content, "propertyCollector"), view))
        except Unavailable as exc:
            raise CollectorError(f"{self.url} does not tell what it has: {exc}.") from exc
        found: dict[str, list[Thing]] = {kind: [] for kind in _WANTED}
        for one in things:
            # A cluster is a kind of ComputeResource, and so on.
            kind = {"ClusterComputeResource": "ComputeResource", "OpaqueNetwork": "Network"}
            found.setdefault(kind.get(one.kind, one.kind), []).append(one)
        return found

    def _things(self, collector: str, view: str) -> Iterable[Thing]:
        wanted = "".join(
            f"<propSet><type>{kind}</type>{''.join(f'<pathSet>{n}</pathSet>' for n in names)}"
            "</propSet>"
            for kind, names in _WANTED.items()
        )
        inside = (
            f'<specSet>{wanted}<objectSet><obj type="ContainerView">{escape(view)}</obj>'
            '<skip>true</skip><selectSet xsi:type="TraversalSpec"><name>all</name>'
            "<type>ContainerView</type><path>view</path><skip>false</skip></selectSet>"
            f"</objectSet></specSet><options><maxObjects>{_PAGE}</maxObjects></options>"
        )
        answer = self._call("RetrievePropertiesEx", "PropertyCollector", collector, inside)
        count = 0
        while True:
            result = child(answer, "returnval")
            for one in children(result, "objects"):
                count += 1
                yield Thing(one)
            token = value(result, "token")
            if not token:
                return
            if count > _MOST:
                raise Unavailable("it has too much")
            answer = self._call(
                "ContinueRetrievePropertiesEx",
                "PropertyCollector",
                collector,
                f"<token>{escape(token)}</token>",
            )


def connect(settings: dict, login: dict[str, str]) -> Client:
    return Client(settings["url"], login, settings.get("certificate"))


def check(client: Client) -> tuple[list[tuple[str, int | None, str]], None]:
    things = client.everything()
    things["Network"] += things["DistributedVirtualPortgroup"]
    found = [(client.product or "VMware", 1, "")]
    return found + [(words, len(things[kind]), "") for kind, words in _WORDS.items()], None


def read(client: Client) -> Listing:
    things = client.everything()
    listing = Listing(scopes={""})
    if not things["HostSystem"]:
        raise CollectorError(
            "VMware shows this user no hosts. Give it the role Read-only at the very top, and let "
            "that reach everything below."
        )
    _Reader(things, listing, client.whole).run()
    listing.status["product"] = client.product
    return listing


# ---- what the answers mean ----


def _number(raw: str) -> int:
    return int(raw) if raw.isascii() and raw.isdigit() else 0


class _Reader:
    def __init__(self, things: dict[str, list[Thing]], listing: Listing, whole: bool) -> None:
        self.things, self.listing, self.whole = things, listing, whole
        self.names = {one.id: one.text("name") for rows in things.values() for one in rows}
        self.groups = things["Network"] + things["DistributedVirtualPortgroup"]
        # By the ID of a network: its VLANs, and the ranges of the hosts in it.
        self.vlans: dict[str, set[int]] = {}
        self.ranges: dict[str, set[str]] = {}

    def run(self) -> None:
        for kind, make in (
            ("HostSystem", self.host),
            ("VirtualMachine", self.vm),
            ("Datastore", self.storage),
            ("Network", self.network),
            ("DistributedVirtualPortgroup", self.network),
        ):
            for one in self.things[kind]:
                self._one(one, make)
        self.listing.told.add("template")
        away = [
            one.text("name")
            for one in self.things["HostSystem"]
            if one.text("runtime.connectionState") not in ("", "connected")
        ]
        self.listing.status = {"offline": ", ".join(sorted(away))}

    def _one(self, one: Thing, make: Callable[[Thing], Observed | None]) -> None:
        try:
            found = make(one)
        except (KeyError, TypeError, ValueError, AttributeError, IndexError):
            # One odd object must not stop the rest, nor pass for a deleted one.
            found = None
            self.listing.problems.append(f"{one.text('name') or one.id} could not be read.")
        if found is None:
            template = one.text("config.template") == "true"
            self.listing.also_present.add((_TEMPLATE if template else "") + one.id)
        else:
            self.listing.objects.append(found)

    # -- hosts --

    def host(self, one: Thing) -> Observed | None:
        system = one.get("hardware.systemInfo")
        state = _POWER.get(one.text("runtime.powerState"), "")
        noted = {"Power": state} if state else {}
        if system is None:
            self.listing.noted[one.id] = noted
            return None  # it does not answer, and nothing else is known of it now
        name = one.text("name")
        maker, model = real(value(system, "vendor")), real(value(system, "model"))
        found = Observed(one.id, "vm" if HYPERVISORS.search(f"{maker} {model}") else "device", name)
        found.noted = noted
        physical = found.kind == "device"
        serial = real(value(system, "serialNumber")) or self._tag(system, "ServiceTag")
        product = one.get("config.product")
        memory = _number(one.text("hardware.memorySize"))
        cards = [
            (value(card, "device"), mac(value(card, "mac")), card)
            for card in one.rows("config.network.pnic")
        ]
        macs = list(dict.fromkeys(address for _, address, _ in cards if address))
        addresses = self._own_networks(one, found)
        found.fields = {
            "name": name,
            "os": f"{value(product, 'name')} {value(product, 'version')}".strip(),
            "memory": size_text(memory),
            "ip_address": ", ".join(addresses),
            "mac_address": ", ".join(macs),
        }
        if memory:
            found.sizes["memory"] = memory
        threads = one.text("hardware.cpuInfo", "numCpuThreads")
        if physical:
            found.fields |= {
                "device_type": "Server",
                "manufacturer": maker,
                "model": model,
                "serial_number": serial,
                "asset_tag": self._tag(system, "AssetTag"),
                "firmware": one.text("hardware.biosInfo", "biosVersion"),
            }
            found.identifiers.add(("serial", serial_key(maker, serial)))
            for number, chip in enumerate(one.rows("hardware.cpuPkg"), 1):
                about = f"{threads} threads in this host" if threads else ""
                called = value(chip, "description")
                found.parts.append(Part(f"cpu:{number}", "cpu", str(number), called, "", about))
        else:
            found.fields["cpus"] = threads
        ident = "smbios" if physical else "uuid"
        found.identifiers |= {(ident, order) for order in id_orders(value(system, "uuid"))}
        found.identifiers |= {("mac", card) for card in macs if tells_apart(card, found.kind)}
        found.identifiers = {pair for pair in found.identifiers if pair[1]}
        found.parts += [Part(f"port:{n}", "port", n, details=card) for n, card, _ in cards]
        found.parts += self._disks(one) if physical else []
        found.parts += self._expansion(one) if physical else []
        found.links |= {("connected_to", store) for store in one.ids("datastore")}
        found.links |= {("connected_to", net) for net in one.ids("network")}
        if one.text("runtime.connectionState") not in ("", "connected"):
            found.keep_fields |= {key for key, known in found.fields.items() if not known}
            found.keep_parts |= {"cpu", "disk", "port", "other"} - {p.kind for p in found.parts}
        cluster = self.names.get(one.text("parent"), "") if self.whole else ""
        found.facts = [
            ("Cluster", cluster if cluster != name else ""),
            ("Build", value(product, "build")),
            ("In maintenance", "Yes" if one.text("runtime.inMaintenanceMode") == "true" else ""),
            ("Running since", _moment(one.text("runtime.bootTime"))),
        ]
        rows = []
        for port, address, card in cards:
            speed = _number(value(card, "linkSpeed", "speedMb"))
            state = "Up" if speed else "Down"
            rows.append((port, state, f"{speed / 1000:g} Gb/s" if speed else "", address))
        if rows:
            columns = ("Port", "State", "Speed", "MAC address")
            found.tables.append(Table("Port status", columns, rows))
        return found

    @staticmethod
    def _tag(system: Element, kind: str) -> str:
        for one in children(system, "otherIdentifyingInfo"):
            if words(one, "identifierType", "key") == kind:
                return real(value(one, "identifierValue"))
        return ""

    def _own_networks(self, one: Thing, found: Observed) -> list[str]:
        """The host's own addresses. They also say which range a network has."""
        here = {self.names.get(net, ""): net for net in one.ids("network")}
        for group in one.rows("config.network.portgroup"):
            net = here.get(value(group, "spec", "name"))
            if net:
                self.vlans.setdefault(net, set()).add(_number(value(group, "spec", "vlanId")))
        addresses = []
        for card in one.rows("config.network.vnic"):
            spec = child(card, "spec")
            address, mask = (value(spec, "ip", key) for key in ("ipAddress", "subnetMask"))
            try:
                whole = ipaddress.ip_interface(f"{address}/{mask}")
            except ValueError:
                continue
            if whole.ip.is_link_local or whole.ip.is_unspecified:
                continue
            addresses.append(str(whole.ip))
            net = value(spec, "distributedVirtualPort", "portgroupKey")
            net = net or here.get(value(card, "portgroup"), "")
            self.ranges.setdefault(net, set()).add(str(whole.network))
        return list(dict.fromkeys(addresses))

    @staticmethod
    def _disks(one: Thing) -> list[Part]:
        found = {}
        for row in one.rows("config.storageDevice.scsiLun"):
            # Others are on a storage array, and no part of this host.
            if value(row, "deviceType") != "disk" or value(row, "localDisk") == "false":
                continue
            size = _number(value(row, "capacity", "block")) * _number(
                value(row, "capacity", "blockSize")
            )
            model = " ".join(f"{value(row, 'vendor')} {value(row, 'model')}".split())
            serial = real(value(row, "serialNumber")).removeprefix("unavailable")
            flash = value(row, "ssd") == "true"
            kind = "NVMe" if "nvme" in value(row, "canonicalName").lower()[:8] else "SSD"
            kind = kind if flash else "HDD" if value(row, "ssd") else "Disk"
            key = f"disk:{serial or value(row, 'canonicalName')}"
            name = kind if serial else value(row, "canonicalName")
            model = re.sub(r"^(ATA|NVMe) ", "", model)
            found[key] = Part(key, "disk", name, model, serial, size_text(size))
        return list(found.values())

    @staticmethod
    def _expansion(one: Thing) -> list[Part]:
        found = []
        for row in one.rows("hardware.pciDevice"):
            raw = value(row, "classId").lstrip("-")
            # It is told as a number with a sign.
            kind = (
                -_number(raw) if value(row, "classId").startswith("-") else _number(raw)
            ) & 0xFFFF
            if kind in _CARDS and value(row, "deviceName"):
                called = f"{value(row, 'vendorName')} {value(row, 'deviceName')}".strip()
                key = f"pci:{value(row, 'id')}"
                found.append(Part(key, "other", called, details=_CARDS[kind]))
        return found

    # -- virtual machines --

    def vm(self, one: Thing) -> Observed | None:
        if one.text("config.template") == "true":
            return self._template(one)
        if one.get("config.hardware") is None:
            return None  # it cannot be opened now
        name = one.text("name")
        found = Observed(one.id, "vm", name)
        hardware = one.get("config.hardware")
        disks, cards, total = [], [], 0
        for row in children(hardware, "device"):
            label = value(row, "deviceInfo", "label") or value(row, "key")
            if address := mac(value(row, "macAddress")):
                backing = child(row, "backing")
                net = value(backing, "network") or value(backing, "port", "portgroupKey")
                where = self.names.get(net) or value(backing, "deviceName")
                about = " ".join(filter(None, [address, f"on {where}" if where else ""]))
                cards.append(address)
                found.parts.append(Part(value(row, "key"), "port", label, details=about))
            elif size := _number(value(row, "capacityInKB")) * 1024:
                place = value(row, "backing", "fileName")
                store = re.match(r"\[([^\]]+)\]", place)
                about = " ".join(filter(None, [size_text(size), f"on {store[1]}" if store else ""]))
                total += size
                disks.append(Part(value(row, "key"), "disk", label, details=about))
        found.parts += disks
        v4, v6 = self._inside(one)
        ident = one.text("config.uuid").lower()
        found.fields = {
            "name": name,
            "os": one.text("guest.guestFullName") or one.text("config.guestFullName"),
            "cpus": value(hardware, "numCPU"),
            "memory": size_text(_number(value(hardware, "memoryMB")) * 1024**2),
            "disk": size_text(total),
            "ip_address": ", ".join(v4 or v6),
            "mac_address": ", ".join(cards),
            "uuid": ident,
            "description": one.text("config.annotation"),
        }
        if not one.text("guest.guestFullName") and self._before(one):
            found.keep_fields.add("os")
        if not v4:
            found.fill_fields.add("ip_address")
        if not (v4 or v6):
            found.keep_fields.add("ip_address")
        found.identifiers = {("uuid", order) for order in id_orders(ident)}
        found.identifiers |= {("mac", card) for card in cards if tells_apart(card, "vm")}
        found.links = {("connected_to", net) for net in one.ids("network")}
        found.links |= {("stored_on", store) for store in one.ids("datastore")}
        if host := one.text("runtime.host"):
            found.links.add(("runs_on", host))
        else:
            found.keep_links.add("runs_on")
        tools = one.text("guest.toolsRunningStatus")
        found.facts = [
            ("Power", _POWER.get(one.text("runtime.powerState"), "")),
            ("Host name", one.text("guest.hostName")),
            ("All addresses", ", ".join(v4 + v6)),
            ("Boot", {"efi": "UEFI", "bios": "BIOS"}.get(one.text("config.firmware"), "")),
            ("VMware Tools", "Running" if tools == "guestToolsRunning" else "Not running"),
        ]
        if state := _POWER.get(one.text("runtime.powerState")):
            found.noted["Power"] = state
        # Without any, it tells nothing of them.
        found.listed_parts.add("snapshot")
        tree = one.get("snapshot")
        for row in (*every(tree, "rootSnapshotList"), *every(tree, "childSnapshotList")):
            name = value(row, "name")
            if name != _BY_BACKUPS:
                made, about = _moment(value(row, "createTime")), value(row, "description")
                key = f"snapshot:{value(row, 'snapshot')}"
                found.parts.append(Part(key, "snapshot", name, made, details=about))
        return found

    def _template(self, one: Thing) -> Observed:
        name, about = one.text("name"), one.text("config.annotation")
        found = Observed(_TEMPLATE + one.id, "template", name)
        host = self.names.get(one.text("runtime.host"), "")
        found.facts = [("Description", about), ("Where", host)]
        found.noted = {"Name": name, "Description": about}
        return found

    @staticmethod
    def _before(one: Thing) -> bool:
        """Whether its tools may have told the system earlier: while it is off, they do not."""
        return one.text("runtime.powerState") != "poweredOn"

    @staticmethod
    def _inside(one: Thing) -> tuple[list[str], list[str]]:
        found: dict[int, list[str]] = {4: [], 6: []}
        for card in one.rows("guest.net"):
            if not value(card, "network") and value(card, "deviceConfigId") == "-1":
                continue  # made by what runs in it, such as containers
            for raw in children(card, "ipAddress"):
                try:
                    address = ipaddress.ip_address((raw.text or "").strip())
                except ValueError:
                    continue
                into = found[address.version]
                if not (address.is_loopback or address.is_link_local) and str(address) not in into:
                    into.append(str(address))
        return found[4], found[6]

    # -- storage and networks --

    def storage(self, one: Thing) -> Observed:
        summary = one.get("summary")
        size, kind = _number(value(summary, "capacity")), value(summary, "type")
        nas = first(one.get("info"), "nas")
        server, path = value(nas, "remoteHost"), value(nas, "remotePath")
        found = Observed(one.id, "storage", one.text("name"))
        found.fields = {
            "name": found.name,
            "storage_type": _STORAGE_TYPES.get(kind, kind),
            "capacity": size_text(size),
            "address": f"{server}:{path}" if server and path else server,
        }
        if size:
            found.sizes["capacity"] = size
        shared = value(summary, "multipleHostAccess")
        found.facts = [
            ("Free", size_text(_number(value(summary, "freeSpace")))),
            ("Shared between hosts", {"true": "Yes", "false": "No"}.get(shared, "")),
        ]
        return found

    def network(self, one: Thing) -> Observed | None:
        name = one.text("name")
        config = one.get("config")
        tags = [value(tag, "key") for tag in one.rows("tag")]
        if value(config, "uplink") == "true" or "SYSTEM/DVS.UPLINKPG" in tags:
            return None  # the cables of a switch, and no network
        found = Observed(one.id, "network", name)
        vlans = self.vlans.get(one.id, set())
        spec = child(config, "defaultPortConfig", "vlan", "vlanId")
        if spec is not None and not list(spec):
            vlans = {_number((spec.text or "").strip())}
        # 4095 stands for all of them.
        vlan = min(vlans) if len(vlans) == 1 else 0
        ranges = self.ranges.get(one.id, set())
        found.fields = {
            "name": name,
            "vlan": str(vlan) if 0 < vlan < 4095 else "",
            # Hosts that disagree leave it for a person to fill in.
            "subnet": min(ranges) if len(ranges) == 1 else "",
        }
        shared = "Distributed switch" if config is not None else "Switch of each host"
        found.facts = [("Kind of switch", shared), ("VLANs", "All" if vlan == 4095 else "")]
        return found


def _moment(raw: str) -> str:
    try:
        return dt.datetime.fromisoformat(raw).astimezone(dt.UTC).strftime("%Y-%m-%d %H:%M UTC")
    except ValueError:
        return ""
