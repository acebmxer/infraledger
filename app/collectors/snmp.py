"""Any device that answers SNMP: switches, access points, NAS units, printers and more.

One source is one device. What it is comes from the standard tables; a few makers' own
tables fill in what those lack. Devices differ widely in what they answer, so a table
that is not there is normal, while one that breaks off halfway is a problem.
"""

from __future__ import annotations

import asyncio
import datetime as dt
import ipaddress
import re
from collections.abc import Mapping
from typing import Any

from app.collectors import products
from app.collectors.base import CollectorError, Listing, Neighbour, Observed, Part, Table
from app.collectors.networks import Port, networks
from app.collectors.snmp_client import Oid, Session, Unanswered
from app.collectors.values import mac, made_up, real, serial_key, size_text, tells_apart

# The one object a device's own source reports.
SELF = "self"
_SYSTEM: dict[str | tuple[str, str], str] = {
    "about": "1.3.6.1.2.1.1.1.0",
    "maker_id": "1.3.6.1.2.1.1.2.0",
    "uptime": "1.3.6.1.2.1.1.3.0",
    "uptime_computer": "1.3.6.1.2.1.25.1.1.0",
    "contact": "1.3.6.1.2.1.1.4.0",
    "name": "1.3.6.1.2.1.1.5.0",
    "location": "1.3.6.1.2.1.1.6.0",
    "memory": "1.3.6.1.2.1.25.2.2.0",
    "bridge": "1.3.6.1.2.1.17.1.1.0",
}
# What is walked, per group: {name: column}. The groups are what the connection test lists.
_TABLES: dict[str, dict[str, str]] = {
    "Network ports": {
        "if_descr": "1.3.6.1.2.1.2.2.1.2",
        "if_type": "1.3.6.1.2.1.2.2.1.3",
        "if_speed_old": "1.3.6.1.2.1.2.2.1.5",
        "if_mac": "1.3.6.1.2.1.2.2.1.6",
        "if_state": "1.3.6.1.2.1.2.2.1.8",
        "if_name": "1.3.6.1.2.1.31.1.1.1.1",
        "if_speed": "1.3.6.1.2.1.31.1.1.1.15",
        "if_alias": "1.3.6.1.2.1.31.1.1.1.18",
    },
    "Addresses": {"ip_port": "1.3.6.1.2.1.4.20.1.2", "ip_mask": "1.3.6.1.2.1.4.20.1.3"},
    "Hardware parts": {
        "part_descr": "1.3.6.1.2.1.47.1.1.1.1.2",
        "part_class": "1.3.6.1.2.1.47.1.1.1.1.5",
        "part_name": "1.3.6.1.2.1.47.1.1.1.1.7",
        "part_firmware": "1.3.6.1.2.1.47.1.1.1.1.9",
        "part_software": "1.3.6.1.2.1.47.1.1.1.1.10",
        "part_serial": "1.3.6.1.2.1.47.1.1.1.1.11",
        "part_maker": "1.3.6.1.2.1.47.1.1.1.1.12",
        "part_model": "1.3.6.1.2.1.47.1.1.1.1.13",
    },
    "Processors and devices": {
        "device_type": "1.3.6.1.2.1.25.3.2.1.2",
        "device_descr": "1.3.6.1.2.1.25.3.2.1.3",
    },
    "Neighbours": {
        "lldp_local": "1.0.8802.1.1.2.1.3.7.1.3",
        "lldp_id_type": "1.0.8802.1.1.2.1.4.1.1.4",
        "lldp_id": "1.0.8802.1.1.2.1.4.1.1.5",
        "lldp_port_type": "1.0.8802.1.1.2.1.4.1.1.6",
        "lldp_port": "1.0.8802.1.1.2.1.4.1.1.7",
        "lldp_port_descr": "1.0.8802.1.1.2.1.4.1.1.8",
        "lldp_name": "1.0.8802.1.1.2.1.4.1.1.9",
        # The address itself is in the number of the row.
        "lldp_address": "1.0.8802.1.1.2.1.4.2.1.3",
        "cdp_id": "1.3.6.1.4.1.9.9.23.1.2.1.1.6",
        "cdp_port": "1.3.6.1.4.1.9.9.23.1.2.1.1.7",
        "cdp_address": "1.3.6.1.4.1.9.9.23.1.2.1.1.4",
    },
    "VLANs": {
        "vlan_name": "1.3.6.1.2.1.17.7.1.4.3.1.1",
        "vlan_name_cisco": "1.3.6.1.4.1.9.9.46.1.3.1.1.4",
    },
    "MAC addresses seen": {
        "bridge_port": "1.3.6.1.2.1.17.1.4.1.2",
        "seen_vlan": "1.3.6.1.2.1.17.7.1.2.2.1.2",
        "seen_plain": "1.3.6.1.2.1.17.4.3.1.2",
    },
    "IP addresses seen": {
        "arp": "1.3.6.1.2.1.4.22.1.2",
        # Newer, and with IPv6. Many devices have only the one before.
        "arp_all": "1.3.6.1.2.1.4.35.1.4",
    },
    "Printer": {
        "printer_serial": "1.3.6.1.2.1.43.5.1.1.17",
        "printer_pages": "1.3.6.1.2.1.43.10.2.1.4",
        "supply_name": "1.3.6.1.2.1.43.11.1.1.6",
        "supply_most": "1.3.6.1.2.1.43.11.1.1.8",
        "supply_left": "1.3.6.1.2.1.43.11.1.1.9",
    },
    "UPS": {
        "ups_maker": "1.3.6.1.2.1.33.1.1.1",
        "ups_model": "1.3.6.1.2.1.33.1.1.2",
        "ups_firmware": "1.3.6.1.2.1.33.1.1.3",
    },
    "Sensors": {
        "sensor_type": "1.3.6.1.2.1.99.1.1.1.1",
        "sensor_scale": "1.3.6.1.2.1.99.1.1.1.2",
        "sensor_digits": "1.3.6.1.2.1.99.1.1.1.3",
        "sensor_value": "1.3.6.1.2.1.99.1.1.1.4",
        "cisco_sensor_type": "1.3.6.1.4.1.9.9.91.1.1.1.1.1",
        "cisco_sensor_scale": "1.3.6.1.4.1.9.9.91.1.1.1.1.2",
        "cisco_sensor_digits": "1.3.6.1.4.1.9.9.91.1.1.1.1.3",
        "cisco_sensor_value": "1.3.6.1.4.1.9.9.91.1.1.1.1.4",
    },
    "Storage pools": {
        "pool_name": "1.3.6.1.4.1.50536.1.1.1.1.2",
        "pool_state": "1.3.6.1.4.1.50536.1.1.1.1.3",
    },
}
_VERSION = re.compile(r"(?:Version |version |JUNOS |RouterOS |TrueNAS[- ])v?(\d[\w.()-]*[\w)])")
# Ports that exist only in software, by name.
_SOFTWARE_PORT = re.compile(
    r"(lo|br|docker|veth|vnet|virbr|vmbr|bond|team|dummy|tun|tap|gre(tap)?|erspan|sit|ip6?_?|teql|ifb"
    r"|vlan|vwire|ath|honeypot|switch|mld|wg|ovs|cni|flannel|cali|lxc|incus|macv|fw(br|pr|ln)"
    r"|vif|xapi|xenbr|pd|vti|soc|port-channel|link agg|null|cpu|software|wifiuap|wifi\d+ap)"
    r"([\d_. \-:]|[a-f0-9]|$).*|.*[^/]\.\d+",
    re.IGNORECASE,
)
_ETHERNET = {6, 62, 69, 117}
_RADIO = re.compile(r"(wifi|radio|wlan|ra)\d+", re.IGNORECASE)
_MOST_ROWS = 5000
# What stands in a field that nobody filled in.
_NOTHING = {"", "unknown", "location", "null", "contact", "not set", "root", "root@localhost"}
_NOTHING |= {"unknown@localhost"}
_CLASSES = {6: "psu", 7: "other", 9: "other", 12: "cpu"}
_CELSIUS = 8
# The usual SNMP service of Linux and FreeBSD, which gives itself this maker's number.
_NET_SNMP = 8072


def _words(value: object) -> str:
    """Text a device sent. Some end theirs with NULs, some do not use UTF-8."""
    if not isinstance(value, bytes):
        return ""
    raw = value.split(b"\0", 1)[0]
    try:
        found = raw.decode("utf-8")
    except UnicodeDecodeError:
        found = raw.decode("latin-1")
    return re.sub(r"\s+", " ", found).strip()


def _meant(value: object) -> str:
    found = _words(value)
    return "" if found.lower() in _NOTHING else found


def _ip(numbers: Oid) -> str:
    """An address of which the bytes are in the number of a row. Empty for one of IPv6 that only
    works on one cable."""
    if len(numbers) not in (4, 16) or max(numbers) > 255:
        return ""
    address = ipaddress.ip_address(bytes(numbers))
    return "" if address.version == 6 and address.is_link_local else str(address)


def _maker_number(told: object) -> int:
    """The maker's number in the ID that a device gives itself, or 0."""
    own = told.split(".") if isinstance(told, str) else []
    return int(own[6]) if own[:6] == "1.3.6.1.4.1".split(".") and own[6:] else 0


# ---- talking to the device ----


class Client:
    def __init__(self, settings: Mapping[str, Any], login: Mapping[str, str]) -> None:
        kind = "snmp_v2c" if "community" in login else "snmp_v3"
        self._how = (settings["host"], settings["port"], kind, dict(login))
        self.where = settings["host"]
        self._read: tuple | None = None

    def __enter__(self) -> Client:
        return self

    def __exit__(self, *_: object) -> None:
        pass

    def fetch(self) -> tuple[dict[Any, Any], dict[str, dict[Oid, Any]], dict[str, str]]:
        """The single values, every table, and per group of tables why it broke off. Asked
        only once, however often it is called."""
        if self._read is None:
            self._read = asyncio.run(self._fetch())
        return self._read

    async def _fetch(self):
        async with Session(*self._how) as session:
            system = await self._values(session, _SYSTEM)
            # And where its maker keeps its own.
            own = products.asked_of(_maker_number(system["maker_id"]))
            system |= await self._values(
                session, {(one.name, key): name for one in own for key, name in one.snmp.items()}
            )
            if system["maker_id"] is None and not system["about"]:
                await self._refuse_if_empty(session)
            tables: dict[str, dict[Oid, Any]] = {}
            broken: dict[str, str] = {}
            for group, columns in _TABLES.items():
                for name, column in columns.items():
                    try:
                        tables[name] = await session.walk(column)
                    except Unanswered as exc:
                        tables[name] = {}
                        broken[group] = str(exc)
        return system, tables, broken

    @staticmethod
    async def _values(session: Session, wanted: Mapping[Any, str]) -> dict[Any, Any]:
        found: dict[Any, Any] = {}
        names = list(wanted)
        # Few at a time: one that a device chokes on must not take the rest along.
        for start in range(0, len(names), 4):
            some = names[start : start + 4]
            try:
                values = await session.get(*(wanted[name] for name in some))
            except Unanswered:
                values = [None] * len(some)
            found |= dict(zip(some, values, strict=True))
        return found

    async def _refuse_if_empty(self, session: Session) -> None:
        """Before every table is tried in vain."""
        try:
            if await session.walk(_TABLES["Network ports"]["if_descr"]):
                return
        except Unanswered:
            pass
        raise CollectorError(
            f"{self.where} answers over SNMP, but shows this login nothing. "
            "Allow it to read the standard tables."
        )


def connect(settings: dict, login: dict[str, str]) -> Client:
    return Client(settings, login)


def check(client: Client) -> tuple[list[tuple[str, int | None, str]], None]:
    """Per group of tables: how many rows, or why not. None is normal for most devices."""
    _, tables, broken = client.fetch()
    found: list[tuple[str, int | None, str]] = []
    for group, columns in _TABLES.items():
        count = max(len(tables[name]) for name in columns)
        found.append((group, None if group in broken else count, broken.get(group, "")))
    return found, None


def read(client: Client) -> Listing:
    system, tables, broken = client.fetch()
    listing = Listing(scopes={""})
    device = _Device(client.where, system, tables, set(broken))
    listing.objects += [device.observe(), *device.networks()]
    listing.problems = [f"{group}: {why}." for group, why in broken.items()]
    listing.complete = not broken
    return listing


# ---- what the answers mean ----


class _Device:
    def __init__(
        self,
        where: str,
        system: dict[str, Any],
        tables: dict[str, dict[Oid, Any]],
        broken: set[str],
    ) -> None:
        self.where = where
        self.system = system
        self.tables = tables
        self.broken = broken
        self.about = _words(system["about"])
        self.maker_number = _maker_number(system["maker_id"])
        self.described = products.by_description(self.about, self.maker_number)
        self.product = products.by_number(self.maker_number)
        self.ports = self._ports()

    def column(self, name: str) -> dict[int, Any]:
        """A table with one number per row, by that number."""
        return {key[0]: value for key, value in self.tables[name].items() if len(key) == 1}

    # -- ports --

    def _ports(self) -> dict[int, dict[str, Any]]:
        columns = {key: self.column(f"if_{key}") for key in ("descr", "type", "mac", "state")}
        more = {key: self.column(f"if_{key}") for key in ("name", "speed", "speed_old", "alias")}
        ports = {}
        for number, kind in columns["type"].items():
            descr = _words(columns["descr"].get(number))
            name = _words(more["name"].get(number)) or descr or str(number)
            raw = columns["mac"].get(number, b"")
            speed = more["speed"].get(number) or (more["speed_old"].get(number) or 0) // 1_000_000
            alias = _meant(more["alias"].get(number))
            ports[number] = {
                "name": name,
                "mac": mac(raw) if isinstance(raw, bytes) else "",
                "up": columns["state"].get(number) == 1,
                "speed": speed,
                "alias": "" if alias in (name, descr) else alias,
                "real": self._is_real(name, descr, kind),
            }
        return ports

    @staticmethod
    def _is_real(name: str, descr: str, kind: int) -> bool:
        if _SOFTWARE_PORT.fullmatch(name) or _SOFTWARE_PORT.fullmatch(descr):
            return False
        return kind in _ETHERNET or bool(_RADIO.fullmatch(name))

    def _port_name(self, number: int) -> str:
        if number == 0:
            return "the device itself"
        return self.ports[number]["name"] if number in self.ports else str(number)

    def _bridge_ports(self) -> dict[int, int]:
        """The number that a switch gives a port in its table of MAC addresses: that of the
        port itself. A Cisco Nexus leaves some ports out. When all others go up in the same
        steps, those are filled in."""
        told = self.column("bridge_port")
        known = sorted(
            (n, port) for n, port in told.items() if self.ports.get(port, {}).get("real")
        )
        if len(known) < 3:
            return told
        (low, first), (high, last) = known[0], known[-1]
        run, rise = high - low, last - first
        if rise <= 0 or any((port - first) * run != (n - low) * rise for n, port in known):
            return told
        there = set(told.values())
        for port, one in self.ports.items():
            steps, rest = divmod((port - first) * run, rise)
            if one["real"] and not rest and port not in there and low + steps > 0:
                told.setdefault(low + steps, port)
        return told

    def _addresses(self) -> list[str]:
        """Its own, without those that mean something only inside it."""
        found = []
        for key, number in self.tables["ip_port"].items():
            if len(key) != 4 or max(key) > 255:
                continue
            address = ipaddress.ip_address(bytes(key))
            port = self.ports.get(number, {"name": ""})["name"].lower()
            inside = port.startswith(("docker", "br-", "veth", "virbr", "cni", "lxc", "incus"))
            if not (address.is_loopback or address.is_link_local or address.is_unspecified):
                if not inside:
                    found.append(str(address))
        try:
            reached = str(ipaddress.ip_address(self.where))
        except ValueError:
            return found
        # The one it is reached at is certain, and the one people know.
        return [reached, *(address for address in found if address != reached)]

    def _vlans(self) -> dict[int, str]:
        names = {key[-1]: _words(v) for key, v in self.tables["vlan_name_cisco"].items()}
        names |= {key[-1]: _words(v) for key, v in self.tables["vlan_name"].items()}
        return names

    def networks(self) -> list[Observed]:
        """Its VLANs, and the networks its own addresses are in."""
        if self.broken & {"Network ports", "Addresses", "VLANs"}:
            return []  # Half of it would pass for something else. What is recorded stays.
        ports = {
            number: Port(port["name"], words=port["alias"]) for number, port in self.ports.items()
        }
        for key, number in self.tables["ip_port"].items():
            mask = self.tables["ip_mask"].get(key)
            if len(key) == 4 and max(key) < 256 and isinstance(mask, bytes) and len(mask) == 4:
                if number in ports:
                    size = int.from_bytes(mask).bit_count()
                    ports[number].addresses.append(f"{'.'.join(map(str, key))}/{size}")
        # Cisco keeps 1002 to 1005 for networks of the past; every switch lists them.
        vlans = {n: name for n, name in self._vlans().items() if not 1002 <= n <= 1005}
        return networks(SELF, ports.values(), vlans)

    # -- hardware --

    def _entities(self) -> list[dict[str, Any]]:
        columns = {key: self.column(f"part_{key}") for key in _TABLES_PART}
        found = []
        for number, kind in sorted(columns["class"].items()):
            row = {key: _words(columns[key].get(number)) for key in _TABLES_PART if key != "class"}
            row |= {key: real(row[key]) for key in ("serial", "maker", "model")}
            found.append(row | {"number": number, "class": kind})
        return found

    def _parts(self, entities: list[dict[str, Any]], serials: set[str]) -> list[Part]:
        parts: dict[str, Part] = {}
        for row in entities:
            kind = _CLASSES.get(row["class"])
            name = row["name"] or row["descr"]
            plugged = "transceiver" in f"{name} {row['descr']}".lower()
            if kind is None and not (plugged and row["class"] == 10):
                continue
            if plugged:
                kind = "transceiver"
                place = re.search(r"slot:?\s*(\d+)\W+port:?\s*(\d+)", name, re.IGNORECASE)
                name = f"in port {place[1]}/{place[2]}" if place else name
            # The device itself again, or something without a maker's mark, such as a fan
            # inside a fan module.
            if not (row["serial"] or row["model"]) or row["serial"] in serials:
                continue
            software = row["software"] or row["firmware"]
            said = row["descr"] == row["name"] or row["descr"].startswith(row["model"] or "-")
            details = ["" if said else row["descr"]]
            details += [row["maker"] if plugged else "", software and f"version {software}"]
            key = f"entity:{name}:{row['serial']}"
            parts[key] = Part(
                key,
                kind,
                name or row["model"],
                model=row["model"],
                serial_number=row["serial"],
                details=", ".join(filter(None, details)),
            )
        return list(parts.values())

    def _processors(self) -> list[Part]:
        names = {
            _words(self.column("device_descr").get(number)).split(": ", 1)[-1]
            for number, kind in self.column("device_type").items()
            if kind == "1.3.6.1.2.1.25.3.1.3"
        }
        named = sorted(name for name in names if real(name))
        return [Part(f"cpu:{n}", "cpu", str(n), model=name) for n, name in enumerate(named, 1)]

    def _port_parts(self) -> list[Part]:
        found = [port for port in self.ports.values() if port["real"]]
        # A switch that gives every port one address says nothing with it.
        several = len({port["mac"] for port in found}) > 1 or len(found) == 1
        return [
            Part(
                f"port:{port['name']}",
                "port",
                port["name"],
                details=", ".join(filter(None, [port["mac"] if several else "", port["alias"]])),
            )
            for port in {port["name"]: port for port in found}.values()
        ]

    # -- what it is --

    def _printer_model(self) -> str:
        for number, kind in self.column("device_type").items():
            if kind == "1.3.6.1.2.1.25.3.1.5":
                return real(_words(self.column("device_descr").get(number)))
        return ""

    def _first(self, name: str) -> str:
        return next((real(_words(v)) for v in self.tables[name].values() if real(_words(v))), "")

    def _type(self, printer: bool, model: str, product: products.Product | None) -> str:
        if printer:
            return "Printer"
        if self.described:
            described, found = self.described
            if known := products.type_of_model(described.name, found["model"]):
                return known
        if self.tables["ups_model"] or self.tables["ups_maker"]:
            return "UPS"
        if product and product.device_type:
            return product.device_type
        if product and (known := products.type_of_model(product.name, model)):
            return known
        if len(self.tables["bridge_port"]) > 4 and any(p["real"] for p in self.ports.values()):
            return "Switch"
        return ""

    def _system(self) -> tuple[str, str]:
        """The operating system, and its version if that is told apart."""
        found = _VERSION.search(self.about)
        version = found[1].rstrip(".") if found else ""
        name = products.system_in(self.about)
        # A plain Linux tells its kernel here, which is not the system's version.
        return (f"{name} {version}".strip() if name and name != "Linux" else name), version

    def _own_values(self) -> tuple[products.Product | None, dict[str, str]]:
        """What the maker's own tables and the device's description tell, and whose they are."""
        product, told = None, {}
        for one in products.PRODUCTS:
            values = {key: real(_words(self.system.get((one.name, key)))) for key in one.snmp}
            if any(values.values()):
                product, told = one, values
                break
        if self.described:
            product, found = product or self.described[0], self.described[1]
            told["model"] = told.get("model") or found["model"]
            told["firmware"] = told.get("firmware") or found["version"] or ""
        return product, told

    @staticmethod
    def _own_system(product: products.Product | None, firmware: str) -> str:
        """The system of a product that has one of its own, with its version."""
        if product is None:
            return ""
        name = product.system or next((name for _, name in product.systems), "")
        version = re.search(r"(?<!\d)\d+\.\d[\w.-]*", firmware)
        return f"{name} {version[0]}" if name and version else ""

    def _virtual(self) -> bool:
        """Every card has an address that software chose: this is no physical device."""
        cards = {port["mac"] for port in self.ports.values() if port["real"] and port["mac"]}
        return bool(cards) and all(made_up(card) for card in cards)

    def observe(self) -> Observed:
        system = self.system
        entities = self._entities()
        chassis = [row for row in entities if row["class"] == 3]
        chassis = chassis or [row for row in entities if row["class"] == 11]
        printer = bool(self.tables["printer_serial"] or self.tables["supply_name"])
        own_product, own = self._own_values()

        maker = next((row["maker"] for row in chassis if row["maker"]), "")
        maker = maker or self._first("ups_maker") or (self.product.maker if self.product else "")
        maker = (own_product.maker if own_product and own.get("model") else "") or maker
        model = own.get("model") or next((row["model"] for row in chassis if row["model"]), "")
        model = model or self._first("ups_model") or self._printer_model()
        model = products.model_of(own_product or self.product, model)
        serials = [row["serial"] for row in chassis if row["serial"]]
        for more in (own.get("serial_number"), self._first("printer_serial")):
            if more:
                serials.append(more)
        os, version = ("", "") if self.described else self._system()
        os = own.get("os") or self._own_system(own_product, own.get("firmware", "")) or os
        firmware = own.get("firmware", "")
        for row in [*chassis, *(row for row in entities if row["class"] == 9)]:
            firmware = firmware or row["software"] or row["firmware"]
        firmware = firmware or self._first("ups_firmware") or (version if model else "")

        kind = "vm" if self._virtual() else "device"
        name = _words(system["name"]) or self.where
        found = Observed(SELF, kind, name)
        cards = [port["mac"] for port in self.ports.values() if port["real"] and port["mac"]]
        base = mac(system["bridge"]) if isinstance(system["bridge"], bytes) else ""
        found.fields = {
            "name": name,
            "device_type": self._type(printer, model, own_product or self.product),
            "manufacturer": maker,
            "model": model,
            "serial_number": serials[0] if serials else "",
            "os": os,
            "firmware": firmware,
            "ip_address": ", ".join(self._addresses()),
            # A switch has one per port; the one it goes by is enough.
            "mac_address": base or ", ".join(dict.fromkeys(cards)),
        }
        if isinstance(system["memory"], int) and system["memory"] > 0:
            size = system["memory"] * 1024
            found.fields["memory"] = size_text(size)
            # What the system may use, which moves a little with every update.
            found.sizes["memory"] = size
        numbers = {serial_key(maker, serial) for serial in serials} - {""}
        found.identifiers = {("serial", number) for number in numbers}
        found.identifiers |= {
            ("mac", card) for card in {base, *cards} if card and tells_apart(card, kind)
        }
        found.parts = self._processors() + self._parts(entities, set(serials)) + self._port_parts()
        self._neighbours(found)
        found.quiet_ports = {port["name"] for port in self.ports.values() if not port["up"]}
        found.facts = self._facts()
        found.tables = [table for table in self._lookups(found) if table.rows]
        self._keep(found)
        return found

    def _keep(self, found: Observed) -> None:
        """What a table that broke off would have told stays as it was."""
        if "Network ports" in self.broken:
            found.keep_parts.add("port")
            found.keep_fields |= {"mac_address", "ip_address"}
        if "Addresses" in self.broken:
            found.keep_fields.add("ip_address")
        if "Hardware parts" in self.broken:
            found.keep_parts |= {"psu", "other", "transceiver", "cpu"}
            found.keep_fields |= {"serial_number", "model", "manufacturer", "firmware"}
        if "Processors and devices" in self.broken:
            found.keep_parts.add("cpu")
            found.keep_fields.add("model")
        if "Neighbours" in self.broken:
            found.keep_links.add("connected_to")
        if self.broken & {"Printer", "UPS", "MAC addresses seen"}:
            found.keep_fields |= {"device_type", "serial_number"}

    # -- what is around it --

    def _neighbours(self, found: Observed) -> None:
        # What it says of itself, in case a switch in between passes its own words back.
        own = found.identifiers | {("mac", port["mac"]) for port in self.ports.values()}
        lines: dict[tuple[str, str], Neighbour] = {}

        def add(port: str, name: str, remote: str, ids: set[tuple[str, str]], address: str) -> None:
            ids = {(kind, value) for kind, value in ids if value}
            if ids & own or not (name or ids):
                return
            shown = name or next(iter(sorted(value for _, value in ids)))
            before = lines.get((port, shown))
            ids |= before.identifiers if before else set()
            remote = remote or (before.remote_port if before else "")
            address = address or (before.address if before else "")
            lines[port, shown] = Neighbour(port, shown, remote, frozenset(ids), address)

        local = {key[-1]: value for key, value in self.tables["lldp_local"].items()}
        # Behind the row of the neighbour: the kind of address, its length and its bytes.
        managed: dict[Oid, str] = {}
        for wanted in ((2, 16), (1, 4)):  # an IPv4 address goes before one of IPv6
            for key in reversed(self.tables["lldp_address"]):
                if key[3:5] == wanted and (address := _ip(key[5:])):
                    managed[key[:3]] = address
        for key, raw in self.tables["lldp_id"].items():
            if len(key) != 3:
                continue
            number = key[1]
            port = self._port_name(number)
            if number not in self.ports and _words(local.get(number)):
                port = _words(local[number])
            ids = {("mac", self._lldp_mac(raw))}
            told = self.tables["lldp_port"].get(key)
            port_mac = self._lldp_mac(told) if self.tables["lldp_port_type"].get(key) == 3 else ""
            ids.add(("mac", port_mac))
            remote = _meant(self.tables["lldp_port_descr"].get(key))
            if not port_mac:
                remote = _meant(told) or remote
            name = _meant(self.tables["lldp_name"].get(key))
            if not name and self.tables["lldp_id_type"].get(key) == 7 and not self._lldp_mac(raw):
                name = _meant(raw)
            add(port, name, remote, ids, managed.get(key, ""))
        for key, raw in self.tables["cdp_id"].items():
            words = _meant(raw)
            told = re.fullmatch(r"(.+?)\((\w+)\)", words)
            ids = {("serial", serial_key("cisco", told[2]))} if told else set()
            remote = _meant(self.tables["cdp_port"].get(key))
            where = self.tables["cdp_address"].get(key)
            whole = isinstance(where, bytes) and len(where) == 4
            address = ".".join(map(str, where)) if whole else ""
            add(self._port_name(key[0]), told[1] if told else words, remote, ids, address)
        found.neighbours = sorted(lines.values(), key=lambda line: (line.port, line.name))

    @staticmethod
    def _lldp_mac(raw: object) -> str:
        """An address as six bytes or as text: both are in use, whatever the type says."""
        if not isinstance(raw, bytes):
            return ""
        return mac(raw) if len(raw) == 6 else mac(_words(raw)) if len(raw) == 17 else ""

    # -- for the page --

    def _running(self) -> int:
        """How long it runs, in hundredths of a second, or 0. The first value is that of what
        answers over SNMP: on a computer a service, which can be restarted by itself."""
        service, computer = (
            value if isinstance(value, int) else 0
            for value in (self.system["uptime"], self.system["uptime_computer"])
        )
        if not computer and self.maker_number == _NET_SNMP:
            return 0
        return max(service, computer)

    def _facts(self) -> list[tuple[str, str]]:
        facts = [
            ("Description", self.about),
            ("Location set there", _meant(self.system["location"])),
            ("Contact set there", _meant(self.system["contact"])),
        ]
        if ticks := self._running():
            started = dt.datetime.now(dt.UTC) - dt.timedelta(seconds=ticks / 100)
            facts.append(("Running since", started.strftime("%Y-%m-%d %H:%M UTC")))
        pages = [v for v in self.tables["printer_pages"].values() if isinstance(v, int)]
        if pages:
            facts.append(("Pages printed", str(max(pages))))
        for key, raw in self.tables["supply_name"].items():
            most, left = (self.tables[name].get(key) for name in ("supply_most", "supply_left"))
            # Negative numbers mean "some" and "no idea".
            if isinstance(most, int) and isinstance(left, int) and most > 0 and left >= 0:
                facts.append((_words(raw), f"{100 * left // most}%"))
        for key, raw in self.tables["pool_name"].items():
            facts.append((f"Pool {_words(raw)}", _words(self.tables["pool_state"].get(key))))
        return facts

    def _lookups(self, found: Observed) -> list[Table]:
        ports = [
            (p["name"], "Up" if p["up"] else "Down", self._speed(p), p["alias"], p["mac"])
            for p in self.ports.values()
            if p["real"]
        ]
        names = self._vlans()
        bridge = self._bridge_ports()
        seen = [
            (str(key[0]), mac(bytes(key[1:])), self._port_name(bridge.get(value, value)))
            for key, value in self.tables["seen_vlan"].items()
            if len(key) == 7 and max(key[1:]) < 256
        ]
        # Switches with VLANs leave the plain table empty, or fill it only in part.
        seen = seen or [
            ("", mac(bytes(key)), self._port_name(bridge.get(value, value)))
            for key, value in self.tables["seen_plain"].items()
            if len(key) == 6 and max(key) < 256
        ]
        arp = [
            (".".join(map(str, key[1:])), mac(raw), self._port_name(key[0]))
            for key, raw in self.tables["arp"].items()
            if len(key) == 5 and isinstance(raw, bytes)
        ]
        # Behind the port: the kind of address, its length and its bytes.
        arp += [
            (address, mac(raw), self._port_name(key[0]))
            for key, raw in self.tables["arp_all"].items()
            if key[1:3] == (2, 16) and isinstance(raw, bytes) and (address := _ip(key[3:]))
        ]
        neighbours = [(n.port, n.name, n.remote_port) for n in found.neighbours]
        return [
            Table("Neighbours", ("Port", "Neighbour", "Its port"), neighbours),
            Table("Port status", ("Port", "State", "Speed", "Description", "MAC address"), ports),
            Table("VLANs", ("VLAN", "Name"), [(str(n), names[n]) for n in sorted(names)]),
            Table(
                "MAC addresses seen",
                ("VLAN", "MAC address", "Port"),
                sorted((row for row in seen if row[1]), key=lambda r: (r[2], r[0], r[1]))[
                    :_MOST_ROWS
                ],
            ),
            Table(
                "IP addresses seen",
                ("IP address", "MAC address", "Port"),
                [row for row in arp if row[1]][:_MOST_ROWS],
            ),
            Table("Temperatures", ("Sensor", "Now"), self._temperatures()),
        ]

    @staticmethod
    def _speed(port: dict[str, Any]) -> str:
        speed = port["speed"] if port["up"] else 0
        if not speed:
            return ""
        return f"{speed / 1000:g} Gb/s" if speed >= 1000 else f"{speed} Mb/s"

    def _temperatures(self) -> list[tuple[str, str]]:
        rows = []
        names = self.column("part_name") | {
            key: value for key, value in self.column("part_descr").items() if _words(value)
        }
        for start in ("sensor", "cisco_sensor"):
            kinds, values = self.column(f"{start}_type"), self.column(f"{start}_value")
            scales, digits = self.column(f"{start}_scale"), self.column(f"{start}_digits")
            for number, kind in kinds.items():
                value = values.get(number)
                if kind != _CELSIUS or not isinstance(value, int):
                    continue
                # The scale counts in thousands from 9, which is one.
                real_value = (
                    value / 10 ** digits.get(number, 0) * 1000 ** (scales.get(number, 9) - 9)
                )
                if -50 < real_value < 200:
                    rows.append((_words(names.get(number)) or str(number), f"{real_value:.0f} °C"))
        return rows


_TABLES_PART = ("descr", "class", "name", "firmware", "software", "serial", "maker", "model")
