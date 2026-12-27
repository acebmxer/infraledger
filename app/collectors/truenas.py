"""A TrueNAS over its own API, with a key: JSON-RPC over a WebSocket, TrueNAS 25.04 and
newer.

Only the methods listed here are ever called, each of which only reads. The key never goes
over an unencrypted line: TrueNAS revokes a key that does.
"""

from __future__ import annotations

import datetime as dt
import ipaddress
import json
import re
from collections.abc import Mapping
from typing import Any

from app.collectors import containers, recorder, tls, zfs
from app.collectors.base import CollectorError, Listing, Observed, Part, Refused, Table
from app.collectors.networks import Port, networks
from app.collectors.values import (
    HYPERVISORS,
    INSIDE,
    mac,
    real,
    serial_key,
    size_text,
    tells_apart,
)
from app.collectors.values import text as _text
from app.collectors.web import not_trusted
from app.collectors.websocket import Broken, WebSocket

SELF = "self"
_PATH = "/api/current"
_CONNECT = 15
_CALL = 60
_NO_METHOD = -32601
_NOT_ALLOWED = 13  # EACCES

# method: (what it is called, what goes with it)
_CALLS: dict[str, tuple[str, list[Any]]] = {
    "system.info": ("System", []),
    "interface.query": ("Network ports", []),
    "disk.query": ("Disks", [[], {"extra": {"pools": True}}]),
    "disk.temperatures": ("Temperatures of disks", []),
    "pool.query": ("Storage pools", []),
    "app.query": (
        "Apps",
        [
            [],
            {
                "select": [
                    "name",
                    "state",
                    "human_version",
                    "upgrade_available",
                    "active_workloads.used_ports",
                    "active_workloads.images",
                    "active_workloads.container_details",
                ]
            },
        ],
    ),
    "vm.query": (
        "Virtual machines",
        [[], {"select": ["name", "status", "vcpus", "cores", "threads", "memory"]}],
    ),
    "alert.list": ("Alerts", []),
}


class _NotAnswered(Exception):
    """One method gave no answer; the others still may."""


class _NotThere(_NotAnswered):
    """This TrueNAS has no such thing."""


# ---- talking to it ----


class Client:
    def __init__(self, settings: Mapping[str, Any], login: Mapping[str, str]) -> None:
        self.where = settings["host"]
        self._port = settings["port"]
        self._certificate = settings.get("certificate")
        self._key = login["token"]
        self._read: tuple[dict[str, Any], dict[str, str]] | None = None

    def __enter__(self) -> Client:
        return self

    def __exit__(self, *_: object) -> None:
        pass

    def fetch(self) -> tuple[dict[str, Any], dict[str, str]]:
        """What each method answered, and per method why it did not. Asked only once,
        however often it is called."""
        if self._read is None:
            self._read = self._fetch()
        return self._read

    def _fetch(self) -> tuple[dict[str, Any], dict[str, str]]:
        try:
            trust = tls.context(self._certificate)
            line = WebSocket(self.where, self._port, _PATH, trust, _CONNECT)
        except TimeoutError as exc:
            raise CollectorError(f"{self.where} did not answer in time.") from exc
        except OSError as exc:
            if problem := not_trusted(self.where, exc):
                raise problem from exc
            raise CollectorError(f"{self.where} cannot be reached: {exc}.") from exc
        except Broken as exc:
            if exc.status:
                raise CollectorError(
                    f"{self.where} does not offer TrueNAS's API at port {self._port}. It needs "
                    "TrueNAS 25.04 or newer, and the port of its web pages over HTTPS. The key of "
                    "a UniFi console belongs to a source of the kind UniFi."
                ) from exc
            raise CollectorError(f"{self.where} cannot be read: {exc}.") from exc
        try:
            return self._ask_all(line)
        except TimeoutError as exc:
            raise CollectorError(f"{self.where} did not answer in time.") from exc
        except (OSError, Broken) as exc:
            raise CollectorError(f"The connection to {self.where} was lost: {exc}.") from exc
        finally:
            line.close()

    def _ask_all(self, line: WebSocket) -> tuple[dict[str, Any], dict[str, str]]:
        try:
            accepted = self._ask(line, 0, "auth.login_with_api_key", [self._key])
        except _NotAnswered as exc:
            raise CollectorError(f"{self.where} did not let the API key sign in: {exc}.") from exc
        if accepted is not True:
            raise Refused(
                f"{self.where} does not accept the API key. It may be wrong, expired or "
                "revoked, or its user may not use the API."
            )
        answers: dict[str, Any] = {}
        failed: dict[str, str] = {}
        for number, (method, (_, given)) in enumerate(_CALLS.items(), 1):
            try:
                answers[method] = self._ask(line, number, method, given)
            except _NotThere:
                answers[method] = None
            except _NotAnswered as exc:
                failed[method] = str(exc)
            recorder.note(method, failed.get(method) or answers.get(method))
        return answers, failed

    @staticmethod
    def _ask(line: WebSocket, number: int, method: str, given: list[Any]) -> Any:
        question = {"jsonrpc": "2.0", "id": number, "method": method, "params": given}
        line.send(json.dumps(question), _CALL)
        while True:
            try:
                answer = json.loads(line.receive())
            except ValueError as exc:
                raise Broken("the answer is not from TrueNAS's API") from exc
            # In between it can tell of events, which have no number.
            if isinstance(answer, dict) and answer.get("id") == number:
                break
        if "error" not in answer:
            return answer.get("result")
        error = answer["error"] if isinstance(answer["error"], dict) else {}
        about = error.get("data") if isinstance(error.get("data"), dict) else {}
        if error.get("code") == _NO_METHOD:
            raise _NotThere("it has no such method")
        if about.get("error") == _NOT_ALLOWED:
            raise _NotAnswered("the user of the key may not read it")
        words = _text(about.get("reason")) or _text(error.get("message")) or "no reason given"
        raise _NotAnswered(words[:200].rstrip("."))


def connect(settings: dict, login: dict[str, str]) -> Client:
    return Client(settings, login)


def check(client: Client) -> tuple[list[tuple[str, int | None, str]], None]:
    answers, failed = client.fetch()
    found: list[tuple[str, int | None, str]] = []
    for method, (words, _) in _CALLS.items():
        if method in failed:
            found.append((words, None, failed[method]))
        elif answers[method] is not None:
            several = isinstance(answers[method], list | dict) and method != "system.info"
            found.append((words, len(answers[method]) if several else 1, ""))
    return found, None


def read(client: Client) -> Listing:
    answers, failed = client.fetch()
    if not isinstance(answers.get("system.info"), dict):
        why = failed.get("system.info", "the answer is not what TrueNAS's API describes")
        raise CollectorError(f"System: {why}.")
    listing = Listing(scopes={""})
    nas = _Nas(client.where, answers, set(failed))
    listing.objects = [nas.observe(), *nas.storage(), *nas.networks(), *nas.containers()]
    (listing.unread if "app.query" in failed else listing.whole).add(containers.APP)
    listing.problems = [f"{_CALLS[method][0]}: {why}." for method, why in failed.items()]
    listing.complete = not failed
    return listing


# ---- what the answers mean ----


def _rows(value: object) -> list[dict[str, Any]]:
    return [row for row in value if isinstance(row, dict)] if isinstance(value, list) else []


def _dict(value: object) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _count(value: object) -> int:
    whole = isinstance(value, int) and not isinstance(value, bool)
    return value if whole and value > 0 else 0


def _moment(value: object) -> str:
    """A date and time, which JSON has no word for: TrueNAS sends {"$date": milliseconds}."""
    number = _dict(value).get("$date")
    if not isinstance(number, int | float):
        return ""
    try:
        return dt.datetime.fromtimestamp(number / 1000, dt.UTC).strftime("%Y-%m-%d %H:%M UTC")
    except (ValueError, OverflowError, OSError):
        return ""


def _plain(words: str) -> str:
    """The text of an alert without the marks of a web page."""
    words = re.sub(r"<(br|/p|/li|/div)\b[^<>]*>", " ", words)
    return re.sub(r"\s+", " ", re.sub(r"<[^<>]*>", "", words)).strip()


class _Nas:
    def __init__(self, where: str, answers: dict[str, Any], failed: set[str]) -> None:
        self.where = where
        self.failed = failed
        self.system = answers["system.info"]
        self.ports = _rows(answers.get("interface.query"))
        self.disks = _rows(answers.get("disk.query"))
        self.warm = _dict(answers.get("disk.temperatures"))
        self.pools = _rows(answers.get("pool.query"))
        self.apps = _rows(answers.get("app.query"))
        self.vms = _rows(answers.get("vm.query"))
        self.alerts = _rows(answers.get("alert.list"))
        self.maker = real(self.system.get("system_manufacturer"))
        self.model = real(self.system.get("system_product"))
        self.virtual = bool(HYPERVISORS.search(f"{self.maker} {self.model}"))

    # -- parts --

    def _cards(self) -> list[tuple[str, str, str, str]]:
        """(name, MAC address, state, speed)"""
        found = []
        for row in self.ports:
            state = _dict(row.get("state"))
            if row.get("type") != "PHYSICAL" or not _text(row.get("name")):
                continue
            # In a bond every card shows the same address; its own is the permanent one.
            told = (state.get(f"{which}link_address") for which in ("permanent_", "hardware_", ""))
            card = next(filter(None, (mac(_text(one)) for one in told)), "")
            up = {"LINK_STATE_UP": "Up", "LINK_STATE_DOWN": "Down"}
            words = up.get(_text(state.get("link_state")), "")
            speed = _text(state.get("active_media_subtype")) if words == "Up" else ""
            found.append((row["name"], card, words, speed))
        return found

    def _addresses(self) -> tuple[list[str], list[str]]:
        v4: list[str] = []
        v6: list[str] = []
        for row in self.ports:
            if INSIDE.match(_text(row.get("name"))):
                continue
            for alias in _rows(_dict(row.get("state")).get("aliases")):
                if alias.get("type") not in ("INET", "INET6"):
                    continue
                try:
                    address = ipaddress.ip_address(_text(alias.get("address")).split("%")[0])
                except ValueError:
                    continue
                into = v4 if address.version == 4 else v6
                if not (address.is_loopback or address.is_link_local) and str(address) not in into:
                    into.append(str(address))
        return v4, v6

    def _disk_parts(self) -> list[Part]:
        found: dict[str, Part] = {}
        for row in self.disks:
            serial, name = real(row.get("serial")), _text(row.get("name"))
            if not (serial or name):
                continue
            bus = _text(row.get("bus")).upper()
            bus = {"ATA": "SATA", "UNKNOWN": ""}.get(bus, bus)
            flash = "NVMe" if bus == "NVME" or name.startswith("nvme") else "SSD"
            kind = "HDD" if _text(row.get("type")).upper() == "HDD" else flash
            # The keys and names are those of SSH: it is the same disk in either way.
            key = f"disk:{serial}" if serial else f"disk:{name}"
            found.setdefault(
                key,
                Part(
                    key,
                    "disk",
                    kind if serial and not self.virtual else name,
                    model=real(row.get("model")),
                    serial_number=serial,
                    details=" ".join(filter(None, [size_text(row.get("size")), bus])),
                ),
            )
        return list(found.values())

    # -- the networks it is in --

    def networks(self) -> list[Observed]:
        found = []
        for row in self.ports:
            state = _dict(row.get("state"))
            members = row.get("bridge_members")
            port = Port(
                _text(row.get("name")),
                vlan=_count(row.get("vlan_tag")) or _count(state.get("tag")),
                words=_text(row.get("description")),
                parent=_text(row.get("vlan_parent_interface")),
                members=[_text(one) for one in members] if isinstance(members, list) else [],
                mtu=_count(state.get("mtu")),
            )
            for alias in _rows(state.get("aliases")):
                if alias.get("type") in ("INET", "INET6"):
                    address = _text(alias.get("address")).split("%")[0]
                    port.addresses.append(f"{address}/{alias.get('netmask')}")
            found.append(port)
        return networks(SELF, found, {})

    # -- its pools --

    def storage(self) -> list[Observed]:
        serials = {_text(row.get("name")): real(row.get("serial")) for row in self.disks}
        found = []
        for row in self.pools:
            if not (name := _text(row.get("name"))):
                continue
            groups = [
                self._group(use, one)
                for use, ones in _dict(row.get("topology")).items()
                for one in _rows(ones)
            ]
            size, free = _count(row.get("size")), _count(row.get("free"))
            state, guid = _text(row.get("status")), _text(row.get("guid"))
            found.append(zfs.pool(SELF, name, guid, size, free, state, groups, serials))
        return found

    @staticmethod
    def _group(use: str, row: dict[str, Any]) -> zfs.Group:
        kind = _text(row.get("type")).lower()
        disks = _rows(row.get("children")) or ([row] if kind == "disk" else [])
        named = [
            (_text(one.get("disk")) or zfs.disk_name(_text(one.get("name"))), one.get("status"))
            for one in disks
        ]
        kept = [(disk, _text(state)) for disk, state in named if disk]
        return zfs.Group(use, "" if kind == "disk" else kind, kept)

    def containers(self) -> list[Observed]:
        """Its apps. Each is one, however many containers it is made of."""
        found = []
        for row in self.apps:
            inside = _dict(row.get("active_workloads"))
            boxes = _rows(inside.get("container_details"))
            images = [name for name in inside.get("images") or [] if isinstance(name, str)]
            ports = [
                containers.Port(
                    _count(port.get("host_port")),
                    _count(one.get("container_port")),
                    _text(one.get("protocol")),
                    _text(port.get("host_ip")),
                )
                for one in _rows(inside.get("used_ports"))
                for port in _rows(one.get("host_ports"))
            ]
            box = containers.Box(
                _text(row.get("name")),
                id=_text(boxes[0].get("id")) if len(boxes) == 1 else "",
                image=", ".join(sorted(map(containers.image_name, images))),
                state=_text(row.get("state")),
                ports=ports,
                kind="App",
                version=_text(row.get("human_version")),
            )
            [app] = containers.observe([box], containers.APP) or [None]
            if app is None:
                continue
            app.passing = False  # someone chose its name
            if not images:
                app.fill_fields, app.keep_fields = set(), {*app.keep_fields, "image"}
                app.fields.pop("image")
            app.facts.append(("Update", "Available" if row.get("upgrade_available") else ""))
            found.append(app)
        return found

    # -- all of it --

    def observe(self) -> Observed:
        system = self.system
        kind = "vm" if self.virtual else "device"
        name = _text(system.get("hostname")) or self.where
        found = Observed(SELF, kind, name)
        cards = self._cards()
        v4, v6 = self._addresses()
        version = re.sub(r"^TrueNAS(-SCALE)?-", "", _text(system.get("version")))
        serial = real(system.get("system_serial"))
        threads = _count(system.get("cores"))
        found.fields = {
            "name": name,
            "os": f"TrueNAS {version}".strip(),
            "ip_address": ", ".join(v4 or v6),
            "mac_address": ", ".join(dict.fromkeys(card for _, card, _, _ in cards if card)),
            "memory": size_text(system.get("physmem")),
        }
        if memory := _count(system.get("physmem")):
            # What the system counts, which moves a little with its kernel.
            found.sizes["memory"] = memory
        if self.virtual:
            found.fields["cpus"] = str(threads or "")
        else:
            found.fields |= {
                "device_type": "NAS",
                "manufacturer": self.maker,
                "model": self.model,
                "serial_number": serial,
            }
            if number := serial_key(self.maker, serial):
                found.identifiers.add(("serial", number))
            if chip := re.sub(r"\s+", " ", _text(system.get("model"))):
                about = f"{threads} threads" if threads else ""
                found.parts.append(Part("cpu:1", "cpu", "1", model=chip, details=about))
        found.identifiers |= {("mac", card) for _, card, _, _ in cards if tells_apart(card, kind)}
        found.parts += self._disk_parts()
        found.parts += [Part(f"port:{n}", "port", n, details=card) for n, card, _, _ in cards]
        if "disk.query" in self.failed:
            found.keep_parts.add("disk")
        if "interface.query" in self.failed:
            found.keep_parts.add("port")
            found.keep_fields |= {"ip_address", "mac_address"}
        self._describe(found, v4 + v6, cards)
        return found

    def _describe(
        self, found: Observed, addresses: list[str], cards: list[tuple[str, str, str, str]]
    ) -> None:
        found.facts = [
            ("All addresses", ", ".join(addresses)),
            ("Memory corrects errors (ECC)", "Yes" if self.system.get("ecc_memory") else "No"),
            ("Running since", _moment(self.system.get("boottime"))),
        ]
        disks = []
        for row in self.disks:
            warm = _count(self.warm.get(_text(row.get("name"))))
            disks.append(
                (
                    _text(row.get("name")),
                    real(row.get("serial")),
                    _text(row.get("pool")),
                    f"{warm} °C" if warm else "",
                )
            )
        pools = []
        for row in self.pools:
            size, free = size_text(row.get("size")), size_text(row.get("free"))
            state = _text(row.get("status")).capitalize()
            if row.get("healthy") is False:
                state += ", needs attention"
            pools.append((_text(row.get("name")), state, size, free))
        vms = []
        for row in self.vms:
            each = [_count(row.get(key)) or 1 for key in ("vcpus", "cores", "threads")]
            state = _text(_dict(row.get("status")).get("state")).capitalize()
            memory = size_text(_count(row.get("memory")) * 1024**2)
            vms.append((_text(row.get("name")), state, str(each[0] * each[1] * each[2]), memory))
        alerts = [
            (
                _text(row.get("level")).capitalize(),
                _moment(row.get("datetime")),
                _plain(_text(row.get("formatted"))) or _text(row.get("klass")),
            )
            for row in self.alerts
            if not row.get("dismissed")
        ]
        tables = [
            Table("Alerts", ("Level", "Since", "Alert"), alerts),
            Table("Storage pools", ("Pool", "State", "Size", "Free"), pools),
            Table("Disks in pools", ("Device", "Serial number", "Pool", "Temperature"), disks),
            Table("Virtual machines", ("Name", "State", "CPUs", "Memory"), sorted(vms)),
            Table(
                "Port status",
                ("Port", "State", "Speed", "MAC address"),
                [(name, state, speed, card) for name, card, state, speed in cards],
            ),
        ]
        found.tables = [table for table in tables if table.rows]
