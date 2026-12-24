"""Servers over Redfish: the web API of their management board, such as an iDRAC, iLO or
XClarity Controller. It answers also while the server is off.

It is read as the standard describes it, so a maker needs nothing of its own here except where
it keeps something elsewhere. Nothing is changed: apart from signing in and out, only questions
are sent. Always over HTTPS.
"""

from __future__ import annotations

import re
import time
import uuid
from collections.abc import Iterable, Mapping
from typing import Any

from app.collectors import server
from app.collectors.api import NotThere, Talk
from app.collectors.base import CollectorError, Listing, Part, Refused, Table
from app.collectors.equipment import neighbour
from app.collectors.server import Card, Told
from app.collectors.values import mac, made_up, maker_key, real, size_text
from app.collectors.values import text as _text
from app.collectors.web import Unavailable, Web

_ROOT = "/redfish/v1/"
_SESSIONS = "/redfish/v1/SessionService/Sessions"
# Boards are slow. A big server takes some hundred questions, and none is asked for ever.
_MOST_QUESTIONS = 600
_LONGEST = 600  # seconds
_MOST_CHASSIS = 24
_MOST_PAGES = 20
_PLACE = re.compile(r"/redfish/v1(/[\w.~!$&'()*+,;=:@%-]+)*/?")
# The line between a server and its board, which leads nowhere else.
_INSIDE = re.compile(r"tomanager|tohost|usb|hostinterface", re.IGNORECASE)
# How some boards say that a login is wrong, where others answer with error 401.
_WRONG_LOGIN = re.compile(r"Unauthorized|InvalidCredential|InsufficientPrivilege|NoValidSession")

# What is asked for: how the connection test and the messages name it, and the kinds of part.
_AREAS = {
    "Processors": ("cpu",),
    "Memory modules": ("memory",),
    "Disks": ("disk",),
    "Network ports": ("port",),
    "Power supplies": ("psu",),
    "Chassis": ("other",),
    "Management board": ("other",),
    "Temperatures and fans": (),
    "Firmware": (),
}

Row = dict[str, Any]


def _dict(value: object) -> Row:
    return value if isinstance(value, dict) else {}


def _rows(value: object) -> list[Row]:
    return [row for row in value if isinstance(row, dict)] if isinstance(value, list) else []


def _at(value: object, *path: str) -> Any:
    for one in path:
        value = _dict(value).get(one)
    return value


def _number(value: object) -> float:
    fits = isinstance(value, int | float) and not isinstance(value, bool)
    return value if fits and 0 < value < 1e18 else 0


def _words(value: object) -> str:
    return re.sub(r"\s+", " ", real(value))


# ---- talking to the board ----


class _Board:
    """The questions of one reading."""

    def __init__(self, talk: Talk) -> None:
        self._talk = talk
        self._until = time.monotonic() + _LONGEST
        self._left = _MOST_QUESTIONS
        self._seen: dict[str, Row] = {}
        self._expand: dict[str, str] | None = None
        # What went wrong, by area.
        self.failed: dict[str, str] = {}

    def can_expand(self, root: Row) -> None:
        """Newer boards put everything of a list in one answer."""
        told = _dict(_at(root, "ProtocolFeaturesSupported", "ExpandQuery"))
        how = "." if told.get("NoLinks") else "*" if told.get("ExpandAll") else ""
        if how:
            levels = "($levels=1)" if told.get("Levels") else ""
            self._expand = {"$expand": how + levels}

    def get(self, place: object, params: dict[str, str] | None = None) -> Row:
        path = place.split("#")[0] if isinstance(place, str) else ""
        # Only a place on this board: the session goes along.
        if not _PLACE.fullmatch(path) or ".." in path:
            raise NotThere("it leads nowhere")
        key = path.rstrip("/")
        if key in self._seen:
            return self._seen[key]
        self._left -= 1
        if self._left < 0 or time.monotonic() > self._until:
            raise Unavailable("the board has too much to tell, or takes too long")
        found = self._talk.json(path, params)
        if not isinstance(found, dict):
            raise Unavailable("the answer is not what Redfish gives")
        if params is None:
            self._seen[key] = found
        return found

    def one(self, area: str, link: object) -> Row:
        """What a link leads to, or nothing."""
        place = _dict(link).get("@odata.id")
        if not place:
            return {}
        try:
            return self.get(place)
        except NotThere:
            return {}
        except Unavailable as exc:
            self.failed.setdefault(area, str(exc))
            return {}

    def each(self, area: str, links: object) -> list[Row]:
        """What each link of a list leads to. Some boards have it in the list itself."""
        found = []
        for link in _rows(links):
            inside = "#" in str(link.get("@odata.id")) or len(set(link) - {"@odata.id"}) > 2
            found.append(link if inside else self.one(area, link))
        return [row for row in found if row]

    def members(self, area: str, link: object, most: int = 1000) -> list[Row]:
        """Everything in a collection."""
        place = _dict(link).get("@odata.id")
        if not place:
            return []
        links: list[Row] = []
        for _ in range(_MOST_PAGES):
            page = self._page(area, place)
            links += _rows(page.get("Members"))
            place = page.get("Members@odata.nextLink")
            if not place:
                break
        return self.each(area, links[:most])

    def _page(self, area: str, place: str) -> Row:
        if self._expand and "?" not in place:
            try:
                return self.get(place, self._expand)
            except NotThere:
                return {}
            except Unavailable:
                pass  # some boards promise it, and cannot do it for every list
        if "?" in place:
            # The next page of a long list has its place in the question.
            place, _, rest = place.partition("?")
            params = dict(pair.partition("=")[::2] for pair in rest.split("&"))
            try:
                return self.get(place, params)
            except Unavailable as exc:
                self.failed.setdefault(area, str(exc))
                return {}
        return self.one(area, {"@odata.id": place})


class Client:
    def __init__(self, settings: Mapping[str, Any], login: Mapping[str, str]) -> None:
        host, port = settings["host"], settings["port"]
        self.where = host if port == 443 else f"{host} port {port}"
        self._url = f"https://{f'[{host}]' if ':' in host else host}:{port}"
        self._certificate = settings.get("certificate")
        self._login = login
        self._found: tuple[Told, dict[str, str]] | None = None

    def __enter__(self) -> Client:
        return self

    def __exit__(self, *_: object) -> None:
        pass

    def fetch(self) -> tuple[Told, dict[str, str]]:
        """What it told, and per area what went wrong. Asked only once, however often this
        is called."""
        if self._found is None:
            headers = {"Accept": "application/json", "OData-Version": "4.0"}
            web = Web(self._url, headers, self._certificate)
            talk = Talk(self.where, web, "Redfish")
            session = ""
            try:
                # The first page is there for everyone, so no login is sent to anything else.
                root = talk.json(_ROOT)
                if not _dict(root).get("RedfishVersion") and not _at(root, "Systems"):
                    raise Unavailable("the answer is not what Redfish gives")
                talk.known = False
                session = self._sign_in(web, talk, root)
                self._found = _read_all(talk, _dict(root))
            except Unavailable as exc:
                raise CollectorError(
                    f"{self.where} does not answer over Redfish: {exc}. Check that this is the "
                    "address of the management board and not of the server's own system, and "
                    "that Redfish is turned on there. An older board may only have IPMI."
                ) from exc
            finally:
                try:
                    if session:
                        # Boards allow only a few at a time.
                        web.ask("DELETE", session)
                except (CollectorError, Unavailable):
                    pass  # it ends by itself after a while
                web.close()
        return self._found

    def _sign_in(self, web: Web, talk: Talk, root: Row) -> str:
        """One sign-in for the whole reading. Returns where the session is to be ended."""
        place = _at(root, "Links", "Sessions", "@odata.id")
        place = place if isinstance(place, str) and _PLACE.fullmatch(place) else _SESSIONS
        given = {"UserName": self._login["username"], "Password": self._login["password"]}
        answer = web.ask("POST", place, json=given)
        code = answer.status_code
        token = answer.headers.get("x-auth-token", "")
        if code in (404, 405, 501):
            # A small board without sessions: the login goes along with each question.
            talk.basic(self._login)
            return ""
        if code in (401, 403) or (code == 400 and _WRONG_LOGIN.search(answer.text)):
            if "PasswordChangeRequired" in answer.text:
                raise CollectorError(
                    f"{self.where} wants the password of this user to be changed first."
                )
            raise Refused(
                f"{self.where} does not accept the login. It may be wrong or locked, or the user "
                "may not use Redfish."
            )
        if not 200 <= code < 300 or not re.fullmatch(r"[\x21-\x7e]+", token):
            raise CollectorError(
                f"{self.where} did not let the user sign in: it answered with error {code}. "
                "Boards allow only a few sessions at a time, so try again later."
                if code >= 400
                else f"{self.where} did not let the user sign in: it gave no session."
            )
        talk.sign({"X-Auth-Token": token})
        talk.known = True
        session = answer.headers.get("location", "")
        # Some write the whole address there.
        session = re.sub(r"^https?://[^/]+", "", session)
        if not _PLACE.fullmatch(session):
            try:
                session = _text(_dict(talk.json_of(answer)).get("@odata.id"))
            except Unavailable:
                session = ""
        return session if _PLACE.fullmatch(session) and ".." not in session else ""


def connect(settings: dict, login: dict[str, str]) -> Client:
    return Client(settings, login)


def check(client: Client) -> tuple[list[tuple[str, int | None, str]], None]:
    told, failed = client.fetch()
    return [*server.counts(told), *((what, None, why) for what, why in failed.items())], None


def read(client: Client) -> Listing:
    told, failed = client.fetch()
    return server.listing(client.where, told, [f"{what}: {why}." for what, why in failed.items()])


# ---- what the answers mean ----


def _there(row: Row) -> bool:
    """Whether something is in this slot."""
    return _at(row, "Status", "State") != "Absent"


def _health(row: Row) -> str:
    status = _dict(row.get("Status"))
    found = _text(status.get("Health")) or _text(status.get("HealthRollup"))
    if row.get("FailurePredicted") is True or row.get("PredictedFailure") is True:
        return "Expected to fail soon"
    return found


def _rank(system: Row) -> tuple[bool, bool, bool, bool]:
    """The server itself first: a board can list its GPU board or a hypervisor beside it."""
    return (
        _text(system.get("SystemType")) not in ("", "Physical", "PhysicallyPartitioned"),
        not real(system.get("SerialNumber")),
        not real(system.get("BiosVersion")),
        not _number(_at(system, "ProcessorSummary", "Count")),
    )


def _read_all(talk: Talk, root: Row) -> tuple[Told, dict[str, str]]:
    board = _Board(talk)
    board.can_expand(root)
    # Without these nothing is known, so what goes wrong here ends the reading.
    systems = _first_list(board, root.get("Systems"))
    chassis = _chassis(board, root, systems)
    if not systems and not chassis:
        why = next(iter(board.failed.values()), "it lists no server and no chassis")
        raise CollectorError(f"{talk.where} tells nothing over Redfish: {why}.")
    return _Server(board, root, systems, chassis).tell(), board.failed


def _first_list(board: _Board, link: object) -> list[Row]:
    found = board.members("Systems", link)
    if why := board.failed.pop("Systems", ""):
        raise CollectorError(f"The server could not be read over Redfish: {why}.")
    return sorted(found, key=_rank)


def _chassis(board: _Board, root: Row, systems: list[Row]) -> list[Row]:
    """Those of the server itself first. A big one lists every board in it as another."""
    first = [link for one in systems[:1] for link in _rows(_at(one, "Links", "Chassis"))]
    listed = board.one("Chassis", root.get("Chassis")).get("Members")
    links = {str(link.get("@odata.id")).rstrip("/"): link for link in [*first, *_rows(listed)]}
    # The chips that guard the firmware of others have nothing to tell.
    links = {key: link for key, link in links.items() if not re.search(r"[EI]RoT", key, re.I)}
    return board.each("Chassis", list(links.values())[:_MOST_CHASSIS])


class _Server:
    def __init__(self, board: _Board, root: Row, systems: list[Row], chassis: list[Row]) -> None:
        self.board, self.root, self.chassis = board, root, chassis
        self.system = systems[0] if systems else {}
        # Boards inside it, such as one with GPUs, have no serial number and no BIOS of their
        # own. Another server has.
        others = systems[1:]
        physical = [one for one in others if not _rank(one)[0]]
        self.inner = [one for one in physical if _rank(one)[1] or _rank(one)[2]]
        self.others = [one for one in physical if one not in self.inner]
        self.maker = self._maker()
        self.told = Told()
        self.serials: set[str] = set()

    def _maker(self) -> str:
        named = [self.system, *self.chassis[:1]]
        maker = next(filter(None, (_words(one.get("Manufacturer")) for one in named)), "")
        return "Lenovo" if maker == "LNVO" else maker or _words(self.root.get("Vendor"))

    def tell(self) -> Told:
        told, system = self.told, self.system
        self._identity()
        self._processors()
        self._memory()
        self._disks()
        self._ports()
        self._cards()
        self._power()
        self._warmth()
        self._manager()
        self._firmware()
        told.unread = {kind for area in self.board.failed for kind in _AREAS.get(area, ())}
        power = _text(system.get("PowerState"))
        told.off = bool(system) and power not in ("", "On")
        health = _at(system, "Status", "HealthRollup") or _at(system, "Status", "Health")
        # A board that does not know the time counts from 1970.
        started = re.sub(r"^(19|0).*", "", _text(system.get("LastResetTime")))
        told.facts = [
            ("Power", power),
            ("Health", _text(health)),
            ("Last started", started.replace("T", " ")[:16]),
            *told.facts,
        ]
        others = [
            (
                _words(one.get("HostName")) or _words(one.get("Name")) or _text(one.get("Id")),
                _words(one.get("Model")),
                _words(one.get("SerialNumber")),
                _text(one.get("PowerState")),
            )
            for one in self.others
        ]
        columns = ("Name", "Model", "Serial number", "Power")
        told.tables.append(Table("Other servers on this board", columns, others))
        return told

    def _own(self, serial: str) -> bool:
        """Whether this is not listed yet. Boards list one thing in several places."""
        if not serial:
            return False
        new = serial not in self.serials
        self.serials.add(serial)
        return new

    def _identity(self) -> None:
        told, system = self.told, self.system
        case = self.chassis[0] if self.chassis else {}
        about = system or case
        told.device_type = "Server" if system else "Other"
        told.maker = self.maker
        told.model = _words(about.get("Model")) or _words(case.get("Model"))
        told.serial = _words(about.get("SerialNumber")) or _words(case.get("SerialNumber"))
        if maker_key(self.maker) == "dell":
            # Its service tag, which goes for the serial number everywhere else, is the SKU.
            # The serial number is that of the mainboard.
            tag = _words(about.get("SKU"))
            if re.fullmatch(r"[0-9A-Z]{5,7}", tag):
                if told.serial and told.serial != tag:
                    part = Part("board", "other", "Mainboard", "", told.serial)
                    told.parts.append(part)
                told.serial = tag
        elif number := _words(_at(system, "Oem", "Hpe", "PCASerialNumber")):
            model = _words(_at(system, "Oem", "Hpe", "PCAPartNumber"))
            told.parts.append(Part("board", "other", "Mainboard", model, number))
        self.serials |= {told.serial, *(part.serial_number for part in told.parts)}
        told.name = _words(system.get("HostName"))
        told.asset_tag = _words(system.get("AssetTag")) or _words(case.get("AssetTag"))
        told.firmware = _words(system.get("BiosVersion"))
        told.ids = _orders(_text(system.get("UUID")))
        host = _at(system, "Oem", "Hpe", "HostOS") or _at(system, "Oem", "Hp", "HostOS")
        told.os = " ".join(filter(None, map(_words, map(_dict(host).get, ("OsName", "OsVersion")))))
        if real(told.os.partition(" ")[0]) == "":
            told.os = ""
        part_number = _words(system.get("PartNumber")) or _words(system.get("SKU"))
        place = _dict(_at(case, "Location", "Placement"))
        self.told.facts += [
            ("Product number", part_number if part_number != told.serial else ""),
            ("Form", re.sub(r"(?<=[a-z])(?=[A-Z])", " ", _text(case.get("ChassisType")))),
            ("Rack set on the board", _words(place.get("Rack"))),
        ]
        for one in self.chassis[1:]:
            if one.get("ChassisType") == "Enclosure" and real(one.get("SerialNumber")):
                words = f"{_words(one.get('Model'))} {_words(one['SerialNumber'])}".strip()
                told.facts.append(("Enclosure", words))

    # -- parts --

    def _processors(self) -> None:
        chips = 0
        for system in (self.system, *self.inner):
            for row in self.board.members("Processors", system.get("Processors")):
                model = _words(row.get("Model")) or _words(row.get("Name"))
                if not _there(row) or not real(row.get("Model")):
                    continue
                kind = _text(row.get("ProcessorType")) or "CPU"
                serial = _words(row.get("SerialNumber"))
                if kind == "CPU":
                    chips += 1
                    threads = int(_number(row.get("TotalThreads")))
                    about = f"{threads} threads" if threads else ""
                    # The keys and names are those of SSH: it is the same chip in either way.
                    self.told.parts.append(
                        Part(f"cpu:{chips}", "cpu", str(chips), model, serial, about)
                    )
                elif kind in ("GPU", "FPGA", "Accelerator"):
                    self.serials.add(serial)
                    name = _text(row.get("Id")).replace("_", " ")
                    name = name if name.startswith(kind) else f"{kind} {name}"
                    memory = size_text(
                        _number(_at(row, "MemorySummary", "TotalMemorySizeMiB")) * 1024**2
                    )
                    self.told.parts.append(
                        Part(f"gpu:{row.get('Id')}:{serial}", "other", name, model, serial, memory)
                    )
        if not chips:
            count = int(_number(_at(self.system, "ProcessorSummary", "Count")))
            model = _words(_at(self.system, "ProcessorSummary", "Model"))
            for number in range(1, min(count, 64) + 1 if model else 1):
                self.told.parts.append(Part(f"cpu:{number}", "cpu", str(number), model))

    def _memory(self) -> None:
        total = 0
        for row in self.board.members("Memory modules", self.system.get("Memory")):
            size = int(_number(row.get("CapacityMiB"))) * 1024**2
            if not size or not _there(row):
                continue
            total += size
            place = _text(_at(row, "Location", "PartLocation", "ServiceLabel"))
            name = _words(row.get("DeviceLocator")) or _words(place) or _words(row.get("Name"))
            name = name or _text(row.get("Id"))
            serial = _words(row.get("SerialNumber"))
            speed = int(_number(row.get("OperatingSpeedMhz")))
            about = [size_text(size), _words(row.get("MemoryDeviceType"))]
            about.append(f"{speed} MT/s" if speed else "")
            model = f"{_words(row.get('Manufacturer'))} {_words(row.get('PartNumber'))}".strip()
            details = " ".join(filter(None, about))
            self.told.parts.append(
                Part(f"memory:{name}:{serial}", "memory", name, model, serial, details)
            )
        summary = _number(_at(self.system, "MemorySummary", "TotalSystemMemoryGiB"))
        self.told.memory = total or int(summary * 1024**3)
        self.told.memory_exact = bool(total)

    def _disks(self) -> None:
        board, area = self.board, "Disks"
        drives: list[Row] = []
        volumes: list[tuple[str, ...]] = []
        for store in board.members(area, self.system.get("Storage")):
            drives += board.each(area, store.get("Drives"))
            controllers = _rows(store.get("StorageControllers"))
            for row in controllers or board.members(area, store.get("Controllers")):
                self._controller(row)
            for row in board.members(area, store.get("Volumes")):
                volumes.append(_volume(row, _words(store.get("Name"))))
        if not drives:
            self._smart_storage(drives, volumes)
        if not drives:
            for store in board.members(area, self.system.get("SimpleStorage")):
                drives += [
                    row for row in _rows(store.get("Devices")) if _number(row.get("CapacityBytes"))
                ]
        rows = []
        seen = set()
        for row in drives:
            if not _there(row):
                continue
            part, shown = _drive(row)
            if part.key not in seen:
                seen.add(part.key)
                self.told.parts.append(part)
                rows.append(shown)
        columns = ("Place", "Model", "Serial number", "Size", "Health")
        self.told.tables.append(Table("Drives", columns, rows))
        columns = ("Volume", "Controller", "RAID", "Size", "Health")
        self.told.tables.append(Table("Volumes", columns, volumes))

    def _controller(self, row: Row) -> None:
        serial = _words(row.get("SerialNumber"))
        model = _words(row.get("Model")) or _words(row.get("Name"))
        # An NVMe disk is its own controller, and is listed as a disk.
        if self._own(serial) and "NVMe" not in str(row.get("SupportedDeviceProtocols")):
            version = _words(row.get("FirmwareVersion"))
            about = f"firmware {version}" if version else ""
            self.told.parts.append(
                Part(f"card:{serial}", "other", "Storage controller", model, serial, about)
            )

    def _smart_storage(self, drives: list[Row], volumes: list[tuple[str, ...]]) -> None:
        """Where an iLO 4, and an iLO 5 at first, lists what is on its Smart Array."""
        links = _at(self.system, "Oem", "Hpe", "Links") or _at(self.system, "Oem", "Hp", "Links")
        # An iLO 4 writes its links in two ways.
        store = self.board.one("Disks", _dict(links).get("SmartStorage"))
        for card in self.board.members("Disks", _at(store, "Links", "ArrayControllers")):
            self._controller(
                card | {"FirmwareVersion": _at(card, "FirmwareVersion", "Current", "VersionString")}
            )
            place = _dict(card.get("Links"))
            drives += self.board.members("Disks", place.get("PhysicalDrives"))
            for row in self.board.members("Disks", place.get("LogicalDrives")):
                size = _number(row.get("CapacityMiB")) * 1024**2
                name = _words(row.get("LogicalDriveName")) or _text(row.get("Id"))
                raid = f"RAID {row['Raid']}" if row.get("Raid") else ""
                volumes.append(
                    (name, _words(card.get("Model")), raid, size_text(size), _health(row))
                )

    def _cards(self) -> None:
        """Cards in it that nothing else has listed."""
        found = []
        for case in self.chassis:
            listed = case.get("PCIeDevices")
            if isinstance(listed, dict):
                found += self.board.members("Chassis", listed)
        found += self.board.each("Chassis", self.system.get("PCIeDevices"))
        for row in found:
            serial = _words(row.get("SerialNumber"))
            if _there(row) and self._own(serial):
                model = server.whole_name(*(_words(row.get(k)) for k in ("Manufacturer", "Model")))
                name = _words(row.get("Name")) or "Card"
                self.told.parts.append(Part(f"card:{serial}", "other", name, model, serial))
        # A disk or GPU can be listed there too.
        elsewhere = {
            part.serial_number for part in self.told.parts if not part.key.startswith("card:")
        }
        self.told.parts = [
            part
            for part in self.told.parts
            if not part.key.startswith("card:") or part.serial_number not in elsewhere
        ]

    # -- network --

    def _ports(self) -> None:
        board, area, told = self.board, "Network ports", self.told
        cards: dict[str, Card] = {}
        for row in board.members(area, self.system.get("EthernetInterfaces")):
            address = mac(_text(row.get("PermanentMACAddress")) or _text(row.get("MACAddress")))
            for one in (*_rows(row.get("IPv4Addresses")), *_rows(row.get("IPv6Addresses"))):
                usable = server.usable(_text(one.get("Address")))
                if usable and usable not in told.addresses:
                    told.addresses.append(usable)
            name = _text(row.get("Id"))
            if address and address not in cards and _there(row) and not _INSIDE.search(name):
                state = _link(row.get("LinkStatus"))
                cards[address] = Card(
                    f"NIC {name}" if name.isdigit() else name,
                    address,
                    state,
                    int(_number(row.get("SpeedMbps"))) if state != "Down" else 0,
                )
        for case in self.chassis:
            for adapter in board.members(area, case.get("NetworkAdapters")):
                if _there(adapter):
                    self._adapter(adapter, cards)
        told.cards = _named_apart(cards.values())
        if maker_key(self.maker) == "dell" and self.system:
            self._dell_switches()

    def _adapter(self, adapter: Row, cards: dict[str, Card]) -> None:
        serial = _words(adapter.get("SerialNumber"))
        names = (adapter.get("Model"), adapter.get("Name"), adapter.get("Id"))
        model = next(filter(None, map(_words, names)), "")
        if self._own(serial):
            words = server.whole_name(_words(adapter.get("Manufacturer")), model)
            self.told.parts.append(Part(f"card:{serial}", "other", "Network card", words, serial))
        links = adapter.get("Ports") or adapter.get("NetworkPorts")
        for row in self.board.members("Network ports", links):
            ethernet = _dict(row.get("Ethernet"))
            listed = ethernet.get("AssociatedMACAddresses") or row.get("AssociatedNetworkAddresses")
            known = [mac(_text(one)) for one in listed] if isinstance(listed, list) else []
            known = [one for one in known if one]
            if not known:
                continue  # such as Fibre Channel, which is another kind of network
            state = _link(row.get("LinkStatus"))
            speed = _number(row.get("CurrentSpeedGbps")) * 1000
            speed = int(speed or _number(row.get("CurrentLinkSpeedMbps")))
            card = next((cards[one] for one in known if one in cards), None)
            if card is None:
                name = f"{model} port {_text(row.get('PortId')) or _text(row.get('Id'))}"
                card = cards[known[0]] = Card(name, known[0])
            card.state = card.state or state
            card.speed = card.speed or (speed if state != "Down" else 0)
            told = _dict(ethernet.get("LLDPReceive"))
            self._line(
                card, _words(told.get("SystemName")), _port_name(told), told.get("ChassisId")
            )

    def _line(self, card: Card, name: str, port: object, chassis: object) -> None:
        port, chassis = _words(port), _text(chassis)
        if name or mac(chassis):
            line = neighbour(card.name, name, port, chassis)
            if line:
                self.told.neighbours.append(line)

    def _dell_switches(self) -> None:
        """An iDRAC hears itself which switch each port is connected to."""
        place = f"{_text(self.system.get('@odata.id')).rstrip('/')}/NetworkPorts/Oem/Dell"
        link = {"@odata.id": f"{place}/DellSwitchConnections"}
        by_name = {card.name: card for card in self.told.cards}
        done = {line.port for line in self.told.neighbours}
        for row in self.board.members("Network ports", link):
            name = _text(row.get("FQDD")) or _text(row.get("Id"))
            # A port is named without the number of its partition there.
            card = by_name.get(name) or next(
                (card for key, card in by_name.items() if key.startswith(f"{name}-")), None
            )
            if card and card.name not in done:
                self._line(
                    card, "", row.get("SwitchPortConnectionID"), row.get("SwitchConnectionID")
                )

    # -- power and warmth --

    def _power(self) -> None:
        area, supplies, used = "Power supplies", [], 0.0
        for case in self.chassis:
            subsystem = self.board.one(area, case.get("PowerSubsystem"))
            rows = self.board.members(area, subsystem.get("PowerSupplies"))
            older = self.board.one(area, case.get("Power")) if not rows else {}
            supplies += rows or self.board.each(area, older.get("PowerSupplies"))
            for row in _rows(older.get("PowerControl")):
                used = used or _number(row.get("PowerConsumedWatts"))
            if not used:
                now = self.board.one(area, case.get("EnvironmentMetrics"))
                used = _number(_at(now, "PowerWatts", "Reading"))
        shown = []
        for number, row in enumerate(filter(_there, supplies), 1):
            serial = _words(row.get("SerialNumber"))
            model = _words(row.get("Model")) or _words(row.get("PartNumber"))
            if not (serial or model or _number(row.get("PowerCapacityWatts"))):
                continue
            if serial and not self._own(serial):
                continue
            maker = _words(row.get("Manufacturer"))
            name = f"Power supply {number}"
            watts = _number(row.get("PowerCapacityWatts"))
            details = f"{watts:g} W" if watts else ""
            self.told.parts.append(
                Part(
                    f"psu:{number}:{serial}",
                    "psu",
                    name,
                    f"{maker} {model}".strip(),
                    serial,
                    details,
                )
            )
            shown.append((name, _health(row)))
        self.told.tables.append(Table("Power supplies now", ("Power supply", "Health"), shown))
        self.told.facts.append(("Power use", f"{used:.0f} W" if used else ""))

    def _warmth(self) -> None:
        area = "Temperatures and fans"
        warm: dict[str, str] = {}
        fans: dict[str, tuple[str, str]] = {}
        for case in self.chassis:
            subsystem = self.board.one(area, case.get("ThermalSubsystem"))
            metrics = self.board.one(area, subsystem.get("ThermalMetrics"))
            readings = _rows(metrics.get("TemperatureReadingsCelsius"))
            blowers = self.board.members(area, subsystem.get("Fans"))
            older = {}
            if not readings or not blowers:
                older = self.board.one(area, case.get("Thermal"))
            for row in readings or _rows(older.get("Temperatures")):
                value = _number(row.get("Reading")) or _number(row.get("ReadingCelsius"))
                name = _words(row.get("DeviceName")) or _words(row.get("Name"))
                name = name or _text(row.get("DataSourceUri")).rpartition("/")[2]
                if value and name:
                    warm.setdefault(name, f"{value:g} °C")
            for row in blowers or _rows(older.get("Fans")):
                name = _words(row.get("Name")) or _words(row.get("FanName"))
                if name and _there(row):
                    fans.setdefault(name, (_fan_speed(row), _health(row)))
        tables = self.told.tables
        tables.append(Table("Temperatures", ("Sensor", "Now"), list(warm.items())))
        rows = [(name, *now) for name, now in fans.items()]
        tables.append(Table("Fans", ("Fan", "Speed", "Health"), rows))

    # -- the board itself --

    def _manager(self) -> None:
        board, area, told = self.board, "Management board", self.told
        rows = board.each(area, _at(self.system, "Links", "ManagedBy"))
        rows = rows or board.members(area, self.root.get("Managers"))
        kinds = ("BMC", "ManagementController", "EnclosureManager")
        row = next((one for one in rows if one.get("ManagerType") in kinds), None)
        row = row or next(iter(rows), {})
        if not row:
            return
        version = _words(row.get("FirmwareVersion"))
        model = _words(row.get("Model")) or _words(self.root.get("Product"))
        about = f"firmware {version}" if version else ""
        told.parts.append(
            Part(
                "manager",
                "other",
                "Management board",
                model,
                _words(row.get("SerialNumber")),
                about,
            )
        )
        cards = []
        for port in board.members(area, row.get("EthernetInterfaces")):
            address = mac(_text(port.get("PermanentMACAddress")) or _text(port.get("MACAddress")))
            if _INSIDE.search(_text(port.get("Id"))) or (address and made_up(address)):
                continue
            found = []
            for one in (*_rows(port.get("IPv4Addresses")), *_rows(port.get("IPv6Addresses"))):
                found.append(server.usable(_text(one.get("Address"))))
            told.own_addresses += [one for one in found if one and one not in told.own_addresses]
            if port.get("InterfaceEnabled") is not False:
                cards.append(address)
        told.own_cards = server.own_cards(cards)

    def _firmware(self) -> None:
        service = self.board.one("Firmware", self.root.get("UpdateService"))
        rows = []
        for row in self.board.members("Firmware", service.get("FirmwareInventory")):
            # An iDRAC also lists what was there before, and what is ready to install.
            if re.match(r"(Previous|Available)-", _text(row.get("Id"))):
                continue
            if version := _words(row.get("Version")):
                rows.append((_words(row.get("Name")) or _text(row.get("Id")), version))
        rows = list(dict.fromkeys(rows))
        self.told.tables.append(Table("Firmware", ("Part", "Version"), rows))


def _orders(raw: str) -> set[str]:
    """The ID of a mainboard. Half of it can be written in two orders of bytes, and boards do
    not agree with the systems on them which it is."""
    try:
        one = uuid.UUID(raw)
    except ValueError:
        return set()
    # Boards without one of their own repeat a few characters.
    if len(set(one.hex)) <= 3 or one.hex.startswith("030002000400"):
        return set()
    return {str(one), str(uuid.UUID(bytes_le=one.bytes))}


def _link(value: object) -> str:
    words = _text(value)
    if words in ("LinkUp", "Up"):
        return "Up"
    return "Down" if words in ("LinkDown", "NoLink", "Down") else ""


def _port_name(told: Row) -> str:
    """The port of a switch at the other end. Some boards give its letters as numbers."""
    name = _text(told.get("PortId"))
    if re.fullmatch(r"[0-9A-Fa-f]{2}(:[0-9A-Fa-f]{2})+", name) and not re.search(
        "mac", _text(told.get("PortIdSubtype")), re.IGNORECASE
    ):
        letters = bytes.fromhex(name.replace(":", ""))
        if all(32 < one < 127 for one in letters):
            return letters.decode("ascii")
    return name


def _named_apart(cards: Iterable[Card]) -> list[Card]:
    """Two cards of one model have ports of the same name."""
    found: dict[str, Card] = {}
    for card in cards:
        if card.name in found:
            card.name = f"{card.name} ({card.mac})"
        found[card.name] = card
    return list(found.values())


def _fan_speed(row: Row) -> str:
    speed = _dict(row.get("SpeedPercent"))
    if turns := _number(speed.get("SpeedRPM")):
        return f"{turns:.0f} RPM"
    if part := _number(speed.get("Reading")):
        return f"{part:g}%"
    value = _number(row.get("Reading"))
    if not value:
        return ""
    return f"{value:g}%" if row.get("ReadingUnits") == "Percent" else f"{value:.0f} RPM"


def _volume(row: Row, store: str) -> tuple[str, ...]:
    raid = _text(row.get("RAIDType")) or _text(row.get("VolumeType"))
    raid = re.sub(r"^RAID(?=\d)", "RAID ", raid)
    size = size_text(_number(row.get("CapacityBytes")))
    names = (row.get("DisplayName"), row.get("Name"), row.get("Id"))
    return next(filter(None, map(_words, names)), ""), store, raid, size, _health(row)


def _drive(row: Row) -> tuple[Part, tuple[str, ...]]:
    serial, name = _words(row.get("SerialNumber")), _words(row.get("Name"))
    model = _words(row.get("Model"))
    if not model:
        # Some have the model for a name.
        model = name if re.fullmatch(r"(?=.*\d)[\w-]{8,}", name) else _words(row.get("PartNumber"))
    size = _number(row.get("CapacityBytes")) or _number(row.get("CapacityMiB")) * 1024**2
    bus = _text(row.get("Protocol")) or _text(row.get("InterfaceType"))
    spins = 0 < _number(row.get("RotationSpeedRPM") or row.get("RotationalSpeedRpm")) < 60000
    kind = "HDD" if row.get("MediaType") == "HDD" or spins else "SSD"
    kind = "NVMe" if bus.upper() == "NVME" else kind
    places = row.get("PhysicalLocation") or row.get("Location")
    if isinstance(places, list):
        places = next(iter(_rows(places)), {})
    if isinstance(places, dict):
        label = _words(_at(places, "PartLocation", "ServiceLabel"))
        places = label or _words(places.get("Info"))
    place = _words(places) or name or _text(row.get("Id"))
    # The keys and names are those of SSH: it is the same disk in either way.
    key = f"disk:{serial}" if serial else f"disk:{place}"
    details = " ".join(filter(None, [size_text(size), bus.replace("NVMe", "NVME")]))
    part = Part(key, "disk", kind if serial else place, model, serial, details)
    health = _health(row)
    hours = int(_number(row.get("PowerOnHours")))
    left = row.get("PredictedMediaLifeLeftPercent")
    more = [health, f"{hours:,} hours on" if hours else ""]
    more.append(f"{left:g}% of its life left" if _number(left) else "")
    shown = (place, model, serial, size_text(size), ", ".join(filter(None, more)))
    return part, shown
