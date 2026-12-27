"""Windows computers and servers over WinRM, by questions to what Windows keeps about itself.

Only the questions below are asked. Nothing is run there (winrm_client.py). A user without
administrator rights can be allowed most of them (docs/windows.md).
"""

from __future__ import annotations

import datetime as dt
import ipaddress
import re
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from typing import Any

from app.collectors import hyperv, winrm_setup
from app.collectors.base import CollectorError, Listing, Observed, Part, Table
from app.collectors.networks import Port, networks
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
from app.collectors.winrm_client import CIMV2, PLAIN, NotAllowed, Row, Session, values

SELF = "self"
_STORAGE = "root/Microsoft/Windows/Storage"
_NETWORK = "root/StandardCimv2"
_TASKS = "root/Microsoft/Windows/TaskScheduler"
_HYPERV = "root/virtualization/v2"
_NOT_ALLOWED = "needs administrator rights"


@dataclass(frozen=True)
class _Question:
    """``what``: how the connection test names it, or empty where it is not listed."""

    key: str
    what: str
    kind: str
    names: str
    where: str = ""
    place: str = CIMV2
    # Only on a server: other Windows has no such thing.
    server: bool = False
    # About people, or with something that can hold a password.
    private: bool = False

    @property
    def words(self) -> str:
        return f"SELECT {self.names} FROM {self.kind}" + (
            f" WHERE {self.where}" if self.where else ""
        )


# The first one is what the reading stops at when it is refused.
_QUESTIONS = (
    _Question(
        "computer",
        "Name, maker and model",
        "Win32_ComputerSystem",
        "Name,DNSHostName,Domain,PartOfDomain,DomainRole,Manufacturer,Model,PCSystemType,"
        "TotalPhysicalMemory,NumberOfLogicalProcessors",
    ),
    _Question(
        "system",
        "Operating system",
        "Win32_OperatingSystem",
        "Caption,Version,InstallDate,LastBootUpTime,OSArchitecture",
    ),
    _Question("bios", "Serial number", "Win32_BIOS", "SerialNumber,SMBIOSBIOSVersion"),
    _Question("product", "", "Win32_ComputerSystemProduct", "UUID"),
    _Question("board", "", "Win32_BaseBoard", "Manufacturer,Product,SerialNumber"),
    _Question("case", "", "Win32_SystemEnclosure", "ChassisTypes,SMBIOSAssetTag"),
    _Question(
        "cpu",
        "Processors",
        "Win32_Processor",
        "DeviceID,Name,NumberOfCores,NumberOfLogicalProcessors",
    ),
    _Question(
        "memory",
        "Memory modules",
        "Win32_PhysicalMemory",
        "BankLabel,Capacity,ConfiguredClockSpeed,DeviceLocator,Manufacturer,PartNumber,"
        "SerialNumber,SMBIOSMemoryType,Speed,Tag",
    ),
    _Question(
        "disks",
        "Disks",
        "Win32_DiskDrive",
        "DeviceID,Index,InterfaceType,MediaType,Model,SerialNumber,Size",
    ),
    # Every one of its values, because older versions of Windows lack some.
    _Question("drives", "Health of disks", "MSFT_PhysicalDisk", "*", place=_STORAGE),
    _Question(
        "volumes",
        "Volumes",
        "Win32_LogicalDisk",
        "DeviceID,FileSystem,FreeSpace,Size,VolumeName",
        "DriveType=3",
    ),
    _Question("cards", "Network ports", "MSFT_NetAdapter", "*", place=_NETWORK),
    _Question(
        "addresses",
        "Addresses",
        "Win32_NetworkAdapterConfiguration",
        "Description,InterfaceIndex,IPAddress,IPSubnet,MACAddress",
        "IPEnabled=TRUE",
    ),
    _Question("graphics", "", "Win32_VideoController", "Name,PNPDeviceID"),
    _Question(
        "roles", "Roles and features", "Win32_ServerFeature", "ID,Name,ParentID", server=True
    ),
    _Question(
        "packages",
        "Installed programs",
        "Win32_InstalledWin32Program",
        "Name,Vendor,Version",
    ),
    _Question(
        "updates", "Updates", "Win32_QuickFixEngineering", "HotFixID,Description,InstalledOn"
    ),
    _Question(
        "services",
        "Services",
        "Win32_Service",
        "DelayedAutoStart,DisplayName,Name,StartMode,StartName,State",
    ),
    _Question(
        "tasks",
        "Scheduled tasks",
        "MSFT_ScheduledTask",
        "Actions,Principal,Settings,State,TaskName,TaskPath,Triggers",
        place=_TASKS,
        private=True,
    ),
    _Question(
        "accounts",
        "Local accounts",
        "Win32_UserAccount",
        "Disabled,Domain,Name,SID",
        "LocalAccount=TRUE",
        private=True,
    ),
    _Question("groups", "", "Win32_Group", "Domain,Name,SID", "LocalAccount=TRUE", private=True),
    _Question("shares", "Shared folders", "Win32_Share", "Name,Path,Description", "Type=0"),
    _Question(
        "licence",
        "",
        "SoftwareLicensingProduct",
        "Name,LicenseStatus",
        "PartialProductKey IS NOT NULL AND ApplicationID='55c92734-d682-4d71-983e-d6ec3f16059f'",
    ),
)
# Of a computer with Hyper-V. Asked only where it has that.
_GUESTS = (
    _Question("vms", "Virtual machines", "Msvm_ComputerSystem", "*", place=_HYPERV),
    _Question("vm_settings", "", "Msvm_VirtualSystemSettingData", "*", place=_HYPERV),
    _Question("vm_cpus", "", "Msvm_ProcessorSettingData", "*", place=_HYPERV),
    _Question("vm_memory", "", "Msvm_MemorySettingData", "*", place=_HYPERV),
    _Question("vm_cards", "", "Msvm_SyntheticEthernetPortSettingData", "*", place=_HYPERV),
    _Question("vm_old_cards", "", "Msvm_EmulatedEthernetPortSettingData", "*", place=_HYPERV),
    _Question("vm_cables", "", "Msvm_EthernetPortAllocationSettingData", "*", place=_HYPERV),
    _Question("vm_vlans", "", "Msvm_EthernetSwitchPortVlanSettingData", "*", place=_HYPERV),
    _Question("vm_disks", "", "Msvm_StorageAllocationSettingData", "*", place=_HYPERV),
    _Question("vm_switches", "", "Msvm_VirtualEthernetSwitch", "*", place=_HYPERV),
    _Question("vm_inside", "", "Msvm_KvpExchangeComponent", "*", place=_HYPERV),
)
# Before Windows 8 and Server 2012, the cards are only here.
_OLD_CARDS = _Question(
    "cards",
    "",
    "Win32_NetworkAdapter",
    "InterfaceIndex,MACAddress,NetConnectionID,NetConnectionStatus,Speed",
    "PhysicalAdapter=TRUE",
)
_MEMORY_TYPES = {
    "20": "DDR",
    "21": "DDR2",
    "24": "DDR3",
    "26": "DDR4",
    "27": "LPDDR",
    "28": "LPDDR2",
    "29": "LPDDR3",
    "30": "LPDDR4",
    "34": "DDR5",
    "35": "LPDDR5",
}
_BUSES = {"3": "ATA", "7": "USB", "8": "RAID", "10": "SAS", "11": "SATA", "17": "NVME"}
_HEALTH = {"0": "Healthy", "1": "Warning", "2": "Unhealthy"}
_SERVER_CASES = {"17", "23", "25", "28", "29"}
# Networks that exist only inside the computer, for its containers and Linux systems.
_INSIDE = re.compile(r"vEthernet \((?:(?:Default Switch|nat)\)|WSL)|Loopback", re.IGNORECASE)


class Client:
    def __init__(self, settings: Mapping[str, Any], login: Mapping[str, str]) -> None:
        host, port = settings["host"], settings["port"]
        self.where = host if port == PLAIN else f"{host} port {port}"
        self._how = (
            *(host, port, login["username"], login["password"], settings.get("certificate")),
            settings.get("only_kerberos", False),
        )
        self._found: _Answers | None = None

    def __enter__(self) -> Client:
        return self

    def __exit__(self, *_: object) -> None:
        pass

    def fetch(self) -> _Answers:
        """Every answer. Asked only once, however often this is called."""
        if self._found is None:
            with Session(*self._how) as session:
                self._found = _ask_all(session)
        return self._found


@dataclass
class _Answers:
    where: str
    rows: dict[str, list[Row]]
    # By key, why something has no answer.
    refused: dict[str, str]
    failed: dict[str, str]
    # How it signed in.
    signed_in: str = ""


def _ask_all(session: Session) -> _Answers:
    found = _Answers(session.where, {}, {}, {}, session.signed_in)
    first, *others = _QUESTIONS
    try:
        found.rows[first.key] = session.query(first.words)
    except Unavailable as exc:
        why = str(exc)
        if isinstance(exc, NotAllowed):
            why = "the user has no rights to read it. The guide of WinRM says how to give them"
        raise CollectorError(f"{session.where} tells nothing over WinRM: {why}.") from exc
    role = _one(found.rows["computer"]).get("DomainRole", "0")
    for one in others:
        if one.server and role not in ("2", "3", "4", "5"):
            continue
        # A domain controller has no accounts but those of the whole domain.
        if one.key in ("accounts", "groups") and role in ("4", "5"):
            continue
        try:
            found.rows[one.key] = session.query(one.words, one.place, one.private)
        except NotAllowed as exc:
            found.refused[one.key] = str(exc)
        except Unavailable as exc:
            found.failed[one.key] = str(exc)
    if "cards" in found.failed:
        try:
            found.rows["cards"] = session.query(_OLD_CARDS.words)
            del found.failed["cards"]
        except Unavailable:
            pass
    for sid, group in winrm_setup.groups(found.rows.get("groups", [])).items():
        try:
            words = winrm_setup.members_of(group)
            found.rows[f"members {sid}"] = session.query(words, private=True)
        except NotAllowed as exc:
            found.refused["accounts"] = str(exc)
        except Unavailable as exc:
            found.failed["accounts"] = str(exc)
    _ask_guests(session, found)
    # What only some versions of Windows have is no failure where it is missing.
    for key in ("drives", "packages", "licence", "graphics", "roles", "tasks"):
        found.failed.pop(key, None)
    return found


def _ask_guests(session: Session, found: _Answers) -> None:
    for number, one in enumerate(_GUESTS):
        try:
            found.rows[one.key] = session.query(one.words, one.place)
        except NotAllowed as exc:
            # Whoever may not read it is told the same where there is no Hyper-V.
            names = {_words(row.get("Name")) for row in found.rows.get("roles", [])}
            if number or "Hyper-V" in names:
                found.refused[one.key] = str(exc)
            if not number:
                return
        except Unavailable as exc:
            if not number:
                return  # there is no Hyper-V
            found.failed[one.key] = str(exc)


def connect(settings: dict, login: dict[str, str]) -> Client:
    return Client(settings, login)


def check(client: Client) -> tuple[list[tuple[str, int | str | None, str]], None]:
    answers = client.fetch()
    computer = _Computer(answers)
    found: list[tuple[str, int | str | None, str]] = []
    for one in _QUESTIONS:
        rows = answers.rows.get(one.key)
        if not one.what:
            continue
        if one.key in answers.refused:
            found.append((one.what, None, _NOT_ALLOWED))
        elif one.key in answers.failed:
            found.append((one.what, None, answers.failed[one.key]))
        elif one.key == "drives":
            # Without the rights, Windows says that there are no disks.
            if not computer.virtual:
                found.append((one.what, len(rows or []) or None, "" if rows else _NOT_ALLOWED))
        elif one.key == "updates" and not rows and "packages" in answers.refused:
            found.append((one.what, None, _NOT_ALLOWED))
        elif rows is not None:
            count = len(computer.disks()) if one.key == "disks" else len(rows)
            found.append((one.what, count, ""))
    if "vms" in answers.refused:
        found.append(("Virtual machines", None, "needs the group Hyper-V Administrators"))
    elif "vms" in answers.rows:
        found.append(("Virtual machines", len(_guests(answers)), ""))
    found.append(("Sign-in", answers.signed_in, ""))
    return found, None


def _guests(answers: _Answers) -> list[Observed]:
    keys = [one.key for one in _GUESTS]
    return hyperv.machines(SELF, {key: answers.rows[key] for key in keys if key in answers.rows})


def read(client: Client) -> Listing:
    answers = client.fetch()
    computer = _Computer(answers)
    named = {one.key: one.what or one.kind for one in (*_QUESTIONS, *_GUESTS)}
    listing = Listing(scopes={""})
    listing.problems = [f"{named[key]}: {why}." for key, why in answers.failed.items()]
    listing.complete = not listing.problems
    listing.objects = [computer.observe(), *computer.networks(), *_guests(answers)]
    if "vms" in answers.refused:
        listing.unread.add("vm")
    return listing


# ---- what the answers mean ----


def _one(rows: list[Row] | None) -> dict[str, str]:
    first = rows[0] if rows else {}
    return {key: value for key, value in first.items() if isinstance(value, str)}


def _number(value: object) -> int:
    return int(value) if isinstance(value, str) and value.isdigit() else 0


def _words(value: object) -> str:
    return " ".join(real(value).split())


def _when(value: str) -> str:
    return value.replace("T", " ")[:16]


def _moment(value: str) -> dt.datetime | None:
    """With its time zone, or nothing."""
    try:
        # Windows can write more digits of a second than can be read.
        found = dt.datetime.fromisoformat(re.sub(r"\.\d+", "", value))
    except ValueError:
        return None
    return found if found.tzinfo else None


def _health(row: Row) -> str:
    return _HEALTH.get(str(row.get("HealthStatus")), "")


class _Computer:
    def __init__(self, answers: _Answers) -> None:
        self.answers, self.rows = answers, answers.rows
        self.about = _one(self.rows.get("computer"))
        self.maker, self.model = (
            _words(self.about.get("Manufacturer")),
            _words(self.about.get("Model")),
        )
        self.virtual = bool(HYPERVISORS.search(f"{self.maker} {self.model}"))
        self.cards = self._cards()

    def _all(self, key: str) -> list[Row]:
        return self.rows.get(key, [])

    # -- parts --

    def _processors(self) -> list[Part]:
        found = []
        for number, row in enumerate(self._all("cpu"), 1):
            threads = _number(row.get("NumberOfLogicalProcessors"))
            about = f"{threads} threads" if threads else ""
            # The keys and names of parts are those of SSH: it is the same chip in either way.
            found.append(
                Part(f"cpu:{number}", "cpu", str(number), _words(row.get("Name")), "", about)
            )
        return found

    def _modules(self) -> tuple[list[Part], int]:
        found: list[Part] = []
        total = 0
        for row in self._all("memory"):
            size = _number(row.get("Capacity"))
            place = _words(row.get("DeviceLocator")) or str(len(found) + 1)
            bank, serial = _words(row.get("BankLabel")), _words(row.get("SerialNumber"))
            # Two banks can have a slot of the same name.
            name = f"{place} ({bank})" if any(part.name == place for part in found) else place
            speed = _number(row.get("ConfiguredClockSpeed")) or _number(row.get("Speed"))
            kind = _MEMORY_TYPES.get(str(row.get("SMBIOSMemoryType")), "")
            about = [size_text(size), kind, f"{speed} MT/s" if speed else ""]
            model = f"{_words(row.get('Manufacturer'))} {_words(row.get('PartNumber'))}".strip()
            details = " ".join(filter(None, about))
            found.append(Part(f"memory:{name}:{serial}", "memory", name, model, serial, details))
            total += size
        return found, total

    def disks(self) -> list[tuple[Part, str]]:
        """Each with its health."""
        drives = {str(row.get("DeviceId")): row for row in self._all("drives")}
        found: dict[str, tuple[Part, str]] = {}
        for row in self._all("disks"):
            number, bus = str(row.get("Index")), str(row.get("InterfaceType"))
            if bus == "USB" or "removable" in str(row.get("MediaType")).lower():
                continue  # comes and goes
            drive = drives.pop(number, {})
            found_one = self._disk(row, drive, f"Disk {number}")
            found.setdefault(found_one[0].key, found_one)
        # Those in a storage pool are no disks of their own any more.
        for number, drive in drives.items():
            if drive.get("BusType") != "7" and _number(drive.get("Size")):
                found_one = self._disk({}, drive, f"Disk {number}")
                found.setdefault(found_one[0].key, found_one)
        return list(found.values())

    def _disk(self, row: Row, drive: Row, place: str) -> tuple[Part, str]:
        # For NVMe, the first of these is the number on the label.
        numbers = (
            drive.get("AdapterSerialNumber"),
            drive.get("SerialNumber"),
            row.get("SerialNumber"),
        )
        serial = next(filter(None, (_words(one).rstrip(".") for one in numbers)), "")
        model = re.sub(r"( SCSI)?( Disk)? Device$", "", _words(row.get("Model")))
        model = model or _words(drive.get("Model"))
        model = model or _words(drive.get("FriendlyName"))
        bus = _BUSES.get(str(drive.get("BusType")), "")
        fast = bus == "NVME" or "nvme" in model.lower()
        kind = {"3": "HDD", "4": "SSD"}.get(str(drive.get("MediaType")), "Disk")
        kind = "NVMe" if fast else kind
        size = _number(drive.get("Size")) or _number(row.get("Size"))
        name = kind if serial and not self.virtual else place
        details = " ".join(filter(None, [size_text(size), bus]))
        part = Part(f"disk:{serial or place}", "disk", name, model, serial, details)
        return part, _health(drive)

    def _graphics(self) -> list[Part]:
        found = []
        for row in self._all("graphics"):
            name = _words(row.get("Name"))
            # Others are made by software, such as that of a remote desktop.
            if name and str(row.get("PNPDeviceID")).startswith("PCI\\"):
                number = len(found) + 1
                found.append(Part(f"gpu:{number}:{name}", "other", f"Graphics {number}", name))
        return found

    # -- network --

    def _cards(self) -> list[tuple[str, str, str, int]]:
        """Network cards that exist as such: (name, MAC address, state, speed in Mb/s)."""
        found = []
        for row in self._all("cards"):
            if "NetConnectionID" in row or "NetConnectionStatus" in row:
                name, address = _words(row.get("NetConnectionID")), str(row.get("MACAddress", ""))
                state = "Up" if row.get("NetConnectionStatus") == "2" else "Down"
            else:
                if row.get("HardwareInterface") != "true" or row.get("Virtual") == "true":
                    continue
                name = _words(row.get("Name")) or _words(row.get("InterfaceDescription"))
                address = str(row.get("PermanentAddress") or row.get("NetworkAddresses") or "")
                state = "Up" if row.get("InterfaceOperationalStatus") == "1" else "Down"
            speed = _number(row.get("Speed")) // 1_000_000 if state == "Up" else 0
            # Bluetooth is a network card to Windows, but goes nowhere.
            if name and mac(address) and "bluetooth" not in name.lower():
                found.append((name, mac(address), state, speed))
        return found

    def _ports(self) -> list[Port]:
        names = {}
        for row in self._all("cards"):
            name = _words(row.get("Name")) if "InterfaceAdminStatus" in row else ""
            names[row.get("InterfaceIndex")] = name or _words(row.get("NetConnectionID"))
        tags = {row.get("InterfaceIndex"): _number(row.get("VlanID")) for row in self._all("cards")}
        found = []
        for row in self._all("addresses"):
            index = row.get("InterfaceIndex")
            name = names.get(index) or _words(row.get("Description"))
            if not name or _INSIDE.match(name):
                continue
            port = Port(name, vlan=tags.get(index, 0))
            pairs = zip(values(row.get("IPAddress")), values(row.get("IPSubnet")), strict=False)
            port.addresses = [f"{address}/{mask}" for address, mask in pairs]
            found.append(port)
        return found

    def networks(self) -> list[Observed]:
        return networks(SELF, self._ports(), {})

    def _addresses(self) -> tuple[list[str], list[str]]:
        v4: list[str] = []
        v6: list[str] = []
        for port in self._ports():
            for raw in port.addresses:
                try:
                    one = ipaddress.ip_interface(raw).ip
                except ValueError:
                    continue
                into = v4 if one.version == 4 else v6
                if not (one.is_loopback or one.is_link_local) and str(one) not in into:
                    into.append(str(one))
        return v4, v6

    # -- all of it --

    def _device_type(self) -> str:
        cases = set(values((self._all("case") or [{}])[0].get("ChassisTypes")))
        server = self.about.get("DomainRole", "0") in ("2", "3", "4", "5")
        made = self.about.get("PCSystemType") in ("4", "5", "7")
        return "Server" if server or made or cases & _SERVER_CASES else "Computer"

    def observe(self) -> Observed:
        about, bios = self.about, _one(self.rows.get("bios"))
        system = _one(self.rows.get("system"))
        name = about.get("DNSHostName") or about.get("Name") or self.answers.where
        joined = about.get("PartOfDomain") == "true"
        if joined and about.get("Domain"):
            name = f"{name}.{about['Domain']}".lower()
        found = Observed(SELF, "vm" if self.virtual else "device", name)
        v4, v6 = self._addresses()
        found.fields = {
            "name": name,
            "os": re.sub(r"^Microsoft\W* ", "", _words(system.get("Caption"))),
            "ip_address": ", ".join(v4 or v6),
            "mac_address": ", ".join(dict.fromkeys(card for _, card, _, _ in self.cards)),
        }
        if not v4:
            found.fill_fields.add("ip_address")
        modules, fitted = ([], 0) if self.virtual else self._modules()
        if memory := fitted or _number(about.get("TotalPhysicalMemory")):
            found.fields["memory"] = size_text(memory)
            found.sizes["memory"] = memory
            if fitted:
                found.exact_sizes.add("memory")
        board = _one(self.rows.get("board"))
        board_maker, board_model = _words(board.get("Manufacturer")), _words(board.get("Product"))
        serial = _words(bios.get("SerialNumber"))
        if self.virtual:
            found.fields["cpus"] = about.get("NumberOfLogicalProcessors", "")
        else:
            maker = self.maker or board_maker
            number = serial or ("" if self.model else _words(board.get("SerialNumber")))
            found.fields |= {
                "device_type": self._device_type(),
                "manufacturer": maker,
                "model": self.model or board_model,
                "serial_number": number,
                "asset_tag": _words(_one(self.rows.get("case")).get("SMBIOSAssetTag")),
                "firmware": _words(bios.get("SMBIOSBIOSVersion")),
            }
            found.identifiers.add(("serial", serial_key(maker, serial)))
        kind = "uuid" if self.virtual else "smbios"
        raw = _one(self.rows.get("product")).get("UUID", "")
        found.identifiers |= {(kind, one) for one in id_orders(raw)}
        found.identifiers |= {
            ("mac", card) for _, card, _, _ in self.cards if tells_apart(card, found.kind)
        }
        found.identifiers = {pair for pair in found.identifiers if pair[1]}
        disks = self.disks()
        found.parts = [*modules, *(part for part, _ in disks)]
        if not self.virtual:
            found.parts += [*self._processors(), *self._graphics()]
            if board_model:
                words = f"{board_maker} {board_model}".strip()
                number = _words(board.get("SerialNumber"))
                found.parts.append(Part("board", "other", "Mainboard", words, number))
        found.parts += [Part(f"port:{n}", "port", n, details=card) for n, card, _, _ in self.cards]
        self._set_up(found)
        self._keep(found)
        self._describe(found, v4 + v6, disks, system, joined)
        return found

    def _set_up(self, found: Observed) -> None:
        """How it is set up. What could not be read stays as it was."""
        rows, missing = self.rows, {**self.answers.refused, **self.answers.failed}
        parts: dict[str, list[Part]] = {}
        groups = winrm_setup.groups(rows.get("groups", []))
        if "accounts" in rows and "accounts" not in missing and winrm_setup.ADMINS in groups:
            members = {
                sid: {winrm_setup.member(row) for row in rows[f"members {sid}"]} for sid in groups
            }
            names = {sid: name for sid, (_, name) in groups.items()}
            parts["account"] = winrm_setup.accounts(rows["accounts"], members, names)
        if rows.get("services"):
            parts["service"] = winrm_setup.services(rows["services"])
        if rows.get("tasks"):
            parts["job"] = list(winrm_setup.tasks(rows["tasks"]))
        found.listed_parts |= parts.keys()
        found.keep_parts |= {"account", "service", "job"} - parts.keys()
        found.parts += [part for some in parts.values() for part in some]

    def _keep(self, found: Observed) -> None:
        """What was not told this time stays as it was."""
        missing = {**self.answers.refused, **self.answers.failed}
        for key, kind in (
            ("memory", "memory"),
            ("disks", "disk"),
            ("cpu", "cpu"),
            ("cards", "port"),
        ):
            if key in missing:
                found.keep_parts.add(kind)
        if "bios" in missing:
            found.keep_fields |= {"serial_number", "firmware"}
        if "board" in missing:
            found.keep_parts.add("other")
        if "system" in missing:
            found.keep_fields.add("os")
        if "cards" in missing:
            found.keep_fields.add("mac_address")
        if "addresses" in missing:
            found.keep_fields.add("ip_address")

    def _describe(self, found, addresses, disks, system: dict[str, str], joined: bool) -> None:
        about = self.about
        found.started = _moment(system.get("LastBootUpTime", ""))
        if version := system.get("Version"):
            found.noted["Version"] = version
        # Without the rights for it, the updates are an empty list.
        for title, key in (("Packages", "packages"), ("Updates", "updates")):
            if not self.rows.get(key):
                found.keep_tables.add(title)
        licence = _one(self.rows.get("licence")).get("LicenseStatus")
        found.facts = [
            ("Version", system.get("Version", "")),
            ("Domain" if joined else "Workgroup", about.get("Domain", "")),
            ("All addresses", ", ".join(addresses)),
            ("System installed", _when(system.get("InstallDate", ""))[:10]),
            ("Last started", _when(system.get("LastBootUpTime", ""))),
            (
                "Windows licence",
                ("Activated" if licence == "1" else "Not activated") if licence else "",
            ),
        ]
        ports = [
            (name, state, f"{speed / 1000:g} Gb/s" if speed else "", card)
            for name, card, state, speed in self.cards
        ]
        volumes = [
            (
                _words(row.get("DeviceID")),
                _words(row.get("VolumeName")),
                _words(row.get("FileSystem")),
                size_text(_number(row.get("Size"))),
                size_text(_number(row.get("FreeSpace"))),
            )
            for row in self._all("volumes")
        ]
        now = [(p.name, p.model, p.serial_number, p.details, health) for p, health in disks]
        tables = [
            Table("Port status", ("Port", "State", "Speed", "MAC address"), ports),
            Table("Disks now", ("Disk", "Model", "Serial number", "Size", "Health"), now),
            Table("Volumes", ("Drive", "Name", "File system", "Size", "Free"), volumes),
            self._table("Roles and features", "roles", ("Name",), ("Name",)),
            self._table(
                "Packages", "packages", ("Name", "Version", "Maker"), ("Name", "Version", "Vendor")
            ),
            self._table(
                "Updates",
                "updates",
                ("Number", "Kind", "Installed"),
                ("HotFixID", "Description", "InstalledOn"),
            ),
            self._table(
                "Services that start by themselves",
                "services",
                ("Service", "Runs as", "State"),
                ("DisplayName", "StartName", "State"),
                lambda row: row.get("StartMode") == "Auto",
            ),
            self._table(
                "Shared folders",
                "shares",
                ("Name", "Folder", "Description"),
                ("Name", "Path", "Description"),
            ),
        ]
        found.tables = [table for table in tables if table.rows]

    def _table(
        self,
        title: str,
        key: str,
        columns: tuple[str, ...],
        names: tuple[str, ...],
        wanted: Callable[[Row], bool] = bool,
    ) -> Table:
        listed = filter(wanted, self._all(key))
        rows = {tuple(_words(row.get(name)) for name in names) for row in listed}
        return Table(title, columns, sorted((row for row in rows if row[0]), key=_by_name))


def _by_name(row: tuple[str, ...]) -> tuple[str, ...]:
    return tuple(cell.casefold() for cell in row)
