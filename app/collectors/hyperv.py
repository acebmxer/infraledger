"""The virtual machines of Hyper-V, from what Windows tells about them over WinRM (winrm.py)."""

from __future__ import annotations

import datetime as dt
import ipaddress
import re
from collections import defaultdict
from collections.abc import Mapping
from xml.etree import ElementTree

from app.collectors.base import Observed, Part
from app.collectors.values import id_orders, mac, size_text, tells_apart
from app.collectors.winrm_client import Row, values
from app.collectors.xml import every, value

_STATES = {"2": "Running", "3": "Off", "6": "Saved", "9": "Paused"}
_STATES |= {"32768": "Paused", "32769": "Saved"}
_STARTS = {"2": "No", "3": "If it ran before", "4": "Yes"}


def _text(value: object) -> str:
    return " ".join(value.split()) if isinstance(value, str) else ""


def _owner(row: Row) -> str:
    """The ID of the virtual machine that a setting belongs to. Others are only examples."""
    found = re.match(r"Microsoft:([0-9A-Fa-f-]{36})(\\|$)", _text(row.get("InstanceID")))
    return found[1].upper() if found else ""


def _machine_of(row: Row) -> str:
    """The same for the settings as a whole, which a checkpoint has too, under an ID of its own."""
    return _text(row.get("VirtualSystemIdentifier")) or _owner(row)


# What someone made, also in the way that Windows calls a production checkpoint. The other kinds
# are made by a backup, by replication, and while a virtual machine is brought in.
_BY_HAND = "Microsoft:Hyper-V:Snapshot:Realized"
_ITSELF = "Microsoft:Hyper-V:System:Realized"


def _checkpoints(rows: list[Row]) -> tuple[list[Part], int]:
    """Those that someone made, and how many others there are. Windows makes some by itself when
    a virtual machine starts."""
    found, others = [], 0
    for row in rows:
        kind = _text(row.get("VirtualSystemType"))
        if ":Snapshot:" not in kind:
            continue
        if kind != _BY_HAND or row.get("IsAutomaticSnapshot") == "true":
            others += 1
            continue
        name, words = _text(row.get("ElementName")), " ".join(map(_text, values(row.get("Notes"))))
        key = f"snapshot:{_owner(row).lower() or name}"
        made = _moment(row.get("CreationTime"))
        found.append(Part(key, "snapshot", name, made, details=words.strip()))
    return found, others


def _moment(value: object) -> str:
    try:
        moment = dt.datetime.fromisoformat(_text(value))
    except ValueError:
        return ""
    moment = moment if moment.tzinfo else moment.replace(tzinfo=dt.UTC)
    return moment.astimezone(dt.UTC).strftime("%Y-%m-%d %H:%M UTC")


def _place(row: Row) -> str:
    """Of a card and of what it is connected with: the part of the ID that both have."""
    pieces = _text(row.get("InstanceID")).upper().split("\\")
    return pieces[1] if len(pieces) > 1 else ""


def machines(host: str, answers: Mapping[str, list[Row]]) -> list[Observed]:
    """``host``: the external ID of the computer that they run on."""
    of: dict[str, dict[str, list[Row]]] = defaultdict(lambda: defaultdict(list))
    for key, rows in answers.items():
        for row in rows:
            if key == "vm_inside":
                owner = _text(row.get("SystemName"))
            else:
                owner = _machine_of(row) if key == "vm_settings" else _owner(row)
            of[key][owner.upper()].append(row)
    switches = {
        _text(row.get("Name")).upper(): _text(row.get("ElementName"))
        for row in answers.get("vm_switches", [])
    }
    found = []
    for row in answers.get("vms", []):
        ident = _text(row.get("Name")).upper()
        # The first one is the computer itself.
        if re.fullmatch(r"[0-9A-F-]{36}", ident):
            rows = {key: of[key][ident] for key in answers}
            found.append(_machine(host, ident, row, rows, switches))
    return found


def _machine(
    host: str, ident: str, row: Row, rows: Mapping[str, list[Row]], switches: Mapping[str, str]
) -> Observed:
    def one(key: str) -> Row:
        return next(iter(rows.get(key, [])), {})

    settings = rows.get("vm_settings", [])
    # Its checkpoints have settings too.
    setting = next((o for o in settings if o.get("VirtualSystemType") == _ITSELF), {})
    checkpoints, others = _checkpoints(settings)
    name = _text(row.get("ElementName")) or ident
    found = Observed(f"vm:{ident.lower()}", "vm", name)
    found.links.add(("runs_on", host))
    system, v4, v6 = _inside(one("vm_inside"))
    memory = _text(one("vm_memory").get("VirtualQuantity"))
    disks = _disks(rows.get("vm_disks", []))
    cards = [*rows.get("vm_cards", []), *rows.get("vm_old_cards", [])]
    cables = {_place(cable): cable for cable in rows.get("vm_cables", [])}
    vlans = {_place(vlan): vlan for vlan in rows.get("vm_vlans", [])}
    macs = []
    for number, card in enumerate(cards, 1):
        # Until it first starts, it has none.
        address = mac(_text(card.get("Address")))
        macs.append(address)
        resource = next(iter(values(cables.get(_place(card), {}).get("HostResource"))), "")
        switch = re.search(r'Name="([0-9A-Fa-f-]{36})"', resource)
        where = switches.get(switch[1].upper(), "") if switch else ""
        vlan = vlans.get(_place(card), {})
        tag = _text(vlan.get("AccessVlanId")) if vlan.get("OperationMode") == "1" else ""
        about = f"on {where}" + (f", VLAN {tag}" if tag not in ("", "0") else "") if where else ""
        called = _text(card.get("ElementName")) or "Network Adapter"
        called += f" {number}" if len(cards) > 1 else ""
        details = " ".join(filter(None, [address, about]))
        found.parts.append(Part(f"port:{_place(card)}", "port", called, details=details))
    found.parts += disks + checkpoints
    if "vm_settings" in rows:
        found.listed_parts.add("snapshot")
    if state := _STATES.get(_text(row.get("EnabledState"))):
        found.noted["Power"] = state
    uuid = _text(setting.get("BIOSGUID")).strip("{}").lower()
    found.fields = {
        "name": name,
        "os": system,
        "cpus": _text(one("vm_cpus").get("VirtualQuantity")),
        "memory": size_text(int(memory) * 1024**2) if memory.isdigit() else "",
        "ip_address": ", ".join(v4 or v6),
        "mac_address": ", ".join(filter(None, macs)),
        "uuid": uuid,
        "description": " ".join(filter(None, map(_text, values(setting.get("Notes"))))),
    }
    # Only a system that runs tells these.
    found.keep_fields = {key for key in ("os", "ip_address") if not found.fields[key]}
    if not v4:
        found.fill_fields.add("ip_address")
    for key, fields, kind in (
        ("vm_settings", {"uuid", "description"}, "snapshot"),
        ("vm_cpus", {"cpus"}, ""),
        ("vm_memory", {"memory"}, ""),
        ("vm_cards", {"mac_address"}, "port"),
        ("vm_disks", set(), "disk"),
    ):
        if key not in rows:
            found.keep_fields |= fields
            found.keep_parts |= {kind} - {""}
    found.identifiers = {("uuid", order) for order in id_orders(uuid)}
    found.identifiers |= {("mac", one) for one in macs if tells_apart(one, "vm")}
    try:
        found.installed = dt.date.fromisoformat(_text(row.get("InstallDate"))[:10])
    except ValueError:
        pass
    second = _text(setting.get("VirtualSystemSubType")).endswith(":2")
    secure = second and setting.get("SecureBootEnabled") == "true"
    found.facts = [
        ("Power", _STATES.get(_text(row.get("EnabledState")), "")),
        ("All addresses", ", ".join(v4 + v6)),
        ("Generation", ("2" if second else "1") if setting else ""),
        (
            "Boot",
            ("UEFI, secure boot" if secure else "UEFI" if second else "BIOS") if setting else "",
        ),
        ("Memory changes with use", _yes(one("vm_memory").get("DynamicMemoryEnabled"))),
        ("Starts with the host", _STARTS.get(_text(setting.get("AutomaticStartupAction")), "")),
        ("Checkpoints that nobody made by hand", str(others or "")),
    ]
    return found


def _yes(value: object) -> str:
    return {"true": "Yes", "false": "No"}.get(str(value), "")


def _disks(rows: list[Row]) -> list[Part]:
    found = []
    for row in rows:
        path = next(iter(values(row.get("HostResource"))), "")
        if _text(row.get("ResourceSubType")).endswith("Virtual Hard Disk") and path:
            # A checkpoint puts its own file in front of the disk.
            number = len(found) + 1
            found.append(Part(f"disk:{number}", "disk", f"Disk {number}", path))
    return found


def _inside(row: Row) -> tuple[str, list[str], list[str]]:
    """The system in it with its IPv4 and IPv6 addresses, when it tells them."""
    told = {}
    for raw in values(row.get("GuestIntrinsicExchangeItems")):
        try:
            item = ElementTree.fromstring(raw)
        except ElementTree.ParseError:
            continue
        named = {one.get("NAME"): value(one, "VALUE") for one in every(item, "PROPERTY")}
        told[named.get("Name")] = named.get("Data") or ""
    found: dict[int, list[str]] = {4: [], 6: []}
    for key in ("NetworkAddressIPv4", "NetworkAddressIPv6"):
        for raw in told.get(key, "").split(";"):
            try:
                one = ipaddress.ip_address(raw.strip().split("%")[0])
            except ValueError:
                continue
            if not (one.is_loopback or one.is_link_local) and str(one) not in found[one.version]:
                found[one.version].append(str(one))
    system = " ".join(told.get("OSName", "").split())
    return system.removeprefix("Microsoft "), found[4], found[6]
