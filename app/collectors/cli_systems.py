"""The systems of network devices: the commands that show what a device is, and what their
answers mean.

Another system is another entry in ``SYSTEMS``. Every command in it only shows something.
"""

from __future__ import annotations

import ipaddress
import re
from collections.abc import Callable
from dataclasses import dataclass

from app.collectors.base import Neighbour, Part
from app.collectors.cli import Answers
from app.collectors.equipment import Card, Told, neighbour
from app.collectors.values import mac, real, serial_key


@dataclass(frozen=True)
class System:
    name: str
    # Finds it in the answer to one of the QUESTIONS.
    sign: str
    commands: tuple[str, ...]
    read: Callable[[Answers], Told]
    # How its SSH server names itself, for one that takes commands without a command line.
    server: str = ""

    def known(self, answer: str) -> bool:
        return bool(self.sign and re.search(self.sign, answer, re.MULTILINE))


def _find(pattern: str, text: str, flags: int = re.MULTILINE) -> str:
    found = re.search(pattern, text, flags)
    return next((one for one in found.groups() if one), "").strip() if found else ""


def _blocks(pattern: str, text: str) -> list[str]:
    """The text cut before every line that ``pattern`` fits."""
    return [one for one in re.split(rf"^(?={pattern})", text, flags=re.MULTILINE) if one.strip()]


def masked(address: str, mask: str = "") -> str:
    """192.0.2.1 and 255.255.255.0, or 192.0.2.1/24, as the latter. Empty for neither."""
    try:
        found = ipaddress.ip_interface(f"{address}/{mask}" if mask else address)
    except ValueError:
        return ""
    return "" if found.ip.is_unspecified else str(found)


# ---- what the systems of Cisco and those like them share ----

SOFT = re.compile(
    r"(vlan|loopback|lo\d|port-channel|po\d|bundle|tunnel|tu\d|null|nve|bdi|bvi|vxlan|cpu|async"
    r"|virtual|vif|nvi|embedded|app|ucse|control|lspan|inband|recirc|sup-eth|management_).*"
    r"|.*\.\d+",
    re.IGNORECASE,
)
_UNITS = {"k": 0.001, "m": 1, "g": 1000}
# The short names of ports that neighbour tables use, for those who write the long one.
_LONG = (
    (r"^Fou(?=\d)", "FourHundredGigE"), (r"^Hu(?=\d)", "HundredGigE"),
    (r"^Fo(?=\d)", "FortyGigabitEthernet"), (r"^Twe(?=\d)", "TwentyFiveGigE"),
    (r"^Tw(?=\d)", "TwoGigabitEthernet"), (r"^Te(?=\d)", "TenGigabitEthernet"),
    (r"^Gi(?=\d)", "GigabitEthernet"), (r"^Fa(?=\d)", "FastEthernet"),
    (r"^(Eth|Et)(?=\d)", "Ethernet"), (r"^Po(?=\d)", "Port-channel"), (r"^Ma(?=\d)", "Management"),
)  # fmt: skip


def _long(port: str, known: set[str]) -> str:
    """The name that the device's own list of ports has for it."""
    if port in known:
        return port
    for short, long in _LONG:
        written = re.sub(short, long, port)
        if written != port:
            same = next((one for one in known if one.lower() == written.lower()), "")
            return same or written
    return port


def _cisco_ports(text: str) -> list[Card]:
    found = []
    states = "up|down|administratively|admin|deleted"
    start = rf"(?:Interface )?[A-Za-z]\S*(?: \"[^\"]*\")?,? is (?:{states})"
    for block in _blocks(start, text):
        head = re.match(
            r"(?:Interface )?(\S+)(?: \"([^\"]*)\")?,? is ([^\n,(]+)(?:, line protocol is (\w+))?",
            block,
        )
        if not head:
            continue
        name, state = head[1].rstrip(","), (head[4] or head[3]).strip().lower()
        card = Card(name, up=state.startswith("up"), soft=bool(SOFT.fullmatch(name)))
        card.mac = mac(
            _find(r"\(bia ([0-9a-fA-F.:]+)\)", block)
            or _find(
                r"(?:MAC address|address:?|address is) ([0-9a-fA-F]{4}\.[0-9a-fA-F.]{9})", block
            )
        )
        card.words = _find(r"^[ \t]+Description: *(.*)$", block).strip('"') or (head[2] or "")
        speed = re.search(r"(?<!\d)(\d+(?:\.\d+)?) ?([MG])b(?:/s|ps)\b", block)
        width = re.search(r"\bBW (\d+) ?([KMk])", block)
        if speed or width:
            number, unit = (speed or width).groups()
            card.speed = int(float(number) * _UNITS[unit.lower()])
        for address in re.findall(r"Internet [Aa]ddress is ([\d.]+/\d+)", block):
            card.addresses.append(address)
        told = re.search(r"IP address ([\d.]+), subnet mask ([\d.]+)", block)
        if told and masked(*told.groups()):
            card.addresses.append(masked(*told.groups()))
        tag = re.search(r"(?:Vlan ID\s+|VLAN identifier |802\.1Q[^\n]{0,80}?ID )(\d+)", block)
        if "." in name and tag:
            card.vlan, card.parent = int(tag[1]), name.rpartition(".")[0]
        found.append(card)
    return found


def _cisco_inventory(text: str) -> tuple[str, str, list[Part]]:
    """The model and serial number of the device itself, and its parts."""
    rows = re.findall(
        r'NAME: "([^"]*)",\s*DESCR: "([^"]*)"[ \t]*\n'
        r"\s*PID:([^,\n]*),\s*VID:[^,\n]*,\s*SN: *(\S*)",
        text,
        re.IGNORECASE,
    )
    model, serial, parts = "", "", []
    for number, (name, descr, pid, sn) in enumerate(rows):
        pid, sn = real(pid.strip()), real(sn)
        chassis = re.search(r"chassis|^rack \d|^switch system$|^switch \d+$", name, re.IGNORECASE)
        if not model and (chassis or number == 0):
            model, serial = pid, sn
            continue
        if not (pid or sn) or sn == serial:
            continue
        words = f"{name} {descr}".lower()
        kind = "other"
        if re.search(r"power|psu|\bps\d", words):
            kind = "psu"
        elif re.search(r"transceiver|sfp|xcvr|base-?\w|optic|\bcu\d", words):
            kind = "transceiver"
        parts.append(
            Part(f"part:{name}:{sn}", kind, name, model=pid, serial_number=sn, details=descr)
        )
    return model, serial, parts


def _cisco_vlans(text: str) -> dict[int, str]:
    rows = re.findall(
        r"^(\d{1,4}) +(\S+(?: +\S+)*?) +(?:active|act/\w+|sus\w*|\S*shut\S*)\b", text, re.M
    )
    # 1002 to 1005 are for networks of the past; every switch lists them.
    return {int(tag): name for tag, name in rows if not 1002 <= int(tag) <= 1005}


def _cisco_seen(text: str, known: set[str]) -> list[tuple[str, str, str]]:
    found = []
    for line in text.splitlines():
        told = re.search(r"\b([0-9a-f]{4}\.[0-9a-f]{4}\.[0-9a-f]{4})\b", line, re.IGNORECASE)
        if not told or not mac(told[1]) or "static" in line.lower():
            continue
        tag = re.search(r"\b(\d{1,4})\b", line[: told.start()])
        port = next(
            (
                one
                for one in reversed(line[told.end() :].split())
                if re.match(r"[A-Z][a-z]\S*\d", one)
            ),
            "",
        )
        if port:
            found.append((tag[1] if tag else "", mac(told[1]), _long(port, known)))
    return sorted(set(found), key=lambda row: (row[2], row[0], row[1]))


def _cisco_arp(text: str, known: set[str]) -> list[tuple[str, str, str]]:
    found = []
    for line in text.splitlines():
        told = re.search(
            r"\b(\d+\.\d+\.\d+\.\d+)\s.{0,80}?\b([0-9a-f]{4}\.[0-9a-f]{4}\.[0-9a-f]{4})\b(.*)",
            line,
            re.I,
        )
        if told and mac(told[2]):
            words = told[3].replace("ARPA", "").replace("*", "").split()
            port = next((one for one in words if re.search(r"\d", one)), "")
            found.append((told[1], mac(told[2]), _long(port.rstrip(","), known)))
    return found


def each_once(*groups: list[Neighbour | None]) -> list[Neighbour]:
    """Each neighbour on a port once: what a second protocol adds goes with the first."""
    found: dict[tuple[str, str], Neighbour] = {}
    for one in (one for group in groups for one in group if one):
        key = (one.port, one.name.split(".")[0].lower())
        first = found.get(key)
        found[key] = (
            Neighbour(
                one.port,
                first.name,
                first.remote_port or one.remote_port,
                first.identifiers | one.identifiers,
                first.address or one.address,
            )
            if first
            else one
        )
    return sorted(found.values(), key=lambda one: (one.port, one.name))


_NOT_TOLD = re.compile(r"(- )?(not advertised|null|n/a|unknown)", re.IGNORECASE)


def _said(pattern: str, block: str) -> str:
    found = _find(pattern, block).strip('"')
    return "" if _NOT_TOLD.fullmatch(found) else found


def _managed(block: str) -> str:
    """The IPv4 address that a neighbour names for managing it, on that line or soon after."""
    return _find(
        r"management[ -]?address(?:[^\n]{0,200}\n){0,3}?[^\n]{0,200}?\b(\d+\.\d+\.\d+\.\d+)\b",
        block,
        re.IGNORECASE,
    )


def _cisco_lldp(text: str, known: set[str]) -> list[Neighbour | None]:
    found = []
    for block in _blocks(r"Chassis id:", _merge(text)):
        port = _find(r"^Local (?:Intf|Interface|Port id): *(\S+)", block)
        remote = _said(r"^Port id: *(.+)$", block)
        if mac(remote):
            remote = _said(r"^Port Description: *(.+)$", block) or remote
        name = _said(r"^System Name: *(.+)$", block)
        chassis = _find(r"^Chassis id: *(\S+)", block)
        found.append(neighbour(_long(port, known), name, remote, chassis, address=_managed(block)))
    return found


def _merge(text: str) -> str:
    """IOS writes the port before the chassis, NX-OS after it: after it for both."""
    lines, waiting = [], ""
    for line in text.splitlines():
        if re.match(r"Local Intf(erface)?:", line):
            waiting = line
            continue
        lines.append(line)
        if waiting and line.startswith("Chassis id:"):
            lines.append(waiting)
            waiting = ""
    return "\n".join(lines)


def _cisco_cdp(text: str, known: set[str]) -> list[Neighbour | None]:
    found = []
    for block in _blocks(r"Device ID:", text):
        shown = _find(r"^Device ID: *(\S+)", block)
        told = re.fullmatch(r"(.+?)\((\w+)\)", shown)
        name = _find(r"^[ \t]*(?:System Name|SysName) *: *(\S+)", block) or (
            told[1] if told else shown
        )
        ports = re.search(
            r"^Interface: *([^,\s]+),?\s*Port ID \(outgoing port\): *(.+)$", block, re.M
        )
        if ports:
            serial = serial_key("cisco", told[2]) if told else ""
            address = _find(r"^[ \t]*(?:IP|IPv4) address: *([\d.]+)", block, re.I | re.M)
            port, remote = _long(ports[1], known), ports[2].strip()
            found.append(neighbour(port, name, remote, shown, serial=serial, address=address))
    return found


def _cisco(answers: Answers, os: str, ports: str, vlans: str, seen: str, arp: str) -> Told:
    told = Told(maker="Cisco", os=os)
    told.cards = _cisco_ports(answers[ports])
    known = {card.name for card in told.cards}
    told.model, told.serial, told.parts = _cisco_inventory(answers["show inventory"])
    told.vlans = _cisco_vlans(answers[vlans])
    told.seen = _cisco_seen(answers[seen], known)
    told.arp = _cisco_arp(answers[arp], known)
    told.neighbours = each_once(
        _cisco_lldp(answers["show lldp neighbors detail"], known),
        _cisco_cdp(answers["show cdp neighbors detail"], known),
    )
    return told


def _ios(answers: Answers) -> Told:
    about = answers["show version"]
    version = _find(r"Version ([^\s,]+)", about)
    xe = re.search(r"IOS[-_ ]?XE|LINUX_IOSD|CAT[39]K", about)
    told = _cisco(
        answers,
        f"{'IOS XE' if xe else 'IOS'} {version}".strip(),
        "show interfaces",
        "show vlan brief",
        "show mac address-table",
        "show ip arp",
    )
    told.name = _find(r"^(\S+) uptime is ", about)
    told.firmware = version
    told.model = told.model or _find(r"^[Cc]isco (\S+) \(.*(?:processor|memory)", about)
    told.serial = told.serial or _find(r"^Processor board ID (\S+)", about)
    told.base = mac(_find(r"^Base [Ee]thernet MAC [Aa]ddress\s*: *(\S+)", about))
    for address, who in re.findall(
        r"^([\d.]+) +([0-9a-f.]+)\s", answers["show ip dhcp binding"], re.MULTILINE
    ):
        # An Ethernet card that names itself puts 01 in front.
        digits = who.replace(".", "")
        told.lease(address, digits[2:] if len(digits) == 14 and digits[:2] == "01" else digits, "")
    return told


def _nxos(answers: Answers) -> Told:
    about = answers["show version"]
    version = _find(r"^[ \t]+(?:NXOS|system): +version (\S+)", about)
    told = _cisco(
        answers,
        f"NX-OS {version}".strip(),
        "show interface",
        "show vlan brief",
        "show mac address-table",
        "show ip arp vrf all",
    )
    told.name, told.firmware = _find(r"^[ \t]+Device name: *(\S+)", about), version
    told.model = told.model or _find(r"^[ \t]+cisco (?:Nexus\d* )?((?!Chassis)\S+)", about)
    told.serial = told.serial or _find(r"Processor Board ID (\S+)", about)
    return told


def _iosxr(answers: Answers) -> Told:
    about = answers["show version"]
    version = _find(r"Version[ :]+(\d[^\s\[,]*)", about)
    told = _cisco(answers, f"IOS XR {version}".strip(), "show interfaces", "", "", "show arp")
    told.name, told.firmware = answers.prompt.rpartition(":")[2], version
    told.device_type = "Router"
    return told


def _asa(answers: Answers) -> Told:
    about = answers["show version"]
    version = _find(r"Software Version (\S+)", about)
    told = _cisco(answers, f"ASA {version}".strip(), "show interface", "", "", "show arp")
    told.name, told.firmware = _find(r"^(\S+) up \d", about), version
    told.model = told.model or _find(r"^Hardware: +([^\s,]+)", about)
    told.serial = told.serial or _find(r"^Serial Number: *(\S+)", about)
    told.device_type = "Firewall"
    return told


# ---- Arista ----


def _eos(answers: Answers) -> Told:
    about, listed = answers["show version"], answers["show inventory"]
    version = _find(r"^Software image version: *(\S+)", about)
    told = Told(maker="Arista", os=f"EOS {version}".strip(), firmware=version)
    told.name = _find(r"^FQDN: *(\S+)", answers["show hostname"]) or _find(
        r"^Hostname: *(\S+)", answers["show hostname"]
    )
    told.model = _find(r"^Arista (\S+)", about)
    told.serial = _find(r"^Serial number: *(\S+)", about)
    told.base = mac(_find(r"^System MAC address: *(\S+)", about))
    told.device_type = "Switch"
    told.cards = _cisco_ports(answers["show interfaces"])
    known = {card.name for card in told.cards}
    supplies = listed.partition("power supply slot")[2].partition("System has")[0]
    for slot, model, serial in re.findall(
        r"^[ \t]+(\d+)[ \t]+(\S+)[ \t]+(\S+)[ \t]*$", supplies, re.M
    ):
        if real(serial):
            told.parts.append(
                Part(f"psu:{slot}:{serial}", "psu", f"Power supply {slot}", model, real(serial))
            )
    plugged = listed.partition("transceiver slot")[2]
    for port, maker, model, serial in re.findall(
        r"^[ \t]+(\d+(?:/\d+)?)[ \t]+(\S+(?: \S+)*)[ \t]{2,}(\S+)[ \t]+(\S+)[ \t]+\S+[ \t]*$",
        plugged,
        re.M,
    ):
        if real(serial) and serial.lower() != "present":
            told.parts.append(
                Part(
                    f"xcvr:{port}:{serial}", "transceiver", f"in port {port}", model, serial, maker
                )
            )
    told.vlans = _cisco_vlans(answers["show vlan"])
    told.seen = _cisco_seen(answers["show mac address-table"], known)
    told.arp = _cisco_arp(answers["show ip arp"], known)
    lines = []
    for block in _blocks(r"Interface \S+ detected", answers["show lldp neighbors detail"]):
        port = _find(r"^Interface (\S+) detected", block)
        for one in _blocks(r"[ \t]+Neighbor \S+/", block):
            remote = _said(r"^[ \t]+Port ID +: *(.+)$", one)
            name = _said(r"^[ \t]+- System Name: *(.+)$", one)
            chassis = _find(r"Chassis ID +: *(\S+)", one)
            lines.append(neighbour(port, name, remote, chassis, address=_managed(one)))
    told.neighbours = each_once(lines)
    return told


# ---- Juniper ----


def _junos(answers: Answers) -> Told:
    about, listed = answers["show version | no-more"], answers["show chassis hardware | no-more"]
    version = _find(r"^Junos: *(\S+)|\[(\d[^\[\]]+)\]", about)
    told = Told(maker="Juniper", os=f"Junos {version}".strip(), firmware=version)
    told.name = _find(r"^Hostname: *(\S+)", about)
    told.model = _find(r"^Model: *(\S+)", about).upper()
    told.serial = _find(r"^Chassis +(?:REV \d+ +)?(\S+) +\S", listed)
    place = ""
    for line in listed.splitlines():
        row = re.match(
            r"( *)(\S+(?: \S+)*?) {2,}(?:REV {0,3}\d* +|\] +)?(?:(\S+) +)?(\S+) {2,}(\S.*)$", line
        )
        if not row or row[2] in ("Item", "Chassis"):
            continue
        name, number, serial, words = row[2], row[3] or "", real(row[4]), row[5].strip()
        if name.startswith("FPC"):
            place = name.split()[-1]
        elif name.startswith("PIC"):
            place = f"{place.split('/')[0]}/{name.split()[-1]}"
        if not serial or serial == "BUILTIN":
            continue
        kind = "other"
        if name.startswith("Xcvr"):
            kind, name = "transceiver", f"in port {place}/{name.split()[-1]}"
        elif re.match(r"Power|PEM|PSU", name):
            kind = "psu"
        told.parts.append(Part(f"part:{name}:{serial}", kind, name, number, serial, words))
    for block in _blocks(r"Physical interface:", answers["show interfaces | no-more"]):
        head = re.match(r"Physical interface: ([^,\s]+),.*Physical link is (\w+)", block)
        if not head:
            continue
        name = head[1]
        soft = not re.match(r"(fe|ge|xe|mge|et|em\d|fxp\d|me\d|re\d)", name)
        card = Card(name, up=head[2] == "Up", soft=soft)
        top = re.split(r"^[ \t]+Logical interface", block, flags=re.MULTILINE)
        card.mac = mac(_find(r"Hardware address: *([0-9a-f:]{17})", top[0]))
        card.words = _find(r"^  Description: *(.+)$", top[0])
        if speed := re.search(r"Speed: (\d+)([mg])bps", top[0], re.IGNORECASE):
            card.speed = int(int(speed[1]) * _UNITS[speed[2].lower()])
        told.cards.append(card)
        for logical in top[1:]:
            unit = Card(_find(r"^ *(\S+)", logical), up=card.up, soft=True, parent=name)
            unit.vlan = int(_find(r"VLAN-Tag \[ *0x8100\.(\d+)", logical) or 0)
            for net, local in re.findall(r"Destination: ([\d.]+/\d+), Local: ([\d.]+)", logical):
                # The range is written without the zeros at its end.
                unit.addresses.append(f"{local}/{net.partition('/')[2]}")
            told.cards.append(unit)
    for name, tag in re.findall(
        r"^(?:\S+ +)?(\S+) +(\d{1,4}) *(?:\S.*)?$", answers["show vlans | no-more"], re.MULTILINE
    ):
        if 0 < int(tag) < 4095:
            told.vlans[int(tag)] = name
    lines = []
    for line in answers["show lldp neighbors | no-more"].splitlines():
        row = re.match(r"(\S+) +\S+ +([0-9a-f:]{17}) +(\S+(?: +\S+)*?)(?: {2,}(\S+))? *$", line)
        if row:
            lines.append(neighbour(row[1].removesuffix(".0"), row[4] or "", row[3], row[2]))
    told.neighbours = each_once(lines)
    for line in answers["show arp no-resolve | no-more"].splitlines():
        row = re.match(r"([0-9a-f:]{17}) +([\d.]+) +(\S+)", line)
        if row and mac(row[1]):
            told.arp.append((row[2], mac(row[1]), row[3]))
    for line in answers["show ethernet-switching table | no-more"].splitlines():
        row = re.match(r"\s*(\S+) +([0-9a-f:]{17}) .*?(?<!\S)(\S+-\d+/\S+|ae\S+)", line)
        if row and mac(row[2]):
            told.seen.append((row[1], mac(row[2]), row[3].removesuffix(".0")))
    return told


# ---- MikroTik ----


def _pairs(line: str) -> dict[str, str]:
    """name=value, where a value has quotes or goes on up to the next name."""
    found = re.findall(r'(?<![\w-])([\w-]+)=(?:"([^"]*)"|(.*?))(?= [\w-]+=|$)', line.rstrip(), re.M)
    return {name: quoted or plain for name, quoted, plain in found}


_FLAGS = {"R": "running", "X": "disabled", "I": "invalid", "L": "local"}


def _flagged(text: str) -> list[dict[str, str]]:
    """The lines of a list, with the letters in front as its web API writes them."""
    found = []
    for line in text.splitlines():
        letters = re.match(r"\s*\d+ +([A-Za-z]*)(?= )", line)
        flags = {name: "true" for one, name in _FLAGS.items() if letters and one in letters[1]}
        found.append(_pairs(line) | flags)
    return found


def _colons(text: str) -> dict[str, str]:
    pairs = re.findall(r"^[ \t]*([\w-]+): *(\S.*)$", text, re.MULTILINE)
    return {name: value.rstrip() for name, value in pairs}


def _routeros(answers: Answers) -> Told:
    listed = "/{} print terse without-paging"
    return routeros(
        *(_colons(answers[f"/system {one} print"]) for one in ("resource", "routerboard")),
        _colons(answers["/system identity print"]),
        *(_flagged(answers[listed.format(one)]) for one in ROUTEROS_LISTS),
    )


# In the order in which routeros() takes them.
ROUTEROS_LISTS = (
    "interface",
    "interface vlan",
    "ip address",
    "ip neighbor",
    "interface bridge host",
    "ip arp",
    "ip dhcp-server lease",
)


def routeros(
    about: dict[str, str],
    board: dict[str, str],
    identity: dict[str, str],
    ports: list[dict[str, str]],
    vlans: list[dict[str, str]],
    addresses: list[dict[str, str]],
    neighbours: list[dict[str, str]],
    hosts: list[dict[str, str]],
    arp: list[dict[str, str]],
    leases: list[dict[str, str]],
) -> Told:
    """What RouterOS told, in its own words, which are the same in every way it is read."""
    version = about.get("version", "").split(" ")[0]
    told = Told(maker="MikroTik", os=f"RouterOS {version}".strip(), firmware=version)
    told.name = identity.get("name", "")
    told.model = board.get("model") or about.get("board-name", "")
    told.serial = board.get("serial-number", "")
    cards = {}
    for row in ports:
        if name := row.get("name"):
            soft = row.get("type") not in ("ether", "wlan", "wifi", "lte")
            card = Card(name, mac(row.get("mac-address", "")), soft=soft)
            card.up, card.words = row.get("running") == "true", row.get("comment", "")
            cards[name] = card
    for row in vlans:
        if row.get("name") in cards and row.get("vlan-id", "").isdigit():
            card = cards[row["name"]]
            card.vlan, card.parent = int(row["vlan-id"]), row.get("interface", "")
    for row in addresses:
        off = "true" in (row.get("disabled"), row.get("invalid"))
        if not off and row.get("interface") in cards and masked(row.get("address", "")):
            cards[row["interface"]].addresses.append(row["address"])
    told.cards = list(cards.values())
    lines = []
    for row in neighbours:
        remote = row.get("interface-name", "")
        if "/" in remote and row.get("platform") == "MikroTik":
            remote = remote.split("/")[-1]  # a port in a bridge has the bridge before it
        # Here it has the bridge behind it.
        port = row.get("interface", "").split(",")[0]
        name, card = row.get("identity", ""), row.get("mac-address", "")
        address = masked(row.get("address4") or row.get("address", "")).partition("/")[0]
        address = "" if ":" in address else address
        lines.append(neighbour(port, name, remote, card, address=address))
    told.neighbours = each_once(lines)
    for row in hosts:
        if row.get("local") != "true" and mac(row.get("mac-address", "")):
            port = row.get("on-interface") or row.get("interface", "")
            told.seen.append((row.get("vid", ""), mac(row["mac-address"]), port))
    for row in arp:
        if mac(row.get("mac-address", "")):
            told.arp.append(
                (row.get("address", ""), mac(row["mac-address"]), row.get("interface", ""))
            )
    for row in leases:
        # One that waits belongs to a device that is not there.
        if row.get("status") == "bound":
            told.lease(row.get("address", ""), row.get("mac-address", ""), row.get("host-name", ""))
    return told


# ---- HP and Aruba ----


def _aos_s(answers: Answers) -> Told:
    about = answers["show system"]
    version = _find(r"^[ \t]*Software revision *: *(\S+)", about)
    told = Told(maker="HP", os=f"ArubaOS-Switch {version}".strip(), firmware=version)
    told.device_type = "Switch"
    told.name = _find(r"^[ \t]*System Name *: *(\S.*)$", about)
    told.serial = _find(r"Serial Number *: *(\S+)", about)
    told.base = mac(_find(r"^[ \t]*Base MAC Addr *: *(\S+)", about))
    told.model = _find(r"^[ \t]*Chassis: *(.+?)(?: {2,}|$)", answers["show modules"])
    words = dict(
        re.findall(r"^[ \t]+(\w+) +\S+ [^|\n]*\| +(\S.*)$", answers["show interfaces status"], re.M)
    )
    for port, _, state, mode in re.findall(
        r"^[ \t]+(\S+?)(?:-Trk\d+)? +(?:(\S+?) *)?\| \S+ +\S+ +(Up|Down) +(\S+)",
        answers["show interfaces brief"],
        re.MULTILINE,
    ):
        speed = re.match(r"(\d+)(Gig)?", mode)
        card = Card(port, up=state == "Up", words=words.get(port, ""))
        card.speed = int(speed[1]) * (1000 if speed[2] else 1) if speed else 0
        told.cards.append(card)
    told.vlans = {
        int(tag): name.strip()
        for tag, name in re.findall(
            r"^[ \t]+(\d+) +(\S+(?: +\S+)*?)(?: *\|)? +(?:Port-based|Dynamic|Static|Protocol)\b",
            answers["show vlans"],
            re.MULTILINE,
        )
    }
    names = {name[:20].strip(): tag for tag, name in told.vlans.items()}
    for name, address, mask in re.findall(
        r"^[ \t]+(\S[^|\n]*)\| \S+ +([\d.]+) +([\d.]+)", answers["show ip"], re.MULTILINE
    ):
        tag = names.get(name.rstrip())
        if tag and masked(address, mask):
            card = Card(f"vlan{tag}", up=True, soft=True)
            card.addresses.append(masked(address, mask))
            told.cards.append(card)
    lines = []
    for block in _blocks(r"[ \t]+Local Port +:", answers["show lldp info remote-device detail"]):
        remote = _find(r"^ +PortId +: *(\S.*)$", block)
        if mac(remote):
            remote = _find(r"^ +PortDescr +: *(\S.*)$", block)
        lines.append(
            neighbour(
                _find(r"Local Port +: *(\S+)", block),
                _find(r"^ +SysName +: *(\S.*)$", block),
                remote,
                _find(r"^ +ChassisId +: *(\S.*)$", block),
                address=_managed(block),
            )
        )
    told.neighbours = each_once(lines)
    for address, port, tag in re.findall(
        r"^[ \t]+([0-9a-f]{6}-[0-9a-f]{6}) +(\S+)(?: +(\d+))?", answers["show mac-address"], re.M
    ):
        if mac(address):
            told.seen.append((tag, mac(address), port))
    for address, card, port in re.findall(
        r"^[ \t]+([\d.]+) +([0-9a-f]{6}-[0-9a-f]{6}) +\S+ +(\S+)", answers["show arp"], re.M
    ):
        told.arp.append((address, mac(card), port))
    return told


def _aos_cx(answers: Answers) -> Told:
    about = answers["show system"]
    version = _find(r"^ArubaOS-CX Version *: *(\S+)|^AOS-CX Version *: *(\S+)", about)
    told = Told(maker="Aruba", os=f"AOS-CX {version}".strip(), firmware=version)
    told.device_type = "Switch"
    told.name = _find(r"^Hostname *: *(\S+)", about)
    told.model = _find(r"^Product Name *: *(\S.*)$", about)
    told.serial = _find(r"^Chassis Serial Nbr *: *(\S+)", about)
    told.base = mac(_find(r"^Base MAC Address *: *(\S+)", about))
    for block in _blocks(r"Interface \S+ is ", answers["show interface"]):
        head = re.match(r"Interface (\S+) is (\w+)", block)
        if not head:
            continue
        soft = not re.fullmatch(r"\d+/\d+/\d+(:\d+)?|mgmt", head[1])
        card = Card(head[1], up=head[2] == "up", soft=soft)
        card.mac = mac(_find(r"MAC Address: *(\S+)", block))
        card.words = _find(r"^ Description: *(\S.*)$", block)
        card.speed = int(_find(r"^ Speed (\d+) Mb/s", block) or 0)
        card.addresses = re.findall(r"^ IPv4 address ([\d.]+/\d+)", block, re.MULTILINE)
        told.cards.append(card)
    for place, number, serial in re.findall(
        r"^(\d+/\d+) +(\S+) +\S+(?: +\S+)*? {2,}(\S+) +\S+ *$",
        answers["show module"],
        re.MULTILINE,
    ):
        if real(serial) and serial != told.serial:
            told.parts.append(
                Part(f"part:{place}:{serial}", "other", f"Module {place}", number, serial)
            )
    told.vlans = {
        int(tag): name
        for tag, name in re.findall(r"^(\d+) +(\S+) +(?:up|down) ", answers["show vlan"], re.M)
    }
    lines = []
    for block in _blocks(r"Port +: \S", answers["show lldp neighbor-info detail"]):
        remote = _find(r"^Neighbor Port-ID +: *(\S.*)$", block)
        if mac(remote):
            remote = _find(r"^Neighbor Port-Desc +: *(\S.*)$", block)
        lines.append(
            neighbour(
                _find(r"^Port +: *(\S+)", block),
                _find(r"^Neighbor System-Name +: *(\S.*)$", block),
                remote,
                _find(r"^Neighbor Chassis-ID +: *(\S+)", block),
                address=_managed(block),
            )
        )
    told.neighbours = each_once(lines)
    for address, tag, port in re.findall(
        r"^([0-9a-f:]{17}) +(\d+) +\S+ +(\S+)", answers["show mac-address-table"], re.M
    ):
        if mac(address):
            told.seen.append((tag, mac(address), port))
    for address, card, port in re.findall(
        r"^([\d.]+) +([0-9a-f:]{17}) +(\S+)", answers["show arp all-vrfs"], re.MULTILINE
    ):
        told.arp.append((address, mac(card), port))
    return told


# ---- firewalls ----


def _fortios(answers: Answers) -> Told:
    about = answers["get system status"]
    head = re.search(r"^Version: *(Forti[^\s-]+)-(\S+) v([\d.]+)(\S*)", about, re.MULTILINE)
    told = Told(maker="Fortinet", device_type="Firewall")
    if head:
        told.model, told.os = f"{head[1]} {head[2]}", f"FortiOS {head[3]}"
        told.firmware = f"v{head[3]}{head[4]}"
    told.name = _find(r"^Hostname: *(\S+)", about)
    told.serial = _find(r"^Serial-Number: *(\S+)", about)
    states = {}
    for block in _blocks(r"[ \t]*==\[\S+\]", answers["get system interface physical"]):
        name = _find(r"==\[([^\s\[\]]+)\]", block)
        states[name] = (_find(r"status: *(\S+)", block), _find(r"speed: *(\d+)Mbps", block))
    for line in answers["get system interface"].splitlines():
        row = dict(re.findall(r"(?<![\w-])([\w-]+): (\S+(?: [\d.]+)?)", line))
        name = row.get("name", "").strip()
        if not name:
            continue
        state, speed = states.get(name, (row.get("status", ""), ""))
        soft = row.get("type") != "physical" and name not in states
        card = Card(name, up=state == "up", speed=int(speed or 0), soft=soft)
        address = row.get("ip", "").split()
        if len(address) == 2 and masked(*address):
            card.addresses.append(masked(*address))
        told.cards.append(card)
    for address, card, port in re.findall(
        r"^([\d.]+) +\d+ +([0-9a-f:]{17}) +(\S+)", answers["get system arp"], re.MULTILINE
    ):
        told.arp.append((address, mac(card), port))
    return told


def _panos(answers: Answers) -> Told:
    about, listed = answers["show system info"], answers["show interface all"]
    version = _find(r"^sw-version: *(\S+)", about)
    told = Told(maker="Palo Alto Networks", os=f"PAN-OS {version}".strip(), firmware=version)
    told.device_type = "Firewall"
    told.name = _find(r"^hostname: *(\S+)", about)
    told.model, told.serial = _find(r"^model: *(\S+)", about), _find(r"^serial: *(\S+)", about)
    cards = {}
    for name, speed, state, card in re.findall(
        r"^(\S+) +\d+ +([^/\s]+)/[^/\s]+/(\w++)\S* +([0-9a-f:]{17})", listed, re.MULTILINE
    ):
        soft = not re.match(r"(ethernet|ha\d|hsci|mgmt|management)", name)
        cards[name] = Card(name, mac(card), state == "up", soft=soft)
        cards[name].speed = int(speed) if speed.isdigit() else 0
    for name, tag, address in re.findall(
        r"^(\S+) +\d+ +\d+ .*? (\d+) +([\d.]+/\d+)\s*$", listed, re.MULTILINE
    ):
        card = cards.setdefault(name, Card(name, up=True, soft=True))
        card.addresses.append(address)
        if int(tag) and "." in name:
            card.vlan, card.parent = int(tag), name.rpartition(".")[0]
    own = masked(_find(r"^ip-address: *(\S+)", about), _find(r"^netmask: *(\S+)", about))
    if own:
        card = mac(_find(r"^mac-address: *(\S+)", about))
        cards["management"] = Card("management", card, True, addresses=[own])
    told.cards = list(cards.values())
    lines = []
    for block in _blocks(r"Local interface:", answers["show lldp neighbors all"]):
        remote = _find(r"^Port ID: *(\S.*)$", block)
        if mac(remote):
            remote = _find(r"^Port description: *(\S.*)$", block)
        lines.append(
            neighbour(
                _find(r"^Local interface: *(\S+)", block),
                _find(r"^System name: *(\S.*)$", block),
                remote,
                _find(r"^Chassis ID: *(\S+)", block),
                address=_managed(block),
            )
        )
    told.neighbours = each_once(lines)
    for port, address, card in re.findall(
        r"^(\S+) +([\d.]+) +([0-9a-f:]{17}) ", answers["show arp all"], re.MULTILINE
    ):
        told.arp.append((address, mac(card), port))
    return told


# ---- Huawei, and the systems of H3C and HP that grew from the same one ----


def _vrp_ports(text: str) -> list[Card]:
    found = []
    for block in _blocks(r"\S+ +current state *:|\S+\nCurrent state *:", text):
        head = re.match(r"(\S+)\s+current state *: *(\S.*)", block, re.IGNORECASE)
        if not head:
            continue
        soft = not re.match(r"(\w*GE|\w*Ethernet|M-\w+|MEth|FortyGig\S+|HundredGig\S+)\d", head[1])
        card = Card(
            head[1], up=head[2].strip().upper().startswith("UP"), soft=soft or "." in head[1]
        )
        card.mac = mac(_find(r"[Hh]ardware [Aa]ddress(?: is|:) *([0-9a-f]{4}-[0-9a-f-]{9})", block))
        card.words = _find(r"^Description: *(\S.*)$", block)
        if re.fullmatch(rf"(HUAWEI, )?.*{re.escape(head[1])} Interface", card.words):
            card.words = ""  # what the system itself fills in
        if speed := re.search(r"\bSpeed *: *(\d+)|(?<!\d)(\d+)([GM])bps-speed", block):
            card.speed = int(speed[1] or 0) or int(speed[2]) * (1000 if speed[3] == "G" else 1)
        for address in re.findall(r"Internet [Aa]ddress(?: is|:) *([\d.]+/\d+)", block):
            card.addresses.append(address)
        found.append(card)
    return found


def _dashed_seen(text: str) -> list[tuple[str, str, str]]:
    found = []
    for line in text.splitlines():
        row = re.match(r"\s*([0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}) +(\d++)\S* +(.*)", line)
        port = (
            re.search(r"\b((?:\w{0,30}GE|Eth-Trunk|\w{0,30}Eth\w{0,30}|BAGG)\d\S*)", row[3])
            if row
            else None
        )
        if port and mac(row[1]):
            found.append((row[2], mac(row[1]), port[1]))
    return found


def _dashed_arp(text: str) -> list[tuple[str, str, str]]:
    found = []
    for line in text.splitlines():
        row = re.match(r"\s*([\d.]+) +([0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}) +(.*)", line)
        if row and mac(row[2]):
            port = next((one for one in row[3].split() if re.match(r"[A-Z]\S*\d", one)), "")
            found.append((row[1], mac(row[2]), port))
    return found


def _vrp(answers: Answers) -> Told:
    about = answers["display version"]
    version = _find(r"Version ([\d.]+)", about)
    told = Told(maker="Huawei", os=f"VRP {version}".strip())
    told.firmware = _find(r"Version [\d.]+ \(\S+ (\S+)\)", about) or version
    told.model = _find(r"^(?:HUAWEI|Huawei|Quidway) (\S+) .*uptime", about)
    told.name = answers.prompt.strip("<>[]")
    told.serial = _find(r"(?:ESN|SN)[^:\n]{0,60}: *(\w+)", answers["display esn"])
    told.cards = _vrp_ports(answers["display interface"])
    told.vlans = {
        int(tag): name
        for tag, name in re.findall(
            r"^ *(\d+) +(?:common +)?(?:enable|disable) .* (\S+) *$",
            answers["display vlan"],
            re.MULTILINE,
        )
        if name.strip()
    }
    if re.search(r"Learning Broadcast/Multicast/Unicast Property", answers["display vlan"]):
        told.vlans = {}  # these write a property where others write the name
    for tag in re.findall(r"^ *(\d+) +(?:common|\w+ +(?:UT|TG):)", answers["display vlan"], re.M):
        told.vlans.setdefault(int(tag), "")
    lines = []
    for block in _blocks(r"\S+ +has \d+ neighbor", answers["display lldp neighbor"]):
        port = _find(r"^(\S+) +has", block)
        for one in _blocks(r"Neighbor index", block)[1:]:
            remote = _find(r"^Port ID *: *(\S.*)$", one)
            if mac(remote):
                remote = _find(r"^Port description *: *(\S.*)$", one)
            name = _said(r"^System name *: *(\S.*)$", one)
            chassis = _find(r"^Chassis ID *: *(\S+)", one)
            lines.append(neighbour(port, name, remote, chassis, address=_managed(one)))
    told.neighbours = each_once(lines)
    told.seen = _dashed_seen(answers["display mac-address"])
    told.arp = _dashed_arp(answers["display arp"])
    return told


def _comware(answers: Answers) -> Told:
    about = answers["display version"]
    version = _find(r"Software,? Version ([\d.]+)", about)
    maker = "H3C" if about.lstrip().startswith("H3C") else "HP"
    told = Told(maker=maker, os=f"Comware {version}".strip(), firmware=version)
    told.model = _find(r"^(?:HPE?|H3C) (?:FF )?(\S+(?: \w+)?) (?:Switch )?.*uptime", about)
    told.name = answers.prompt.strip("<>[]")
    listed = answers["display device manuinfo"]
    told.serial = _find(r"DEVICE_SERIAL_NUMBER *: *(\S+)", listed)
    told.base = mac(_find(r"MAC_ADDRESS *: *(\S+)", listed))
    told.cards = _vrp_ports(answers["display interface"])
    told.vlans = {
        int(tag): name.strip()
        for tag, name in re.findall(r"^(\d+) +(\S.*?) {2,}", answers["display vlan brief"], re.M)
    }
    lines = []
    for block in _blocks(
        r"LLDP neighbor-information of port", answers["display lldp neighbor-information verbose"]
    ):
        remote = _find(r"^[ \t]*Port ID *: *(\S.*)$", block)
        if mac(remote):
            remote = _find(r"^[ \t]*Port description *: *(\S.*)$", block)
        name = _said(r"^[ \t]*System name *: *(\S.*)$", block)
        port = _find(r"of port \d+\s*\[(\S+)\]", block)
        chassis = _find(r"^[ \t]*Chassis ID *: *(\S+)", block)
        lines.append(neighbour(port, name, remote, chassis, address=_managed(block)))
    told.neighbours = each_once(lines)
    told.seen = _dashed_seen(answers["display mac-address"])
    told.arp = _dashed_arp(answers["display arp"])
    return told


# ---- Extreme ----


def _exos(answers: Answers) -> Told:
    about = answers["show switch"]
    version = _find(r"version ([\d.]+)", answers["show version"])
    told = Told(maker="Extreme Networks", os=f"ExtremeXOS {version}".strip(), firmware=version)
    told.device_type = "Switch"
    told.name = _find(r"^SysName: *(\S+)", about)
    told.model = _find(r"^System Type: *(\S+)", about)
    told.base = mac(_find(r"^System MAC: *(\S+)", about))
    told.serial = _find(r"^(?:Switch|Slot-1) *: *\S+ +(\S+)", answers["show version"])
    for port, state in re.findall(
        r"^(\d\S*) +\S+ +(active|ready)\b", answers["show ports information"], re.MULTILINE
    ):
        told.cards.append(Card(port, up=state == "active"))
    for name, tag, address, size in re.findall(
        r"^(\S+) +(\d{1,4}) +(?:([\d.]+) +/(\d+)|-)", answers["show vlan"], re.MULTILINE
    ):
        told.vlans[int(tag)] = name
        if address:
            told.cards.append(
                Card(f"vlan{tag}", up=True, soft=True, addresses=[f"{address}/{size}"])
            )
    lines = []
    for port, chassis, remote, name in re.findall(
        r"^(\d\S*) +(\S+) +(\S+) +\d+ +\d+ +(\S.*)$", answers["show lldp neighbors"], re.MULTILINE
    ):
        name = "" if _NOT_TOLD.fullmatch(name.replace("-", " ").strip()) else name.strip()
        name = name or ("" if mac(chassis) else chassis)
        lines.append(neighbour(port, name, "" if mac(remote) else remote, chassis, remote))
    told.neighbours = each_once(lines)
    for address, _, tag, port in re.findall(
        r"^([0-9a-f:]{17}) +(\S+)\((\d+)\) .* (\d\S*)\s*$", answers["show fdb"], re.MULTILINE
    ):
        if mac(address):
            told.seen.append((tag.lstrip("0"), mac(address), port))
    return told


_LLDP, _CDP = "show lldp neighbors detail", "show cdp neighbors detail"
SYSTEMS: tuple[System, ...] = (
    System(
        "NX-OS", r"\(NX-OS\)|^[ \t]+NXOS: version|^[ \t]+cisco Nexus",
        ("show version", "show inventory", "show interface", "show vlan brief", _LLDP, _CDP,
         "show mac address-table", "show ip arp vrf all"),
        _nxos,
    ),
    System(
        "IOS XR", r"IOS XR Software",
        ("show version", "show inventory", "show interfaces", _LLDP, _CDP, "show arp"),
        _iosxr,
    ),
    System(
        "ASA", r"Adaptive Security Appliance",
        ("show version", "show inventory", "show interface", "show arp"),
        _asa,
    ),
    System(
        "IOS", r"Cisco IOS|IOS \(tm\)",
        ("show version", "show inventory", "show interfaces", "show vlan brief", _LLDP, _CDP,
         "show mac address-table", "show ip arp", "show ip dhcp binding"),
        _ios,
    ),
    System(
        "EOS", r"^Arista ",
        ("show version", "show hostname", "show inventory", "show interfaces", "show vlan", _LLDP,
         "show mac address-table", "show ip arp"),
        _eos,
    ),
    System(
        "AOS-CX", r"^(ArubaOS-CX|AOS-CX)$|^Version *: *[A-Z]{2}\.10\.",
        ("show system", "show module", "show interface", "show vlan",
         "show lldp neighbor-info detail", "show mac-address-table", "show arp all-vrfs"),
        _aos_cx,
    ),
    System(
        "ArubaOS-Switch", r"^[ \t]*Image stamp|Boot Image: *(Primary|Secondary)",
        ("show system", "show modules", "show interfaces brief", "show interfaces status",
         "show vlans", "show ip", "show lldp info remote-device detail", "show mac-address",
         "show arp"),
        _aos_s,
    ),
    System(
        "ExtremeXOS", r"ExtremeXOS|Extreme Networks Switch Engine",
        ("show version", "show switch", "show ports information", "show vlan",
         "show lldp neighbors", "show fdb"),
        _exos,
    ),
    System(
        "Junos", r"^(Junos: |JUNOS )|\[\d+\.\w[^\[\]]*\]$",
        ("show version | no-more", "show chassis hardware | no-more", "show interfaces | no-more",
         "show vlans | no-more", "show lldp neighbors | no-more",
         "show ethernet-switching table | no-more", "show arp no-resolve | no-more"),
        _junos,
    ),
    System(
        "FortiOS", r"^Version: *Forti",
        ("get system status", "get system interface physical", "get system interface",
         "get system arp"),
        _fortios,
    ),
    System(
        "PAN-OS", r"^sw-version:",
        ("show system info", "show interface all", "show lldp neighbors all", "show arp all"),
        _panos,
    ),
    System(
        "Comware", r"Comware",
        ("display version", "display device manuinfo", "display interface", "display vlan brief",
         "display lldp neighbor-information verbose", "display mac-address", "display arp"),
        _comware,
    ),
    System(
        "VRP", r"Versatile Routing Platform",
        ("display version", "display esn", "display interface", "display vlan",
         "display lldp neighbor", "display mac-address", "display arp"),
        _vrp,
    ),
    System(
        "RouterOS", "",
        ("/system resource print", "/system routerboard print", "/system identity print",
         "/interface print terse without-paging", "/interface vlan print terse without-paging",
         "/ip address print terse without-paging", "/ip neighbor print terse without-paging",
         "/interface bridge host print terse without-paging",
         "/ip arp print terse without-paging",
         "/ip dhcp-server lease print terse without-paging"),
        _routeros,
        server="ROSSSH",
    ),
)  # fmt: skip
# Asked one after the other until one is answered with something known.
QUESTIONS = ("show version", "get system status", "show system info", "display version")
