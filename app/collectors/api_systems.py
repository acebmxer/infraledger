"""The web APIs of network devices: what each is asked, and what the answers mean.

Another system is another entry in ``SYSTEMS``. Nothing in it changes anything on a device.
Where an API gives the words of the command line, those are read by cli_systems.py.
"""

from __future__ import annotations

import email
import re
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from typing import Any
from urllib.parse import unquote
from xml.etree import ElementTree
from xml.etree.ElementTree import Element

from app.collectors import cli, cli_systems
from app.collectors.api import NotThere, Said, Talk
from app.collectors.base import Part
from app.collectors.cli_systems import each_once, masked
from app.collectors.equipment import Card, Told, neighbour
from app.collectors.values import HYPERVISORS, mac, real, text
from app.collectors.web import Unavailable, checked_token


@dataclass(frozen=True)
class System:
    label: str
    # The kinds of stored login it takes.
    logins: tuple[str, ...]
    # Who makes what it runs on, as maker_key() writes it. Empty for any hardware.
    maker: str
    # How the name of its operating system starts.
    system: str
    # Which details of app/collectors/device.py it can tell.
    tells: frozenset[str]
    # Fills the last from what the device answers. The first question must be one that proves
    # that this is such a system.
    ask: Callable[[Talk, Mapping[str, str], Said], None]
    read: Callable[[Said], Told]
    port: int = 443


@dataclass(frozen=True)
class _Question:
    what: str
    path: str
    params: Mapping[str, str] | None = None
    # Its networks cannot be listed without it.
    nets: bool = False
    # Where older versions let a user without all rights ask it.
    older: str = ""
    # Many logins may not ask it, and hardly anything is lost without it.
    extra: bool = False


def _ask_each(talk: Talk, questions: Mapping[str, _Question], said: Said) -> None:
    for number, (key, one) in enumerate(questions.items()):
        try:
            try:
                said[key] = talk.json(one.path, dict(one.params or {}))
            except Unavailable:
                if not one.older:
                    raise
                said[key] = talk.json(one.older, dict(one.params or {}))
        except Unavailable as exc:
            if not number:
                raise
            if not isinstance(exc, NotThere) and not one.extra:
                said.failed[one.what] = str(exc)
                said.half |= one.nets


# ---- what the answers have in common ----


def _dict(value: object) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _rows(value: object) -> list[dict[str, Any]]:
    """A list of things, or an object that has them by name."""
    if isinstance(value, dict):
        return [{"name": name} | one for name, one in value.items() if isinstance(one, dict)]
    return [one for one in value if isinstance(one, dict)] if isinstance(value, list) else []


def _word(value: object) -> str:
    """Text, or a number as text."""
    whole = isinstance(value, int) and not isinstance(value, bool)
    return str(value) if whole else text(value)


def _number(value: object) -> int:
    if isinstance(value, bool):
        return 0
    try:
        return max(int(float(value)), 0) if isinstance(value, int | float | str) else 0
    except (ValueError, OverflowError):
        return 0


# How FreeBSD names the ports that a hypervisor gives to a virtual machine, and those that
# exist only in software.
_GIVEN = re.compile(r"(vtnet|xn|hn|vmx)\d+")
_SOFT_BSD = re.compile(
    r"(vlan|lagg|bridge|ovpn|gif|gre|tun|tap|wg|ipsec|enc|lo|pflog|pfsync|vxlan|carp|ppp|qinq"
    r"|zt|tailscale|pppoe|l2tp|ue)[\d_].*|.*\.\d+"
)


def _bsd_card(row: Mapping[str, Any], name: str, words: str, card: str, media: str) -> Card:
    found = Card(name, mac(card), soft=bool(_SOFT_BSD.fullmatch(name)), words=words)
    found.up = text(row.get("status")).lower() in ("up", "active", "associated", "running")
    if speed := re.search(r"(?<!\d)(\d+(?:\.\d+)?)(G?)base", media, re.IGNORECASE):
        found.speed = int(float(speed[1]) * (1000 if speed[2] else 1))
    return found


# ---- Fortinet ----

_EVERY = {"vdom": "*"}
_FORTIOS = {
    "status": _Question("System", "/api/v2/monitor/system/status"),
    "ports": _Question(
        "Network ports",
        "/api/v2/monitor/system/interface",
        _EVERY | {"include_vlan": "true", "include_aggregate": "true"},
        nets=True,
    ),
    # Only these columns: others hold the passwords of connections.
    "setup": _Question(
        "Kinds of ports and VLANs",
        "/api/v2/cmdb/system/interface",
        _EVERY | {"format": "name|type|vlanid|interface|alias|description"},
        nets=True,
    ),
    "plugged": _Question(
        "Transceivers", "/api/v2/monitor/system/interface/transceivers", {"scope": "global"}
    ),
    "lines": _Question("Neighbours", "/api/v2/monitor/network/lldp/neighbors", _EVERY),
    "arp": _Question("IP addresses seen", "/api/v2/monitor/network/arp", _EVERY),
    "leases": _Question("DHCP leases", "/api/v2/monitor/system/dhcp", _EVERY, extra=True),
}


def _ask_fortios(talk: Talk, login: Mapping[str, str], said: Said) -> None:
    talk.sign({"Authorization": f"Bearer {checked_token(login['token'])}"})
    _ask_each(talk, _FORTIOS, said)


def _results(answer: object) -> list[dict[str, Any]]:
    """Asked about every virtual domain, it gives one answer for each."""
    each = answer if isinstance(answer, list) else [answer]
    return [row for one in each for row in _rows(_dict(one).get("results"))]


def _fortios(said: Said) -> Told:
    about = _dict(said["status"])
    model = _dict(about.get("results"))
    version = _word(about.get("version"))
    told = Told(maker="Fortinet", device_type="Firewall", serial=_word(about.get("serial")))
    told.os = f"FortiOS {version.lstrip('v')}".strip()
    build = _word(about.get("build"))
    told.firmware = f"{version},build{build.zfill(4)}" if version and build else version
    told.name = _word(model.get("hostname"))
    told.model = f"{_word(model.get('model_name'))} {_word(model.get('model_number'))}".strip()
    setup = {_word(row.get("name")): row for row in _results(said["setup"])}
    for row in _results(said["ports"]):
        name = _word(row.get("name"))
        about = setup.get(name, {})
        kind = _word(about.get("type")) or _word(row.get("type"))
        soft = kind != "physical" if kind else not re.match(r"(port|wan|lan|dmz|ha|mgmt)\d*$", name)
        card = Card(name, mac(_word(row.get("mac"))), row.get("link") is True, soft=soft)
        card.speed = _number(row.get("speed"))
        card.words = _word(about.get("description")) or _word(row.get("alias"))
        if kind == "vlan":
            card.vlan, card.parent = _number(about.get("vlanid")), _word(about.get("interface"))
        if address := masked(_word(row.get("ip")), _word(row.get("mask"))):
            card.addresses.append(address)
        told.cards.append(card)
    for row in _results(said["plugged"]):
        port, serial = _word(row.get("interface")), real(_word(row.get("vendor_serial_number")))
        if port and serial:
            told.parts.append(
                Part(
                    f"xcvr:{port}:{serial}",
                    "transceiver",
                    f"in port {port}",
                    real(_word(row.get("vendor_part_number"))),
                    serial,
                    " ".join(filter(None, (_word(row.get(key)) for key in ("vendor", "type")))),
                )
            )
    lines = []
    for row in _results(said["lines"]):
        remote = _word(row.get("port_id"))
        if mac(remote):
            remote = _word(row.get("port_desc")) or remote
        chassis = _word(row.get("chassis_id"))
        port = _word(row.get("port_name")) or _word(row.get("port"))
        lines.append(neighbour(port, _word(row.get("system_name")), remote, chassis))
    told.neighbours = each_once(lines)
    for row in _results(said["arp"]):
        if card := mac(_word(row.get("mac"))):
            told.arp.append((_word(row.get("ip")), card, _word(row.get("interface"))))
    for row in _results(said["leases"]):
        told.lease(*(_word(row.get(key)) for key in ("ip", "mac", "hostname")))
    return told


# ---- Palo Alto ----

_PANOS = {
    "show system info": ("System", "<show><system><info/></system></show>"),
    "show interface all": ("Network ports", "<show><interface>all</interface></show>"),
    "show lldp neighbors all": (
        "Neighbours",
        "<show><lldp><neighbors>all</neighbors></lldp></show>",
    ),
    "show arp all": ("IP addresses seen", "<show><arp><entry name='all'/></arp></show>"),
}


def _ask_panos(talk: Talk, login: Mapping[str, str], said: Said) -> None:
    """The key goes in the body, not in the address, which a server may write down."""
    key = login.get("token")
    if key is None:
        given = {"type": "keygen", "user": login["username"], "password": login["password"]}
        key = _panos_answer(talk, given).findtext(".//key") or ""
    for number, (command, (what, words)) in enumerate(_PANOS.items()):
        try:
            said[command] = _panos_answer(talk, {"type": "op", "cmd": words, "key": key})
        except Unavailable as exc:
            if not number:
                raise
            if not isinstance(exc, NotThere):
                said.failed[what] = str(exc)
                said.half |= command == "show interface all"


def _panos_answer(talk: Talk, given: dict[str, str]) -> Element:
    try:
        answer = ElementTree.fromstring(
            talk.ask("/api/", method="POST", data=given, note=given.get("cmd", "")).content
        )
    except ElementTree.ParseError as exc:
        raise Unavailable("the answer is not what this API gives") from exc
    except Unavailable as exc:
        if "may not" in str(exc) and not talk.known:
            raise talk.refuse() from exc  # it says 403 to a wrong key or password
        raise
    if answer.tag != "response":
        raise Unavailable("the answer is not what this API gives")
    if answer.get("status") != "success":
        if answer.get("code") in ("403", "16") and not talk.known:
            raise talk.refuse()
        if answer.get("code") in ("403", "16"):
            raise Unavailable("the login may not read it")
        raise NotThere("this device does not have it")
    talk.known = True
    return answer


def _below(node: Element | None, path: str) -> str:
    return text(node.findtext(path)) if node is not None else ""


def _panos(said: Said) -> Told:
    about = said["show system info"].find(".//system")
    version = _below(about, "sw-version")
    told = Told(maker="Palo Alto Networks", os=f"PAN-OS {version}".strip(), firmware=version)
    told.device_type, told.name = "Firewall", _below(about, "hostname")
    told.model, told.serial = _below(about, "model"), real(_below(about, "serial"))
    cards: dict[str, Card] = {}
    listed = said["show interface all"]
    for row in listed.iterfind(".//hw/entry") if listed is not None else ():
        name = _below(row, "name")
        soft = not re.match(r"(ethernet|ha\d|hsci|mgmt|management)", name)
        cards[name] = Card(name, mac(_below(row, "mac")), _below(row, "state") == "up", soft=soft)
        cards[name].speed = _number(_below(row, "speed"))
    for row in listed.iterfind(".//ifnet/entry") if listed is not None else ():
        name = _below(row, "name")
        card = cards.setdefault(name, Card(name, up=True, soft=True))
        given = [_below(row, "ip")]
        given += [text(one.text) for one in row.iterfind(".//addr6//member")]
        card.addresses += [one for one in map(masked, given) if one]
        if (tag := _number(_below(row, "tag"))) and "." in name:
            card.vlan, card.parent = tag, name.rpartition(".")[0]
    if own := masked(_below(about, "ip-address"), _below(about, "netmask")):
        card = mac(_below(about, "mac-address"))
        cards["management"] = Card("management", card, True, addresses=[own])
    told.cards = list(cards.values())
    lines = []
    shown = said["show lldp neighbors all"]
    for port in shown.iterfind("./result/entry") if shown is not None else ():
        for row in port.iterfind("./neighbors/entry"):
            remote = _below(row, "port-id")
            if mac(remote):
                remote = _below(row, "port-description") or remote
            chassis = _below(row, "chassis-id")
            lines.append(
                neighbour(port.get("name", ""), _below(row, "system-name"), remote, chassis)
            )
    told.neighbours = each_once(lines)
    seen = said["show arp all"]
    for row in seen.iterfind(".//entries/entry") if seen is not None else ():
        if card := mac(_below(row, "mac")):
            told.arp.append((_below(row, "ip"), card, _below(row, "interface")))
    return told


# ---- OPNsense and pfSense ----

# It compares the address of a question with those that a user may use, letter by letter, and
# version 25.7 writes them in another way than those before.
_OPNSENSE = {
    "about": _Question(
        "System",
        "/api/diagnostics/system/system_information",
        older="/api/diagnostics/system/systemInformation",
    ),
    "ports": _Question("Network ports", "/api/interfaces/overview/interfacesInfo", nets=True),
    "chip": _Question("Processor", "/api/diagnostics/cpu_usage/getCPUType"),
    "memory": _Question(
        "Memory",
        "/api/diagnostics/system/system_resources",
        older="/api/diagnostics/system/systemResources",
    ),
    # There with the plugin os-lldpd.
    "lines": _Question("Neighbours", "/api/lldpd/service/neighbor"),
    "arp": _Question(
        "IP addresses seen",
        "/api/diagnostics/interface/get_arp",
        older="/api/diagnostics/interface/getArp",
    ),
    # It has three DHCP servers to choose from, each with a list of its own.
    "leases kea": _Question("DHCP leases", "/api/kea/leases4/search", extra=True),
    "leases dnsmasq": _Question("DHCP leases", "/api/dnsmasq/leases/search", extra=True),
    "leases isc": _Question("DHCP leases", "/api/dhcpv4/leases/searchLease", extra=True),
}


def _ask_opnsense(talk: Talk, login: Mapping[str, str], said: Said) -> None:
    talk.basic(login)
    _ask_each(talk, _OPNSENSE, said)


def _opnsense(said: Said) -> Told:
    about = _dict(said["about"])
    versions = about.get("versions")
    first = _word(versions[0]) if isinstance(versions, list) and versions else ""
    version = re.match(r"\S+ (\d[\w.]*)", first)
    told = Told(device_type="Firewall", firmware=version[1] if version else "")
    told.os = f"OPNsense {told.firmware}".strip()
    told.name = _word(about.get("name"))
    for row in _rows(_dict(said["ports"]).get("rows")):
        name = _word(row.get("device"))
        words = _word(row.get("description")) if row.get("identifier") else ""
        # In a bond, every card shows the same address.
        own = _word(row.get("macaddr_hw")) or _word(row.get("macaddr"))
        card = _bsd_card(row, name, words, own, _word(row.get("media")))
        if name.startswith("lo"):
            continue
        for each in (*_rows(row.get("ipv4")), *_rows(row.get("ipv6"))):
            if address := masked(_word(each.get("ipaddr")).split("%")[0]):
                card.addresses.append(address)
        if tag := _number(row.get("vlan_tag")):
            card.vlan, card.parent = tag, _word(_dict(row.get("vlan")).get("parent"))
        told.cards.append(card)
    chip = said["chip"][0] if isinstance(said["chip"], list) and said["chip"] else ""
    if known := re.match(r"(.+?) \((\d+) \D+?(\d+) \D+\)$", _word(chip)):
        told.processor, told.threads = re.sub(r"\s+", " ", known[1]), int(known[3])
    told.memory = _number(_dict(_dict(said["memory"]).get("memory")).get("total"))
    told.virtual = any(_GIVEN.fullmatch(card.name) for card in told.cards)
    told.neighbours = each_once(_lldpcli(_word(_dict(said["lines"]).get("response"))))
    for row in _rows(said["arp"]):
        if card := mac(_word(row.get("mac"))):
            told.arp.append((_word(row.get("ip")), card, _word(row.get("intf"))))
    for server in ("kea", "dnsmasq", "isc"):
        for row in _rows(_dict(said[f"leases {server}"]).get("rows")):
            if _word(row.get("state")) not in _IN_USE:
                continue
            card = _word(row.get("hwaddr")) or _word(row.get("mac"))
            told.lease(_word(row.get("address")), card, _word(row.get("hostname")))
    return told


# In the words of each DHCP server, or not said at all.
_IN_USE = ("", "0", "active", "static")


def _lldpcli(words: str) -> list:
    """What lldpd's own command shows about each neighbour."""
    found = []
    for block in re.split(r"^(?=Interface: )", words, flags=re.MULTILINE):
        port = re.match(r"Interface: +([^,\s]+)", block)
        told = dict(
            re.findall(r"^[ \t]+(ChassisID|SysName|PortID|PortDescr): +(\S.*)$", block, re.M)
        )
        if not port:
            continue
        # Each has its kind before it, such as "mac" or "ifname".
        chassis, remote = (
            told.get(key, "").strip().partition(" ")[2] for key in ("ChassisID", "PortID")
        )
        if mac(remote):
            remote = told.get("PortDescr", "").strip() or remote
        address = re.search(r"^[ \t]+MgmtIP: +([\d.]+)[ \t\r]*$", block, re.MULTILINE)
        address = address[1] if address else ""
        found.append(
            neighbour(port[1], told.get("SysName", "").strip(), remote, chassis, address=address)
        )
    return found


_PFSENSE = {
    "about": _Question("System", "/api/v2/status/system"),
    "version": _Question("Version", "/api/v2/system/version"),
    "host": _Question("Name", "/api/v2/system/hostname"),
    "ports": _Question("Network ports", "/api/v2/status/interfaces", {"limit": "0"}, nets=True),
    "vlans": _Question("VLANs", "/api/v2/interface/vlans", {"limit": "0"}, nets=True),
    "arp": _Question("IP addresses seen", "/api/v2/diagnostics/arp_table", {"limit": "0"}),
    "leases": _Question(
        "DHCP leases", "/api/v2/status/dhcp_server/leases", {"limit": "0"}, extra=True
    ),
}


def _ask_pfsense(talk: Talk, login: Mapping[str, str], said: Said) -> None:
    talk.sign({"X-API-Key": checked_token(login["token"])})
    _ask_each(talk, _PFSENSE, said)


def _pfsense(said: Said) -> Told:
    def data(key: str) -> object:
        return _dict(said[key]).get("data")

    about, host = _dict(data("about")), _dict(data("host"))
    version = _word(_dict(data("version")).get("version")).removesuffix("-RELEASE")
    told = Told(device_type="Firewall", os=f"pfSense {version}".strip(), firmware=version)
    told.name = ".".join(filter(None, (_word(host.get("hostname")), _word(host.get("domain")))))
    platform = real(about.get("platform"))
    told.maker = "Netgate" if platform.startswith("Netgate") else ""
    told.model = platform.removeprefix("Netgate ")
    told.serial = _word(about.get("serial"))
    told.processor = re.sub(r"\s+", " ", _word(about.get("cpu_model")).split("\n")[0])
    told.threads = _number(about.get("cpu_count"))
    tags = {_word(row.get("vlanif")): row for row in _rows(data("vlans"))}
    for row in _rows(data("ports")):
        name = _word(row.get("hwif"))
        words = _word(row.get("descr")) or _word(row.get("name"))
        card = _bsd_card(row, name, words, _word(row.get("macaddr")), _word(row.get("media")))
        for address, size in (("ipaddr", "subnet"), ("ipaddrv6", "subnetv6")):
            if own := masked(_word(row.get(address)).split("%")[0], _word(row.get(size))):
                card.addresses.append(own)
        if tag := tags.get(name):
            card.vlan, card.parent, card.soft = _number(tag.get("tag")), _word(tag.get("if")), True
        if name:
            told.cards.append(card)
    given = any(_GIVEN.fullmatch(card.name) for card in told.cards)
    told.virtual = given or bool(HYPERVISORS.search(platform))
    for row in _rows(data("arp")):
        if card := mac(_word(row.get("mac_address"))):
            told.arp.append((_word(row.get("ip_address")), card, _word(row.get("interface"))))
    for row in _rows(data("leases")):
        if _word(row.get("active_status")) == "expired":
            continue
        told.lease(*(_word(row.get(key)) for key in ("ip", "mac", "hostname")))
    return told


# ---- MikroTik ----

_ROUTEROS = {
    "about": _Question("System", "/rest/system/resource"),
    "board": _Question("Model and serial number", "/rest/system/routerboard"),
    "identity": _Question("Name", "/rest/system/identity"),
    "interface": _Question("Network ports", "/rest/interface", nets=True),
    "interface vlan": _Question("VLANs", "/rest/interface/vlan", nets=True),
    "ip address": _Question("Addresses", "/rest/ip/address", nets=True),
    "ip neighbor": _Question("Neighbours", "/rest/ip/neighbor"),
    "interface bridge host": _Question("MAC addresses seen", "/rest/interface/bridge/host"),
    "ip arp": _Question("IP addresses seen", "/rest/ip/arp"),
    "ip dhcp-server lease": _Question("DHCP leases", "/rest/ip/dhcp-server/lease", extra=True),
}


def _ask_routeros(talk: Talk, login: Mapping[str, str], said: Said) -> None:
    talk.basic(login)
    _ask_each(talk, _ROUTEROS, said)


def _routeros(said: Said) -> Told:
    def words(row: dict[str, Any]) -> dict[str, str]:
        return {key: _word(value) for key, value in row.items()}

    return cli_systems.routeros(
        *(words(_dict(said[key])) for key in ("about", "board", "identity")),
        *([words(row) for row in _rows(said[key])] for key in cli_systems.ROUTEROS_LISTS),
    )


# ---- those that take the commands of the command line ----


def _command_line(name: str) -> cli_systems.System:
    return next(one for one in cli_systems.SYSTEMS if one.name == name)


def _as_typed(name: str) -> Callable[[Said], Told]:
    def read(said: Said) -> Told:
        answers = cli.Answers(said.where)
        answers.update(said)
        return _command_line(name).read(answers)

    return read


def _keep(said: Said, command: str, shown: str) -> None:
    said[command] = "" if cli.refused(shown) else cli.clean(shown)


def _ask_nxos(talk: Talk, login: Mapping[str, str], said: Said) -> None:
    """All commands in one question, so with one sign-in."""
    commands = _command_line("NX-OS").commands
    given = {
        "version": "1.0",
        "type": "cli_show_ascii",
        "chunk": "0",
        "sid": "1",
        "input": " ;".join(commands),
        "output_format": "json",
    }
    talk.basic(login)
    answer = talk.json("/ins", method="POST", json={"ins_api": given})
    outputs = _dict(_dict(_dict(answer).get("ins_api")).get("outputs")).get("output")
    each = _rows([outputs] if isinstance(outputs, dict) else outputs)
    if len(each) != len(commands):
        raise Unavailable("the answer is not what this API gives")
    for command, one in zip(commands, each, strict=True):
        good = _word(one.get("code")) == "200"
        _keep(said, command, text(one.get("body")) if good else "")
    if not said[commands[0]]:
        raise Unavailable(_word(each[0].get("msg")) or "it does not tell its version")


def _ask_eos(talk: Talk, login: Mapping[str, str], said: Said) -> None:
    """All commands in one question. One that is refused ends it, so the rest is asked again
    without that one."""
    talk.basic(login)
    left = list(_command_line("EOS").commands)
    first = left[0]
    while left:
        given = {"version": 1, "cmds": left, "format": "text"}
        question = {"jsonrpc": "2.0", "id": "1", "method": "runCmds", "params": given}
        answer = _dict(talk.json("/command-api", method="POST", json=question))
        failed = _dict(answer.get("error"))
        shown = _rows(failed.get("data") if failed else answer.get("result"))
        if failed:
            shown = shown[:-1]  # the last says what is wrong with the command
        elif len(shown) != len(left):
            raise Unavailable("the answer is not what this API gives")
        for command, one in zip(left, shown, strict=False):
            _keep(said, command, text(one.get("output")))
        if first not in said:
            raise Unavailable(_word(failed.get("message"))[:200] or "it does not tell its version")
        left = left[len(shown) + 1 :]


# The same as the commands, by the names that the API has for them.
_JUNOS = (
    ("show version | no-more", "<get-software-information/>"),
    ("show chassis hardware | no-more", "<get-chassis-inventory/>"),
    ("show interfaces | no-more", "<get-interface-information/>"),
    ("show vlans | no-more", "<get-vlan-information/>"),
    ("show lldp neighbors | no-more", "<get-lldp-neighbors-information/>"),
    ("show ethernet-switching table | no-more", "<get-ethernet-switching-table-information/>"),
    (
        "show arp no-resolve | no-more",
        "<get-arp-table-information><no-resolve/></get-arp-table-information>",
    ),
)


def _ask_junos(talk: Talk, login: Mapping[str, str], said: Said) -> None:
    """All in one question. When not each of them is answered, one by one, because then it is
    not certain which answer belongs to which."""
    talk.basic(login)

    def shown(words: str) -> list[str]:
        headers = {"Accept": "text/plain", "Content-Type": "application/xml"}
        answer = talk.ask("/rpc", method="POST", content=words, headers=headers)
        talk.known = True
        return _in_parts(answer.headers.get("content-type", ""), answer.content)

    found = shown("".join(words for _, words in _JUNOS))
    if len(found) == len(_JUNOS):
        for (command, _), one in zip(_JUNOS, found, strict=True):
            _keep(said, command, "" if "rpc-error" in one or "xnm:error" in one else one)
    else:
        for command, words in _JUNOS:
            try:
                one = "\n".join(shown(words))
            except Unavailable:
                one = ""  # not every model has every one
            _keep(said, command, "" if "rpc-error" in one or "xnm:error" in one else one)
    if not re.search(r"junos", said[_JUNOS[0][0]] or "", re.IGNORECASE):
        raise Unavailable("it does not tell its version")


def _in_parts(kind: str, content: bytes) -> list[str]:
    if not kind.lower().startswith("multipart/"):
        return [content.decode(errors="replace")]
    whole = email.message_from_bytes(b"Content-Type: " + kind.encode() + b"\r\n\r\n" + content)
    parts = whole.get_payload() if whole.is_multipart() else []
    return [(part.get_payload(decode=True) or b"").decode(errors="replace") for part in parts]


# ---- Aruba ----

# The oldest that has it all, which newer ones still take, and what to try where one does not.
_CX_VERSIONS = ("v10.04", "v10.10", "v10.15")
_CX_ABOUT = "hostname,platform_name,software_version,system_mac,mgmt_intf_status"
_AOS_CX = {
    "about": _Question("System", "system", {"attributes": _CX_ABOUT, "depth": "2"}),
    "boxes": _Question(
        "Model, serial number and power supplies",
        "system/subsystems",
        {"attributes": "name,type,product_info,power_supplies", "depth": "4"},
    ),
    "ports": _Question("Network ports", "system/interfaces", {"depth": "2"}, nets=True),
    "vlans": _Question("VLANs", "system/vlans", {"depth": "2"}, nets=True),
    "lines": _Question("Neighbours", "system/interfaces/*/lldp_neighbors", {"depth": "2"}),
    "seen": _Question("MAC addresses seen", "system/vlans/*/macs", {"depth": "2"}),
    "arp": _Question("IP addresses seen", "system/vrfs/*/neighbors", {"depth": "2"}),
}


def _ask_aos_cx(talk: Talk, login: Mapping[str, str], said: Said) -> None:
    given = {"username": login["username"], "password": login["password"]}
    for version in _CX_VERSIONS:
        try:
            talk.ask(f"/rest/{version}/login", method="POST", data=given, note="")
            break
        except NotThere:
            if version == _CX_VERSIONS[-1]:
                raise
    talk.known = True
    asked = {
        key: _Question(one.what, f"/rest/{version}/{one.path}", one.params, one.nets)
        for key, one in _AOS_CX.items()
    }
    try:
        _ask_each(talk, asked, said)
    finally:
        # It allows only a few sessions at once, and keeps each for a while.
        try:
            talk.ask(f"/rest/{version}/logout", method="POST", note="")
        except Unavailable:
            pass


def _named(value: object) -> str:
    """The name in a reference, which is an address or an object with one by its name."""
    if isinstance(value, dict):
        return next(iter(value), "")
    return unquote(text(value).rpartition("/")[2])


def _aos_cx(said: Said) -> Told:
    about = _dict(said["about"])
    version = _word(about.get("software_version"))
    told = Told(maker="Aruba", os=f"AOS-CX {version}".strip(), firmware=version)
    own = _dict(about.get("mgmt_intf_status"))
    told.device_type, told.base = "Switch", mac(_word(about.get("system_mac")))
    told.name = _word(about.get("hostname")) or _word(own.get("hostname"))
    for key, box in sorted(_dict(said["boxes"]).items()):
        product = _dict(_dict(box).get("product_info"))
        serial = real(product.get("serial_number"))
        words = _word(product.get("product_name")) or " ".join(
            filter(None, (_word(product.get(k)) for k in ("part_number", "product_description")))
        )
        if key.startswith("chassis") and serial and not told.serial:
            told.model, told.serial = words, serial
        elif serial and serial != told.serial:
            # Every member of a stack is a chassis, and holds a line card with its own number.
            place = key.replace(",", " ").replace("_", " ").capitalize()
            if not any(part.serial_number == serial for part in told.parts):
                told.parts.append(Part(f"part:{key}:{serial}", "other", place, words, serial))
        for slot, one in _dict(_dict(box).get("power_supplies")).items():
            who = _dict(_dict(one).get("identity"))
            if number := real(who.get("serial_number")):
                name = f"Power supply {unquote(slot)}"
                model = _word(who.get("product_name")) or _word(who.get("part_number"))
                told.parts.append(Part(f"psu:{slot}:{number}", "psu", name, model, number))
    for row in _rows(said["ports"]):
        name = _word(row.get("name"))
        soft = not re.fullmatch(r"\d+/\d+/\d+(:\d+)?", name)
        card = Card(name, up=row.get("link_state") == "up", soft=soft)
        card.mac = mac(_word(_dict(row.get("hw_intf_info")).get("mac_addr")))
        card.words = _word(row.get("description"))
        card.speed = _number(row.get("link_speed")) // 1_000_000
        more = row.get("ip4_address_secondary")
        for one in (row.get("ip4_address"), *(more if isinstance(more, list) else ())):
            if address := masked(_word(one)):
                card.addresses.append(address)
        if "." in name:
            card.parent = name.rpartition(".")[0]
            card.vlan = _number(_named(row.get("subintf_vlan")))
        told.cards.append(card)
        optic = _dict(row.get("pm_info"))
        if serial := real(optic.get("vendor_serial_number")):
            model = _word(optic.get("vendor_part_number"))
            words = " ".join(
                filter(None, (_word(optic.get(key)) for key in ("vendor_name", "connector")))
            )
            told.parts.append(
                Part(
                    f"xcvr:{name}:{serial}", "transceiver", f"in port {name}", model, serial, words
                )
            )
    if own.get("link_state") == "up":
        card = Card("mgmt", mac(_word(own.get("mac_address"))), True)
        if address := masked(_word(own.get("ip")), _word(own.get("subnet_mask"))):
            card.addresses.append(address)
        told.cards.append(card)
    told.vlans = {
        _number(row.get("id")) or _number(key): _word(row.get("name"))
        for key, row in _dict(said["vlans"]).items()
        if isinstance(row, dict)
    }
    lines = []
    for port, found in _dict(said["lines"]).items():
        for row in _dict(found).values():
            row = _dict(row)
            who, remote = _dict(row.get("neighbor_info")), _word(row.get("port_id"))
            if mac(remote):
                remote = _word(who.get("port_description")) or remote
            chassis = _word(row.get("chassis_id"))
            lines.append(neighbour(unquote(port), _word(who.get("chassis_name")), remote, chassis))
    told.neighbours = each_once(lines)
    for tag, found in _dict(said["seen"]).items():
        for row in map(_dict, _dict(found).values()):
            if card := mac(_word(row.get("mac_addr"))):
                told.seen.append((tag, card, _named(row.get("port"))))
    for found in _dict(said["arp"]).values():
        for row in map(_dict, _dict(found).values()):
            if card := mac(_word(row.get("mac"))):
                told.arp.append((_word(row.get("ip_address")), card, _named(row.get("port"))))
    return told


# ---- all of them ----

_ALL = frozenset({"model", "serial", "os", "ports", "addresses", "neighbours"})
_LOGIN, _KEY = ("password",), ("token",)
SYSTEMS: Mapping[str, System] = {
    "aoscx": System("Aruba AOS-CX", _LOGIN, "aruba", "AOS-CX", _ALL, _ask_aos_cx, _aos_cx),
    "eos": System("Arista EOS", _LOGIN, "arista", "EOS", _ALL, _ask_eos, _as_typed("EOS")),
    "nxos": System("Cisco NX-OS", _LOGIN, "cisco", "NX-OS", _ALL, _ask_nxos, _as_typed("NX-OS")),
    "fortios": System(
        "Fortinet FortiOS", _KEY, "fortinet", "FortiOS", _ALL, _ask_fortios, _fortios
    ),
    "junos": System(
        "Juniper Junos", _LOGIN, "juniper", "Junos", _ALL, _ask_junos, _as_typed("Junos"), 3443
    ),
    "routeros": System(
        "MikroTik RouterOS", _LOGIN, "mikrotik", "RouterOS", _ALL, _ask_routeros, _routeros
    ),
    "opnsense": System(
        "OPNsense",
        _LOGIN,
        "",
        "OPNsense",
        frozenset({"os", "processors", "memory", "ports", "addresses", "neighbours"}),
        _ask_opnsense,
        _opnsense,
    ),
    "panos": System(
        "Palo Alto PAN-OS", (*_KEY, *_LOGIN), "palo", "PAN-OS", _ALL, _ask_panos, _panos
    ),
    "pfsense": System(
        "pfSense",
        _KEY,
        "",
        "pfSense",
        frozenset({"model", "serial", "os", "processors", "ports", "addresses"}),
        _ask_pfsense,
        _pfsense,
    ),
}
