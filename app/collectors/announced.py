"""Questions that a device answers to anyone, without a login: what it is, and how it can be
read. One small packet each, by UDP.

- mDNS, UPnP and ONVIF's WS-Discovery are made for finding devices. They can be asked of
  one address, or of everyone on the server's own network at once.
- An SNMPv3 device tells its ID to whoever starts a conversation, and a management board says
  whether it knows IPMI. No name or password is sent to either.
"""

from __future__ import annotations

import asyncio
import ipaddress
import re
import secrets
import socket
import struct
import uuid
from collections.abc import Collection, Iterable, Iterator
from dataclasses import dataclass, field
from urllib.parse import unquote
from xml.etree import ElementTree

from app.collectors.products import by_number
from app.collectors.values import mac
from app.collectors.xml import every, words

_WAIT = 2.0
_AT_ONCE = 64
_LONGEST = 100


@dataclass
class Heard:
    """What one address told by itself."""

    name: str = ""
    maker: str = ""
    model: str = ""
    card: str = ""
    # What it says that it offers, in words for people.
    says: set[str] = field(default_factory=set)
    # Ways to read it, as in app/collectors/recognise.py.
    ways: set[str] = field(default_factory=set)
    # Where UPnP has more about it.
    more: str = ""

    def fill(self, **told: str) -> None:
        """What was not known yet."""
        for key, value in told.items():
            value = " ".join(value.split())[:_LONGEST]
            if value and not getattr(self, key):
                setattr(self, key, value)


# ---- mDNS ----

# The service: what people call it, and the way to read it that it is.
SERVICES: dict[str, tuple[str, str]] = {
    "_ssh._tcp": ("SSH", "ssh"),
    "_sftp-ssh._tcp": ("SSH", "ssh"),
    "_ipp._tcp": ("printing", "ipp"),
    "_ipps._tcp": ("printing", "ipp"),
    "_pdl-datastream._tcp": ("printing", ""),
    "_nut._tcp": ("UPS units", "kind:nut"),
    "_smb._tcp": ("Windows sharing", ""),
    "_nfs._tcp": ("NFS", ""),
    "_http._tcp": ("web page", ""),
    "_workstation._tcp": ("computer", ""),
    "_device-info._tcp": ("", ""),
    "_googlecast._tcp": ("Google Cast", ""),
    "_airplay._tcp": ("AirPlay", ""),
    "_hap._tcp": ("HomeKit", ""),
    "_home-assistant._tcp": ("Home Assistant", ""),
    "_axis-video._tcp": ("camera", ""),
}
_PTR, _TXT, _A, _SRV = 12, 16, 1, 33


def mdns_question() -> bytes:
    """Who offers any of these?"""
    head = struct.pack("!6H", secrets.randbelow(65535) + 1, 0, len(SERVICES), 0, 0, 0)
    asked = b""
    for service in SERVICES:
        for label in (*service.split("."), "local"):
            asked += bytes([len(label)]) + label.encode()
        asked += b"\0" + struct.pack("!2H", _PTR, 1)
    return head + asked


def _labels(data: bytes, at: int) -> tuple[list[str], int]:
    """A name in a DNS message, and where what follows it starts."""
    found: list[str] = []
    after = 0
    for _ in range(128):  # a name that points at itself never ends
        size = data[at]
        if size >= 0xC0:
            after = after or at + 2
            at = (size & 0x3F) << 8 | data[at + 1]
        elif size:
            found.append(data[at + 1 : at + 1 + size].decode("utf-8", "replace"))
            at += 1 + size
        else:
            return found, after or at + 1
    raise ValueError("a name without an end")


def _records(data: bytes) -> Iterator[tuple[list[str], int, int, int]]:
    """(name, type, start and end of what it says) of everything in an answer."""
    _, flags, questions, *counts = struct.unpack("!6H", data[:12])
    if not flags & 0x8000:
        return
    at = 12
    for _ in range(questions):
        at = _labels(data, at)[1] + 4
    for _ in range(min(sum(counts), 500)):
        name, at = _labels(data, at)
        kind, _, _, size = struct.unpack("!2HIH", data[at : at + 10])
        at += 10
        yield name, kind, at, at + size
        at += size


def read_mdns(data: bytes, sender: str) -> dict[str, Heard]:
    """By address. One device may answer for others, whose addresses are then in it."""
    offers: list[tuple[str, tuple[str, ...]]] = []
    targets: dict[tuple[str, ...], tuple[str, ...]] = {}
    texts: dict[tuple[str, ...], dict[str, str]] = {}
    places: dict[tuple[str, ...], list[str]] = {}
    for name, kind, start, end in _records(data):
        key = tuple(one.lower() for one in name)
        if kind == _PTR and len(name) == 3:
            offers.append((".".join(key[:2]), tuple(_labels(data, start)[0])))
        elif kind == _SRV:
            targets[key] = tuple(_labels(data, start + 6)[0])
        elif kind == _A and end - start == 4:
            places.setdefault(key, []).append(str(ipaddress.ip_address(data[start:end])))
        elif kind == _TXT:
            pairs = {}
            while start < end:
                size = data[start]
                one = data[start + 1 : start + 1 + size].decode("utf-8", "replace")
                label, _, value = one.partition("=")
                pairs[label.lower()] = value
                start += 1 + size
            texts[key] = pairs
    found: dict[str, Heard] = {}
    for service, instance in offers:
        if service not in SERVICES or len(instance) < 4:
            continue
        key = tuple(one.lower() for one in instance)
        host = targets.get(key, ())
        there = places.get(tuple(one.lower() for one in host), [])
        shown, way = SERVICES[service]
        text = texts.get(key, {})
        for address in [sender] if sender in there or not there else there:
            heard = found.setdefault(address, Heard())
            heard.says |= {shown} - {""}
            heard.ways |= {way} - {""}
            # What a person called it is in front of the service, and may be any text.
            heard.fill(name=host[0] if host else instance[0])
            # A computer that shares a printer tells the printer's model.
            if way == "ipp":
                heard.fill(model=text.get("ty", ""))
            elif service in ("_device-info._tcp", "_googlecast._tcp", "_hap._tcp"):
                model = text.get("model", "") or text.get("md", "")
                # A file server passes for a Mac this way, to get a nice icon there.
                if "@" not in model and model != "MacSamba":
                    heard.fill(model=model)
    return found


# ---- UPnP ----

SSDP_QUESTION = (
    b"M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\n"
    b'MAN: "ssdp:discover"\r\nMX: 1\r\nST: upnp:rootdevice\r\n\r\n'
)


def read_ssdp(data: bytes, sender: str) -> Heard:
    heard = Heard(says={"UPnP"})
    lines = re.findall(r"^([\w.-]+):[ \t]*(.*?)\r?$", data.decode("utf-8", "replace"), re.MULTILINE)
    where = {key.lower(): value for key, value in lines}.get("location", "")
    # Only ever at the device that answered, whatever it says.
    if re.fullmatch(rf"http://{re.escape(sender)}(:\d{{1,5}})?(/[!-~]*)?", where):
        heard.more = where
    return heard


def read_upnp(page: bytes, heard: Heard) -> None:
    """What the page says that a UPnP answer points to."""
    try:
        told = ElementTree.fromstring(page)
    except (ElementTree.ParseError, ValueError, LookupError):
        return
    heard.fill(
        name=words(told, "device", "friendlyName"),
        maker=words(told, "device", "manufacturer"),
        model=words(told, "device", "modelName"),
    )


# ---- cameras ----


def onvif_question() -> bytes:
    place = "http://schemas.xmlsoap.org/ws"
    return (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<e:Envelope xmlns:e="http://www.w3.org/2003/05/soap-envelope" '
        f'xmlns:w="{place}/2004/08/addressing" xmlns:d="{place}/2005/04/discovery" '
        'xmlns:dn="http://www.onvif.org/ver10/network/wsdl"><e:Header>'
        f"<w:MessageID>uuid:{uuid.uuid4()}</w:MessageID>"
        '<w:To e:mustUnderstand="true">urn:schemas-xmlsoap-org:ws:2005:04:discovery</w:To>'
        f'<w:Action e:mustUnderstand="true">{place}/2005/04/discovery/Probe</w:Action>'
        "</e:Header><e:Body><d:Probe><d:Types>dn:NetworkVideoTransmitter</d:Types></d:Probe>"
        "</e:Body></e:Envelope>"
    ).encode()


def read_onvif(data: bytes) -> Heard | None:
    try:
        told = ElementTree.fromstring(data)
    except (ElementTree.ParseError, ValueError, LookupError):
        return None
    # Printers and Windows answer such questions too, also when they were not meant.
    scopes = " ".join(one.text or "" for one in every(told, "Scopes"))
    kinds = " ".join(one.text or "" for one in every(told, "Types"))
    if "onvif.org" not in scopes and "NetworkVideoTransmitter" not in kinds:
        return None
    heard = Heard(says={"ONVIF"}, ways={"onvif"})
    about = dict(re.findall(r"onvif://www\.onvif\.org/(name|hardware)/(\S+)", scopes))
    model = unquote(about.get("hardware", ""))
    heard.fill(name=unquote(about.get("name", "")), model=model)
    return heard


# ---- SNMPv3 ----

# A question without a user. The answer is a report that has the ID of the device in it.
SNMP_QUESTION = bytes.fromhex(
    "303a 020103 300f 02024a69 020300ffe3 040104 020103"
    "0410 300e 0400 020100 020100 0400 0400 0400"
    "3012 0400 0400 a00c 020237f0 020100 020100 3000"
)


def _inside(data: bytes) -> Iterator[tuple[int, bytes]]:
    """(type, contents) of everything in a piece of ASN.1."""
    at = 0
    while at + 2 <= len(data):
        kind, size, at = data[at], data[at + 1], at + 2
        if size & 0x80:
            more = size & 0x7F
            size, at = int.from_bytes(data[at : at + more]), at + more
        yield kind, data[at : at + size]
        at += size


def read_snmp(data: bytes) -> Heard | None:
    whole = next(_inside(data), (0, b""))[1]
    parts = [content for _, content in _inside(whole)]
    if len(parts) < 3 or parts[0] != b"\3":
        return None
    own = next(_inside(next(_inside(parts[2]), (0, b""))[1]), (0, b""))[1]
    heard = Heard(says={"SNMP"}, ways={"snmp"})
    if len(own) >= 5 and own[0] & 0x80:
        product = by_number(int.from_bytes(own[:4]) & 0x7FFFFFFF)
        heard.fill(maker=product.maker if product else "")
        if own[4] == 3 and len(own) == 11:
            heard.card = mac(own[5:])
    return heard


# ---- management boards ----

IPMI_QUESTION = bytes.fromhex("0600ff06000011be80000000")


def read_ipmi(data: bytes) -> Heard | None:
    # An answer of the right kind, that names IPMI among what it knows.
    known = len(data) >= 21 and data[3] == 6 and data[8] == 0x40 and data[20] & 0x80
    return Heard(says={"IPMI"}, ways={"ipmi"}) if known else None


# ---- asking ----


def read(data: bytes, sender: str) -> dict[str, Heard]:
    """What an answer says, by the address that it is about. Empty for anything else."""
    try:
        if data[:5] == b"HTTP/":
            return {sender: read_ssdp(data, sender)}
        if data[:1] == b"<" or data[:4] == b"\xef\xbb\xbf<":
            one = read_onvif(data)
        elif data[:3] == b"\6\0\xff":
            one = read_ipmi(data)
        elif data[:1] == b"0" and (heard := read_snmp(data)):
            one = heard
        else:
            return read_mdns(data, sender)
    except (ValueError, IndexError, struct.error):
        return {}
    return {sender: one} if one else {}


def merge(into: dict[str, Heard], told: dict[str, Heard]) -> None:
    for address, one in told.items():
        first = into.setdefault(address, one)
        if first is not one:
            first.fill(**{k: getattr(one, k) for k in ("name", "maker", "model", "card", "more")})
            first.says |= one.says
            first.ways |= one.ways


class _Answers(asyncio.DatagramProtocol):
    def __init__(self) -> None:
        self.heard: dict[str, Heard] = {}

    def datagram_received(self, data: bytes, address: tuple[str, int]) -> None:
        merge(self.heard, read(data, address[0]))

    def error_received(self, exc: Exception) -> None:
        pass  # nothing listens there


# Where everyone who knows the protocol listens.
_EVERYONE = {"mdns": "224.0.0.251", "ssdp": "239.255.255.250", "onvif": "239.255.255.250"}
_PORTS = {"mdns": 5353, "ssdp": 1900, "onvif": 3702, "snmp": 161, "ipmi": 623}


def _questions() -> dict[str, bytes]:
    return {
        "mdns": mdns_question(),
        "ssdp": SSDP_QUESTION,
        "onvif": onvif_question(),
        "snmp": SNMP_QUESTION,
        "ipmi": IPMI_QUESTION,
    }


def _ask_everyone(sock: socket.socket, interface: int, questions: dict[str, bytes]) -> None:
    """On one of the networks that this server is in. Routers do not pass it on."""
    try:
        sock.setsockopt(
            socket.IPPROTO_IP, socket.IP_MULTICAST_IF, struct.pack("4s4si", b"", b"", interface)
        )
        for key, group in _EVERYONE.items():
            sock.sendto(questions[key], (group, _PORTS[key]))
    except OSError:
        pass  # it is not in use


async def ask(
    addresses: Iterable[str], *, everyone: bool = True, only: Collection[str] = tuple(_PORTS)
) -> dict[str, Heard]:
    """Ask each of these, and with ``everyone`` also whoever listens on this server's own
    networks. Nothing is sent to an address that is not in ``addresses``. ``only``: with which
    of the protocols."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setblocking(False)
    sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 1)
    loop = asyncio.get_running_loop()
    transport, answers = await loop.create_datagram_endpoint(_Answers, sock=sock)
    try:
        questions = _questions()
        if everyone:
            for number, name in socket.if_nameindex():
                if name != "lo":
                    _ask_everyone(sock, number, questions)
        for place, address in enumerate(addresses, 1):
            for key in only:
                question = questions[key]
                transport.sendto(question, (address, _PORTS[key]))
            if place % _AT_ONCE == 0:
                await asyncio.sleep(0.05)  # not all in one burst
        await asyncio.sleep(_WAIT)
    finally:
        transport.close()
    return answers.heard
