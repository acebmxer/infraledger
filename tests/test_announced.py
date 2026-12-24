"""What devices tell to anyone who asks, and answers that are made to do harm."""

from __future__ import annotations

import asyncio
import socket
import struct
import threading

import pytest

from app.collectors import announced
from app.collectors.announced import Heard
from tests.fake_snmp import FakeSnmp

HERE = "192.0.2.9"


# ---- mDNS ----


def _name(text: str) -> bytes:
    return b"".join(bytes([len(one)]) + one.encode() for one in text.split("|")) + b"\0"


def _record(name: bytes, kind: int, data: bytes) -> bytes:
    return name + struct.pack("!2HIH", kind, 1, 120, len(data)) + data


def _answer(*records: bytes, flags: int = 0x8400) -> bytes:
    return struct.pack("!6H", 7, flags, 0, len(records), 0, 0) + b"".join(records)


def _offer(service: str, who: str, host: str, address: str, *texts: bytes) -> list[bytes]:
    full = _name(f"{who}|{service.replace('.', '|')}|local")
    return [
        _record(_name(f"{service.replace('.', '|')}|local"), 12, full),
        _record(full, 33, struct.pack("!3H", 0, 0, 631) + _name(f"{host}|local")),
        _record(full, 16, b"".join(bytes([len(one)]) + one for one in texts) or b"\0"),
        _record(_name(f"{host}|local"), 1, socket.inet_aton(address)),
    ]


def test_mdns():
    records = _offer("_ipp._tcp", "Hall Printer", "BRN01", HERE, b"ty=Example LX-10", b"note=hall")
    heard = announced.read(_answer(*records), HERE)
    assert heard == {
        HERE: Heard(name="BRN01", model="Example LX-10", says={"printing"}, ways={"ipp"})
    }


@pytest.mark.parametrize(
    ("told", "model"),
    [
        (b"model=Mac14,2", "Mac14,2"),
        (b"model=MacPro7,1@ECOLOR=226,226,224", ""),
        (b"model=MacSamba", ""),
    ],
)
def test_a_file_server_that_passes_for_a_mac(told, model):
    records = _offer("_device-info._tcp", "nas", "nas", HERE, told)
    assert announced.read(_answer(*records), HERE)[HERE].model == model


def test_mdns_for_another_device():
    """A sleeping device can have others answer for it."""
    records = _offer("_ssh._tcp", "nas", "nas", "192.0.2.40")
    assert set(announced.read(_answer(*records), HERE)) == {"192.0.2.40"}


def test_mdns_with_names_that_point_back():
    service = _name("_nut|_tcp|local")
    # The instance ends with a pointer to the service, which starts after the 12 of the head.
    data = _answer(_record(service, 12, b"\x03ups\xc0\x0c"))
    heard = announced.read(data, HERE)
    assert heard == {HERE: Heard(name="ups", says={"UPS units"}, ways={"kind:nut"})}


@pytest.mark.parametrize(
    "data",
    [
        b"",
        b"\0",
        b"0\x82\xff\xff",
        b"0\x03\x02\x01\x03",
        b"<not xml",
        b"\x06\x00\xff",
        b"\x06\x00\xff\x07" + bytes(12),
        # A name that points at itself.
        struct.pack("!6H", 7, 0x8400, 0, 1, 0, 0) + b"\xc0\x0c" + bytes(10),
        # More records than there are.
        struct.pack("!6H", 7, 0x8400, 0, 60000, 0, 0),
        # A question, not an answer.
        announced.mdns_question(),
        _answer(*_offer("_ssh._tcp", "x", "x", HERE), flags=0),
        _answer(*_offer("_unknown._tcp", "x", "x", HERE)),
    ],
)
def test_nonsense_is_nothing(data):
    assert announced.read(data, HERE) == {}


def test_the_question_asks_for_every_service():
    data = announced.mdns_question()
    assert struct.unpack("!6H", data[:12])[2] == len(announced.SERVICES)
    at, asked = 12, []
    while at < len(data):
        labels, at = announced._labels(data, at)
        assert struct.unpack("!2H", data[at : at + 4]) == (12, 1)
        asked.append(".".join(labels[:2]))
        at += 4
    assert asked == list(announced.SERVICES)


# ---- UPnP ----


def _ssdp(where: str) -> bytes:
    return f"HTTP/1.1 200 OK\r\nST: upnp:rootdevice\r\nLocation: {where}\r\n\r\n".encode()


def test_upnp():
    heard = announced.read(_ssdp(f"http://{HERE}:49152/about.xml"), HERE)[HERE]
    assert heard.says == {"UPnP"} and heard.more == f"http://{HERE}:49152/about.xml"
    page = b"""<?xml version="1.0"?><root xmlns="urn:schemas-upnp-org:device-1-0"><device>
        <friendlyName>Living  room</friendlyName><manufacturer>Example</manufacturer>
        <modelName>TV 1</modelName></device></root>"""
    announced.read_upnp(page, heard)
    assert (heard.name, heard.maker, heard.model) == ("Living room", "Example", "TV 1")
    announced.read_upnp(b"not xml", heard)
    announced.read_upnp(b"", heard)


@pytest.mark.parametrize(
    "where",
    [
        "http://192.0.2.1/about.xml",
        "http://192.0.2.91/about.xml",
        f"http://{HERE}@192.0.2.1/x",
        f"http://{HERE}.example.com/x",
        "http://127.0.0.1:5432/",
        "file:///etc/passwd",
        f"https://{HERE}/x",
        "",
    ],
)
def test_upnp_leads_to_no_other_place(where):
    assert announced.read(_ssdp(where), HERE)[HERE].more == ""


# ---- cameras, management boards, SNMP ----


def test_onvif():
    head = '<e:Envelope xmlns:e="http://www.w3.org/2003/05/soap-envelope" xmlns:d="urn:d"><e:Body>'
    camera = f"""{head}<d:ProbeMatch><d:Types>dn:NetworkVideoTransmitter</d:Types><d:Scopes>
        onvif://www.onvif.org/name/Front%20door onvif://www.onvif.org/hardware/CAM-4
        </d:Scopes></d:ProbeMatch></e:Body></e:Envelope>"""
    heard = announced.read(camera.encode(), HERE)
    assert heard == {HERE: Heard(name="Front door", model="CAM-4", says={"ONVIF"}, ways={"onvif"})}
    printer = f"{head}<d:Types>wprt:PrintDeviceType</d:Types></e:Body></e:Envelope>"
    assert announced.read(printer.encode(), HERE) == {}


def test_a_management_board():
    head = bytes.fromhex("0600ff06000011be40000010000011be00000000")
    assert announced.read(head + b"\x81" + bytes(7), HERE)[HERE].ways == {"ipmi"}
    # It answers, but knows no IPMI.
    assert announced.read(head + b"\x01" + bytes(7), HERE) == {}


def _report(own: bytes) -> bytes:
    def item(kind: int, data: bytes) -> bytes:
        return bytes([kind, len(data)]) + data

    user = item(0x30, item(4, own) + item(2, b"\1") + item(2, b"\1"))
    rest = item(0x30, item(2, b"\1")) + item(4, user) + item(0x30, b"")
    return item(0x30, item(2, b"\3") + rest)


def test_the_id_of_an_snmp_device():
    cisco = bytes.fromhex("80000009" + "03" + "3cecef100000")
    heard = announced.read(_report(cisco), HERE)[HERE]
    assert (heard.maker, heard.card, heard.ways) == ("Cisco", "3c:ec:ef:10:00:00", {"snmp"})
    # Of a maker that is not known, and made up by hand.
    other = announced.read(_report(bytes.fromhex("800fffff" + "04") + b"box"), HERE)[HERE]
    assert (other.maker, other.card) == ("", "") and other.ways == {"snmp"}


# ---- asking ----


def test_a_real_snmp_device_understands_the_question(monkeypatch):
    fake = FakeSnmp("switch-cisco")
    try:
        monkeypatch.setitem(announced._PORTS, "snmp", fake.port)
        heard = asyncio.run(announced.ask(["127.0.0.1"], everyone=False))
    finally:
        fake.close()
    assert heard["127.0.0.1"].ways == {"snmp"}


def test_asking_one_address(monkeypatch):
    monkeypatch.setattr(announced, "_WAIT", 0.3)
    got = {}
    sockets = {}
    for key in announced._PORTS:
        sockets[key] = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sockets[key].bind(("127.0.0.1", 0))
        sockets[key].settimeout(5)
        monkeypatch.setitem(announced._PORTS, key, sockets[key].getsockname()[1])
    replies = {
        "ssdp": _ssdp("http://127.0.0.1/x"),
        "mdns": _answer(*_offer("_ssh._tcp", "box", "box", "127.0.0.1")),
    }

    def answer(key: str) -> None:
        got[key], sender = sockets[key].recvfrom(2000)
        sockets[key].sendto(replies.get(key, b"what?"), sender)

    threads = [threading.Thread(target=answer, args=(key,)) for key in sockets]
    for one in threads:
        one.start()
    heard = asyncio.run(announced.ask(["127.0.0.1"], everyone=False))
    for one in threads:
        one.join()
    for one in sockets.values():
        one.close()
    assert set(got) == set(announced._PORTS)
    assert heard["127.0.0.1"].says == {"UPnP", "SSH"}
    assert heard["127.0.0.1"].name == "box"


def test_asking_everyone_on_every_network(monkeypatch):
    sent, chosen = [], []

    class Out:
        def setsockopt(self, *what) -> None:
            number = struct.unpack("4s4si", what[2])[2]
            if number == 3:
                raise OSError("not in use")
            chosen.append(number)

        def sendto(self, data: bytes, where: tuple[str, int]) -> None:
            sent.append((chosen[-1], *where))

    for number in (2, 3, 4):
        announced._ask_everyone(Out(), number, announced._questions())
    everyone = [("224.0.0.251", 5353), ("239.255.255.250", 1900), ("239.255.255.250", 3702)]
    assert sent == [(number, *where) for number in (2, 4) for where in everyone]
