"""Looking for devices in a network: only where it was told to, and what counts as one."""

from __future__ import annotations

import asyncio
import socket
from types import SimpleNamespace

import pytest

from app.collectors import announced, discovery
from app.collectors.base import CollectorError


@pytest.mark.parametrize(
    ("typed", "ranges"),
    [
        ("192.0.2.0/24", ["192.0.2.0/24"]),
        ("192.0.2.77/24", ["192.0.2.0/24"]),
        ("192.0.2.1", ["192.0.2.1/32"]),
        ("192.0.2.0/25, 192.0.2.128/25\n198.51.100.0/30;", ["192.0.2.0/24", "198.51.100.0/30"]),
        ("10.0.0.0/20", ["10.0.0.0/20"]),
    ],
)
def test_ranges(typed, ranges):
    assert list(map(str, discovery.parse_ranges(typed))) == ranges


@pytest.mark.parametrize(
    ("typed", "words"),
    [
        ("", "at least one"),
        ("home", "home is not a range"),
        ("192.0.2.0/33", "is not a range"),
        ("2001:db8::/64", "is not a range"),
        ("10.0.0.0/19", "more than 4096"),
        ("0.0.0.0/0", "more than 4096"),
        ("127.0.0.0/24", "not a range with devices"),
        ("224.0.0.0/24", "not a range with devices"),
    ],
)
def test_ranges_that_are_refused(typed, words):
    with pytest.raises(ValueError, match=words):
        discovery.parse_ranges(typed)
    with pytest.raises(CollectorError, match=words):
        discovery.connect({"ranges": typed}, {})


def test_only_addresses_that_answer_are_found(monkeypatch):
    asked = []

    async def knock(address: str, port: int) -> bool | None:
        asked.append(address)
        if address == "192.0.2.1":
            return port == 22
        return False if address == "192.0.2.2" and port == 443 else None

    async def name(address: str) -> str:
        return "gw.example.com" if address == "192.0.2.1" else ""

    async def no_pings() -> None:
        return None

    monkeypatch.setattr(discovery, "_knock", knock)
    monkeypatch.setattr(discovery, "_name", name)
    monkeypatch.setattr(discovery, "_open_pings", no_pings)
    listing = discovery.read(discovery.connect({"ranges": "192.0.2.0/29"}, {}))
    assert [(row.external_id, row.kind, row.name) for row in listing.objects] == [
        ("192.0.2.1", "found", "gw.example.com"),
        # Every port refused: something is there to refuse.
        ("192.0.2.2", "found", "192.0.2.2"),
    ]
    assert dict(listing.objects[0].facts)["Ports"] == "22 SSH"
    assert listing.complete and listing.status == {"pinged": False}
    assert set(asked) == {f"192.0.2.{n}" for n in range(1, 7)}


@pytest.fixture
def pretend(monkeypatch):
    """A network without traffic: what was asked for, and what answers."""
    there = SimpleNamespace(knocked=set(), asked=[], opened=[], open={}, heard={}, pages={})

    async def knock(address: str, port: int) -> bool | str | None:
        there.knocked.add((address, port))
        return there.open.get(address, {}).get(port)

    async def pings() -> None:
        return None

    async def name(address: str) -> str:
        return ""

    async def ask(addresses, *, everyone=True, only=()):
        if only:
            return {}  # for the logins, in tests/test_tries.py
        there.asked = list(addresses)
        return there.heard

    async def page(self, url: str) -> str:
        there.opened.append(url)
        return there.pages.get(url, "")

    monkeypatch.setattr(discovery, "_knock", knock)
    monkeypatch.setattr(discovery, "_open_pings", pings)
    monkeypatch.setattr(discovery, "_name", name)
    monkeypatch.setattr(discovery.announced, "ask", ask)
    monkeypatch.setattr(discovery.recognise.Looker, "page", page)
    return there


def look(ranges: str = "192.0.2.0/29", **settings) -> dict[str, dict[str, str]]:
    listing = discovery.read(discovery.connect({"ranges": ranges} | settings, {}))
    return {row.external_id: dict(row.facts) for row in listing.objects}


def test_a_source_from_before_there_was_a_choice_sends_nothing_new(pretend):
    pretend.open["192.0.2.1"] = {443: True, 22: "SSH-2.0-OpenSSH_10.0"}
    found = look()
    assert {port for _, port in pretend.knocked} == set(discovery.PORTS)
    assert not pretend.asked and not pretend.opened
    assert found["192.0.2.1"]["Ways"] == "ssh"


def test_every_way_that_fits(pretend):
    pretend.open["192.0.2.1"] = {443: True, 830: True}
    pretend.open["192.0.2.2"] = {22: "SSH-2.0-OpenSSH_10.0", 8006: True}
    pretend.pages["https://192.0.2.1:443/"] = "\n\n<title>Login | OPNsense</title>"
    pve = "\n\n<title>pve1 - Proxmox Virtual Environment</title>"
    pretend.pages["https://192.0.2.2:8006/"] = pve
    pretend.heard = {
        "192.0.2.1": announced.Heard(name="gw", says={"SNMP"}, ways={"snmp"}),
        "192.0.2.5": announced.Heard(
            name="printer", maker="Example", model="LX", says={"printing"}, ways={"ipp"}
        ),
        # Heard, but in a network that nobody asked about.
        "198.51.100.1": announced.Heard(name="other", more="http://198.51.100.1/x"),
    }
    found = look(look="full")
    assert {port for _, port in pretend.knocked} == set(discovery.MORE_PORTS)
    assert pretend.asked == ["192.0.2.1", "192.0.2.2"]
    assert not any("198.51.100" in url for url in pretend.opened)
    assert {key: facts["Ways"] for key, facts in found.items()} == {
        "192.0.2.1": "api:opnsense,netconf,snmp",
        "192.0.2.2": "kind:proxmox:8006,ssh",
        "192.0.2.5": "ipp",
    }
    assert found["192.0.2.1"]["Ports"] == "443 HTTPS, 830 NETCONF, tells of SNMP"
    printer = found["192.0.2.5"]
    assert (printer["Name"], printer["Maker"], printer["Model"]) == ("printer", "Example", "LX")
    assert printer["Ports"] == "tells of printing"


def test_quietly_no_address_is_tried(pretend):
    pretend.heard = {"10.0.0.9": announced.Heard(name="tv", more="http://10.0.0.9/about.xml")}
    pretend.pages["http://10.0.0.9/about.xml"] = (
        "server: x\n\n<root><device><friendlyName>TV</friendlyName>"
        "<manufacturer>Example</manufacturer></device></root>"
    )
    seen = [discovery.Seen("10.0.0.5", "3c:ec:ef:30:00:01", "phone", by="gw")]
    # Many more addresses than could be tried.
    found = look("10.0.0.0/8", look="quiet", seen=seen)
    assert not pretend.knocked and pretend.asked == []
    # Only the page that the device itself pointed to.
    assert pretend.opened == ["http://10.0.0.9/about.xml"]
    assert found["10.0.0.9"]["Maker"] == "Example" and found["10.0.0.9"]["Name"] == "tv"
    assert found["10.0.0.9"]["Ports"] == "Announces itself"
    assert found["10.0.0.5"]["Ports"] == "known to gw"
    rows, _ = discovery.check(discovery.connect({"ranges": "10.0.0.0/8", "look": "quiet"}, {}))
    assert "Addresses that answer" not in [row[0] for row in rows]


def test_what_others_know(pretend):
    pretend.open["192.0.2.1"] = {80: True}
    card = "3c:ec:ef:30:00:0{}".format
    seen = [
        discovery.Seen("192.0.2.1", card(1), by="switch"),
        discovery.Seen("192.0.2.1", card(1), "gw", "Example", by="firewall"),
        # A controller knows no address, but the table of the switch has it.
        discovery.Seen("", card(2), "phone", by="console"),
        discovery.Seen("192.0.2.4", card(2), by="switch"),
        discovery.Seen("", card(3), "lamp", by="console"),
        discovery.Seen("198.51.100.7", card(4), "elsewhere", by="switch"),
        # One that answers for everybody is nobody in particular.
        *(discovery.Seen(f"192.0.2.{n}", card(5), by="switch") for n in range(2, 7)),
        discovery.Seen("192.0.2.7", card(6), by="switch"),  # the broadcast address
    ]
    found = look(seen=seen)
    assert set(found) == {*(f"192.0.2.{n}" for n in range(1, 7)), card(3)}
    gateway = found["192.0.2.1"]
    assert (gateway["Name"], gateway["Maker"], gateway["MAC address"]) == ("gw", "Example", card(1))
    assert gateway["Ports"] == "80 HTTP, known to firewall and switch"
    phone = found["192.0.2.4"]
    assert (phone["Name"], phone["MAC address"]) == ("phone", card(2))
    assert found["192.0.2.3"]["MAC address"] == ""
    assert found[card(3)]["Address"] == "" and found[card(3)]["Name"] == "lamp"


def test_a_card_with_two_addresses_is_not_listed_once_more(pretend):
    card = "3c:ec:ef:30:00:01"
    seen = [
        discovery.Seen("192.0.2.1", card, by="gw"),
        discovery.Seen("192.0.2.2", card, by="gw"),
        discovery.Seen("", card, "pc", by="switch"),
    ]
    found = look(seen=seen)
    assert set(found) == {"192.0.2.1", "192.0.2.2"}
    assert {facts["Name"] for facts in found.values()} == {"pc"}


def test_ipv6_that_others_know(pretend):
    pretend.open["192.0.2.1"] = {80: True}
    card = "3c:ec:ef:30:00:0{}".format
    seen = [
        discovery.Seen("192.0.2.1", card(1), by="switch"),
        discovery.Seen("2001:db8::9", card(1), by="switch"),
        discovery.Seen("2001:db8::3eec:efff:fe30:1", card(1), by="switch"),
        # Only known with IPv6: whether it is in these ranges, nobody knows.
        discovery.Seen("2001:db8::7", card(2), "lamp", by="switch"),
        discovery.Seen("2001:db8::8", "", "core", by="switch"),
        # Its IPv4 address is in another network.
        discovery.Seen("198.51.100.7", card(3), by="switch"),
        discovery.Seen("2001:db8::5", card(3), by="switch"),
        *(discovery.Seen(f"2001:db8::a{n}", card(4), by="switch") for n in range(9)),
    ]
    found = look(seen=seen)
    assert set(found) == {"192.0.2.1", card(2), "2001:db8::8", card(4)}
    # The one that stays comes first.
    assert found["192.0.2.1"]["IPv6 addresses"] == "2001:db8::3eec:efff:fe30:1, 2001:db8::9"
    assert found[card(2)]["Address"] == "2001:db8::7" and not found[card(2)]["IPv6 addresses"]
    assert found["2001:db8::8"]["Name"] == "core"
    assert found[card(4)]["Address"] == "2001:db8::a0"
    assert found[card(4)]["IPv6 addresses"] == "2001:db8::a1, 2001:db8::a2, 2001:db8::a3"


def test_an_ssh_server_speaks_first(monkeypatch):
    async def go() -> object:
        async def serve(_, writer) -> None:
            writer.write(b"SSH-2.0-Cisco-1.25\r\n")
            await writer.drain()
            writer.close()

        async def connect(address: str, port: int):
            return await opened("127.0.0.1", server.sockets[0].getsockname()[1])

        opened = asyncio.open_connection
        async with await asyncio.start_server(serve, "127.0.0.1", 0) as server:
            monkeypatch.setattr(asyncio, "open_connection", connect)
            return await discovery._knock("192.0.2.1", 22)

    assert asyncio.run(go()) == "SSH-2.0-Cisco-1.25"


def test_knocking_on_an_open_a_closed_and_a_silent_port():
    with socket.create_server(("127.0.0.1", 0)) as server:
        port = server.getsockname()[1]
        assert asyncio.run(discovery._knock("127.0.0.1", port)) is True
    assert asyncio.run(discovery._knock("127.0.0.1", port)) is False


def test_an_answer_to_a_ping_counts_and_an_error_does_not():
    pings = discovery._Pings()
    pings.datagram_received(b"\0\0rest", ("192.0.2.1", 0))
    pings.datagram_received(b"\3\1rest", ("192.0.2.9", 0))
    assert pings.answered == {"192.0.2.1"}


def test_a_ping_has_the_right_checksum():
    sent = []
    pings = discovery._Pings()
    pings.transport = type("Out", (), {"sendto": lambda self, *what: sent.append(what)})()
    pings.send("192.0.2.1", 7)
    packet, address = sent[0]
    assert packet[0] == 8 and address == ("192.0.2.1", 0)
    # Over the whole of it, with the checksum in place, the sum comes out as nothing.
    assert discovery._checksum(packet) == 0
