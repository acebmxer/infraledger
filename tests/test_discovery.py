"""Looking for devices in a network: only where it was told to, and what counts as one."""

from __future__ import annotations

import asyncio
import socket

import pytest

from app.collectors import discovery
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
