"""What answers in the address ranges an admin entered, and nowhere else.

A ping and a try at a few common TCP ports, both without a login. A port that refuses
also proves that something is there. What answers neither stays unseen.
"""

from __future__ import annotations

import asyncio
import ipaddress
import socket
import struct
from collections.abc import Iterable
from typing import Any

from app.collectors.base import CollectorError, Listing, Observed

MOST_ADDRESSES = 4096
# Port: what usually answers there.
PORTS = {
    22: "SSH",
    53: "DNS",
    80: "HTTP",
    135: "Windows",
    139: "Windows sharing",
    443: "HTTPS",
    445: "Windows sharing",
    3389: "Remote desktop",
    5000: "HTTP",
    8006: "HTTPS",
    8080: "HTTP",
    8443: "HTTPS",
    9100: "Printing",
}
_AT_ONCE = 64
_WAIT = 1.0
_PINGS = 2


def parse_ranges(raw: str) -> list[ipaddress.IPv4Network]:
    """The ranges of a form, or ValueError with words for the person."""
    found = []
    for piece in raw.replace("\n", ",").replace(";", ",").split(","):
        piece = piece.strip()
        if not piece:
            continue
        try:
            found.append(ipaddress.IPv4Network(piece, strict=False))
        except ValueError as exc:
            raise ValueError(f"{piece} is not a range like 192.0.2.0/24.") from exc
    if not found:
        raise ValueError("Enter at least one range, like 192.0.2.0/24.")
    found = list(ipaddress.collapse_addresses(found))
    for network in found:
        if network.is_multicast or network.is_loopback or network.is_unspecified:
            raise ValueError(f"{network} is not a range with devices.")
    if sum(network.num_addresses for network in found) > MOST_ADDRESSES:
        raise ValueError(f"That is more than {MOST_ADDRESSES} addresses. Use smaller ranges.")
    return found


def _hosts(networks: Iterable[ipaddress.IPv4Network]) -> list[str]:
    # /31 and /32 have no network and broadcast address, and hosts() knows.
    return [str(address) for network in networks for address in network.hosts()]


# ---- ping ----


def _checksum(data: bytes) -> int:
    total = sum(struct.unpack(f"!{len(data) // 2}H", data))
    total = (total >> 16) + (total & 0xFFFF)
    return ~(total + (total >> 16)) & 0xFFFF


class _Pings(asyncio.DatagramProtocol):
    """Echo requests from a socket that needs no extra rights, where the system allows it."""

    def __init__(self) -> None:
        self.answered: set[str] = set()

    def connection_made(self, transport: asyncio.DatagramTransport) -> None:
        self.transport = transport

    def datagram_received(self, data: bytes, address: tuple[str, int]) -> None:
        # Type 0 is an answer; "cannot be reached" comes from a router, not from there.
        if data[:1] == b"\0":
            self.answered.add(address[0])

    def error_received(self, exc: Exception) -> None:
        pass

    def send(self, address: str, number: int) -> None:
        # The system fills in the identifier.
        head = struct.pack("!BBHHH", 8, 0, 0, 0, number)
        body = b"InfraLedger looks who is there.."
        packet = head[:2] + struct.pack("!H", _checksum(head + body)) + head[4:] + body
        self.transport.sendto(packet, (address, 0))


async def _open_pings() -> _Pings | None:
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_ICMP)
    except OSError:
        return None
    sock.setblocking(False)
    loop = asyncio.get_running_loop()
    _, pings = await loop.create_datagram_endpoint(_Pings, sock=sock)
    return pings


# ---- one address ----


async def _knock(address: str, port: int) -> bool | None:
    """True when it is open, False when it is refused, None without any answer."""
    try:
        async with asyncio.timeout(_WAIT):
            _, writer = await asyncio.open_connection(address, port)
    except ConnectionRefusedError:
        return False
    except (OSError, TimeoutError):
        return None
    writer.close()
    return True


async def _name(address: str) -> str:
    """Its name in DNS, if it has one."""
    loop = asyncio.get_running_loop()
    try:
        async with asyncio.timeout(3):
            name, _ = await loop.getnameinfo((address, 0), socket.NI_NAMEREQD)
    except (OSError, TimeoutError):
        return ""
    return name


# ---- the collector ----


class Client:
    def __init__(self, settings: dict[str, Any]) -> None:
        self._networks = parse_ranges(settings["ranges"])

    def __enter__(self) -> Client:
        return self

    def __exit__(self, *_: object) -> None:
        pass

    def look(self) -> tuple[list[tuple[str, list[int], str]], bool]:
        """(address, open ports, name) of everything that answers, and whether ping works."""
        return asyncio.run(self._look())

    async def _look(self):
        everyone = _hosts(self._networks)
        pings = await _open_pings()
        if pings:
            for number in range(_PINGS):
                for place, address in enumerate(everyone):
                    pings.send(address, number)
                    if place % _AT_ONCE == 0:
                        await asyncio.sleep(0.02)  # not all in one burst
                await asyncio.sleep(_WAIT)
            pings.transport.close()
        answered = pings.answered if pings else set()
        slots = asyncio.Semaphore(_AT_ONCE)

        async def one(address: str) -> tuple[str, list[int], str] | None:
            async with slots:
                knocks = await asyncio.gather(*(_knock(address, port) for port in PORTS))
                there = address in answered or any(knock is not None for knock in knocks)
                if not there:
                    return None
                open_ports = [p for p, knock in zip(PORTS, knocks, strict=True) if knock]
                return address, open_ports, await _name(address)

        found = await asyncio.gather(*(one(address) for address in everyone))
        return [row for row in found if row], pings is not None


def connect(settings: dict, login: dict[str, str]) -> Client:
    try:
        return Client(settings)
    except ValueError as exc:
        raise CollectorError(str(exc)) from exc


def check(client: Client) -> tuple[list[tuple[str, int | None, str]], None]:
    found, pinged = client.look()
    ping = ("Ping", int(pinged) or None, "" if pinged else "not allowed in this container")
    return [("Addresses that answer", len(found), ""), ping], None


def read(client: Client) -> Listing:
    found, pinged = client.look()
    listing = Listing(scopes={""})
    for address, ports, name in found:
        facts = [("Ports", ", ".join(f"{port} {PORTS[port]}" for port in ports)), ("Name", name)]
        listing.objects.append(Observed(address, "found", name or address, facts=facts))
    listing.status = {"pinged": pinged}
    return listing
