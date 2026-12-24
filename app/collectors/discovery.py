"""What is in the address ranges an admin entered, and nowhere else.

An admin chooses how it looks (``LOOKS``). Trying an address is a ping and a try at common
TCP ports, both without a login. A port that refuses also proves that something is there.
What the other sources know of the ranges is always added, which costs no traffic.
"""

from __future__ import annotations

import asyncio
import ipaddress
import socket
import struct
from collections import Counter
from collections.abc import Iterable
from dataclasses import dataclass, field
from typing import Any

from app.collectors import announced, recognise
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
# And with these, to see how it can be read.
MORE_PORTS = PORTS | {
    389: "Directory (LDAP)",
    631: "Printing (IPP)",
    830: "NETCONF",
    2375: "Docker",
    3493: "UPS (NUT)",
    5001: "HTTPS",
    5985: "Windows (WinRM)",
    5986: "Windows (WinRM)",
    6443: "Kubernetes",
}
# How to look. A source from before there was a choice has none, and stays with "search".
LOOKS = {
    "full": "Try every address, and see how each can be read",
    "search": "Try every address, and nothing more",
    "quiet": "Try no address: list what others know and what announces itself",
}
_AT_ONCE = 64
_CONNECTIONS = 512
_WAIT = 1.0
_PINGS = 2
# A router can answer for addresses that are not its own.
_MOST_PER_CARD = 4


@dataclass(frozen=True)
class Seen:
    """What another source knows about something in a network (app/known.py)."""

    # Either of these two can be empty.
    address: str
    card: str
    name: str = ""
    maker: str = ""
    # The source.
    by: str = ""


@dataclass
class Host:
    address: str
    ports: list[int] = field(default_factory=list)
    name: str = ""
    maker: str = ""
    model: str = ""
    card: str = ""
    # It answered when it was tried.
    answered: bool = False
    # What its SSH server says first.
    greeting: str = ""
    says: set[str] = field(default_factory=set)
    ways: set[str] = field(default_factory=set)
    by: set[str] = field(default_factory=set)

    def words(self) -> str:
        """Why it is on the list."""
        found = [f"{port} {MORE_PORTS[port]}" for port in self.ports]
        if self.answered and not found:
            found.append("Only ping")
        if self.says:
            found.append(f"tells of {' and '.join(sorted(self.says, key=str.lower))}")
        if self.by:
            found.append(f"known to {' and '.join(sorted(self.by, key=str.lower))}")
        return ", ".join(found) or "Announces itself"


def parse_ranges(raw: str, look: str = "search") -> list[ipaddress.IPv4Network]:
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
    size = sum(network.num_addresses for network in found)
    if look != "quiet" and size > MOST_ADDRESSES:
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


async def _knock(address: str, port: int) -> bool | str | None:
    """True when it is open, False when it is refused, None without any answer. An SSH
    server speaks first: then what it said."""
    try:
        async with asyncio.timeout(_WAIT):
            reader, writer = await asyncio.open_connection(address, port)
    except ConnectionRefusedError:
        return False
    except (OSError, TimeoutError):
        return None
    try:
        if port == 22:
            async with asyncio.timeout(_WAIT):
                return (await reader.read(200)).decode("ascii", "replace").strip() or True
    except (OSError, TimeoutError):
        pass
    finally:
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
        self.how = settings.get("look", "search")
        self._networks = parse_ranges(settings["ranges"], self.how)
        self._seen: list[Seen] = settings.get("seen", [])

    def __enter__(self) -> Client:
        return self

    def __exit__(self, *_: object) -> None:
        pass

    def look(self) -> tuple[list[Host], bool | None]:
        """Everything that was found, and whether ping works. None when nothing was tried."""
        return asyncio.run(self._look())

    def _inside(self, address: str) -> bool:
        try:
            one = ipaddress.IPv4Address(address)
        except ValueError:
            return False
        return any(
            one in net
            and (net.prefixlen > 30 or one not in (net.network_address, net.broadcast_address))
            for net in self._networks
        )

    async def _look(self) -> tuple[list[Host], bool | None]:
        tried, pinged = ([], None) if self.how == "quiet" else await self._try_all()
        hosts = {host.address: host for host in tried}
        if self.how != "search":
            heard = await announced.ask(sorted(hosts))
            await self._add_heard(hosts, heard)
        self._add_seen(hosts)
        if self.how == "full":
            await self._look_at_pages(hosts)
        for host in hosts.values():
            host.ways = recognise.ways(host.ports, host.greeting, host.maker, host.ways)
        slots = asyncio.Semaphore(_AT_ONCE)

        async def named(host: Host) -> None:
            async with slots:
                host.name = await _name(host.address) or host.name

        await asyncio.gather(
            *(named(host) for host in hosts.values() if self._inside(host.address))
        )
        return list(hosts.values()), pinged

    # -- trying addresses --

    async def _try_all(self) -> tuple[list[Host], bool]:
        everyone = _hosts(self._networks)
        ports = MORE_PORTS if self.how == "full" else PORTS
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
        slots, open_ones = asyncio.Semaphore(_AT_ONCE), asyncio.Semaphore(_CONNECTIONS)

        async def knock(address: str, port: int) -> bool | str | None:
            async with open_ones:
                return await _knock(address, port)

        async def one(address: str) -> Host | None:
            async with slots:
                knocks = await asyncio.gather(*(knock(address, port) for port in ports))
            if address not in answered and all(one is None for one in knocks):
                return None
            told = dict(zip(ports, knocks, strict=True))
            greeting = told.get(22)
            return Host(
                address,
                [port for port, one in told.items() if one],
                answered=True,
                greeting=greeting if isinstance(greeting, str) else "",
            )

        found = await asyncio.gather(*(one(address) for address in everyone))
        return [host for host in found if host], pings is not None

    async def _look_at_pages(self, hosts: dict[str, Host]) -> None:
        looker, slots = recognise.Looker(), asyncio.Semaphore(_AT_ONCE)

        async def one(host: Host) -> None:
            async with slots:
                host.ways |= await looker.ways(host.address, host.ports)

        try:
            await asyncio.gather(*(one(host) for host in hosts.values() if host.ports))
        finally:
            await looker.close()

    # -- what is known without that --

    async def _add_heard(self, hosts: dict[str, Host], heard: dict[str, announced.Heard]) -> None:
        looker = recognise.Looker()
        heard = {address: one for address, one in heard.items() if self._inside(address)}

        async def ask_more(one: announced.Heard) -> None:
            announced.read_upnp(await looker.raw(one.more), one)

        try:
            await asyncio.gather(*(ask_more(one) for one in heard.values() if one.more))
            for address, one in heard.items():
                host = hosts.setdefault(address, Host(address))
                host.name, host.maker, host.model = one.name, one.maker, one.model
                host.card, host.says, host.ways = one.card, one.says, set(one.ways)
        finally:
            await looker.close()

    def _add_seen(self, hosts: dict[str, Host]) -> None:
        """What other sources know. Something without an address counts too, because it
        may well be in these ranges."""
        places: dict[str, set[str]] = {}
        for one in self._seen:
            if one.address and one.card:
                places.setdefault(one.card, set()).add(one.address)
        often = Counter({card: len(all_of_it) for card, all_of_it in places.items()})
        for one in self._seen:
            card = one.card if often[one.card] <= _MOST_PER_CARD else ""
            # Known by its card alone: it is wherever another source saw that card.
            for address in [one.address] if one.address else places.get(card, {""}):
                if address and not self._inside(address) or not (address or card):
                    continue
                host = hosts.setdefault(address or card, Host(address))
                host.card = host.card or card
                host.name, host.maker = host.name or one.name, host.maker or one.maker
                host.by |= {one.by} - {""}


def connect(settings: dict, login: dict[str, str]) -> Client:
    try:
        return Client(settings)
    except ValueError as exc:
        raise CollectorError(str(exc)) from exc


def check(client: Client) -> tuple[list[tuple[str, int | None, str]], None]:
    found, pinged = client.look()
    rows: list[tuple[str, int | None, str]] = []
    if pinged is not None:
        rows.append(("Addresses that answer", sum(host.answered for host in found), ""))
        problem = "" if pinged else "not allowed in this container"
        rows.append(("Ping", int(pinged) or None, problem))
    if client.how != "search":
        rows.append(("Devices that tell about themselves", sum(bool(h.says) for h in found), ""))
        rows.append(("Devices with a way to read them", sum(bool(h.ways) for h in found), ""))
    rows.append(("Devices that other sources know of", sum(bool(h.by) for h in found), ""))
    return rows, None


def read(client: Client) -> Listing:
    found, pinged = client.look()
    listing = Listing(scopes={""})
    for host in found:
        facts = [
            ("Ports", host.words()),
            ("Name", host.name),
            ("Address", host.address),
            ("MAC address", host.card),
            ("Maker", host.maker),
            ("Model", host.model),
            ("Ways", ",".join(sorted(host.ways))),
        ]
        key = host.address or host.card
        listing.objects.append(Observed(key, "found", host.name or key, facts=facts))
    listing.status = {"pinged": pinged}
    return listing
