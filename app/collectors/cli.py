"""Switches, routers and firewalls over SSH, with the commands their own systems have.

One source is one device. Which system it runs is found with commands that only show
something; then only the commands listed for that system are run (cli_systems.py). None of
them changes anything, not even how the device shows its answers: a page is turned as a
person would turn it.
"""

from __future__ import annotations

import asyncio
import re
from dataclasses import dataclass, field

import asyncssh

from app.collectors import ssh
from app.collectors.base import CollectorError, Listing, Neighbour, Observed, Part, Table
from app.collectors.networks import Port, networks
from app.collectors.products import type_of_model
from app.collectors.values import mac, real, serial_key, tells_apart

SELF = "self"
# Those whose systems are in cli_systems.py, as maker_key() writes them.
MAKERS = (
    "arista",
    "aruba",
    "cisco",
    "extreme",
    "fortinet",
    "h3c",
    "hp",
    "huawei",
    "juniper",
    "mikrotik",
    "palo",
)
_ANSWER = 60  # seconds, for one command
_QUIET = 1.5  # seconds without a word before the first prompt counts as complete
_LARGEST = 8 * 1024 * 1024
_MOST_ROWS = 5000
# What a device writes when it waits for someone to turn the page.
_MORE = re.compile(
    r"(-+ ?\(?more\b[^\n]{0,60}|<-+ ?more ?-+>|press any key to continue[^\n]{0,40}"
    r"|press <space>[^\n]{0,80}|lines \d+-\d+[^\n]{0,20})\s*$",
    re.IGNORECASE,
)
_CONTROL = re.compile(r"\x1b(?:\[[0-9;?]*[A-Za-z]|[()][A-Z0-9]|[=>78EDM])|[\x00\x07\x0e\x0f]")
_PROMPT = re.compile(r"^\S[^\n]{0,120}[>#\]$%] ?$")
# How a device says that it does not know a command, or does not allow it.
_REFUSED = re.compile(
    r"^\s*(%? ?invalid (input|command)|% ?(incomplete|unknown|unrecognized|permission|authori)"
    r"|unknown command|command fail|error: |syntax error|unrecognized command|bad command name"
    r"|permission denied|cmd exec error|.{0,40}not authorized)",
    re.IGNORECASE | re.MULTILINE,
)


@dataclass
class Card:
    """One of its ports."""

    name: str
    mac: str = ""
    up: bool = False
    # In Mb/s, or 0.
    speed: int = 0
    words: str = ""
    # Exists only in software.
    soft: bool = False
    # Each with its mask: "192.0.2.5/24".
    addresses: list[str] = field(default_factory=list)
    vlan: int = 0
    parent: str = ""


@dataclass
class Told:
    """What the commands of one system told, in the same words for all of them."""

    name: str = ""
    maker: str = ""
    model: str = ""
    serial: str = ""
    os: str = ""
    firmware: str = ""
    device_type: str = ""
    # The address that the whole device goes by.
    base: str = ""
    cards: list[Card] = field(default_factory=list)
    parts: list[Part] = field(default_factory=list)
    neighbours: list[Neighbour] = field(default_factory=list)
    vlans: dict[int, str] = field(default_factory=dict)
    # (VLAN, MAC address, port)
    seen: list[tuple[str, str, str]] = field(default_factory=list)
    # (IP address, MAC address, port)
    arp: list[tuple[str, str, str]] = field(default_factory=list)


def clean(raw: str) -> str:
    """Without colours, turned pages and what a cursor wiped out."""
    text = _CONTROL.sub("", raw).replace("\r\n", "\n")
    lines = []
    for line in text.split("\n"):
        while "\b" in line:
            line, before = re.sub(r"[^\b]\x08", "", line, count=1), line
            line = line.lstrip("\b") if line == before else line
        # What follows a carriage return is written over what was there.
        lines.append(line.rstrip("\r").rpartition("\r")[2].rstrip())
    return "\n".join(lines)


def refused(answer: str) -> bool:
    return bool(_REFUSED.search(answer[:400]))


# ---- talking to the device ----


class _Shell:
    """The device's own command line, as a person would use it."""

    def __init__(self, process: asyncssh.SSHClientProcess, where: str) -> None:
        self._process = process
        self._where = where
        self.prompt = ""

    async def start(self) -> None:
        text = ""
        while True:
            try:
                async with asyncio.timeout(_QUIET if text.strip() else ssh._CONNECT):
                    piece = await self._process.stdout.read(65536)
            except TimeoutError:
                last = clean(text).rstrip("\n").rpartition("\n")[2]
                if _PROMPT.match(last):
                    self.prompt = last.strip()
                    return
                if not text.strip() or not _MORE.search(clean(text)):
                    raise CollectorError(
                        f"{self._where} let this login in, but shows no command line."
                    ) from None
                text = ""
                self._process.stdin.write(" ")
                continue
            if not piece:
                raise CollectorError(f"{self._where} let this login in and then hung up.")
            text += piece

    async def ask(self, command: str) -> str:
        self._process.stdin.write(command + "\n")
        text, size = "", 0
        # Some systems show a state in the prompt that changes, so its start has to do.
        start = re.escape(self.prompt[:-1].split("(")[0].strip()[:40])
        done = re.compile(rf"(^|\n)\W{{0,4}}{start}[^\n]{{0,60}}[>#\]$%] ?$")
        async with asyncio.timeout(_ANSWER):
            while True:
                piece = await self._process.stdout.read(65536)
                if not piece:
                    raise asyncssh.ConnectionLost("the device hung up")
                size += len(piece)
                if size > _LARGEST:
                    raise TimeoutError
                text += piece
                tail = clean(text[-600:])
                # The command itself is repeated first, behind the prompt.
                if "\n" in text and done.search(tail) and not tail.rstrip().endswith(command):
                    break
                if turn := _MORE.search(tail):
                    text = text[: text.rfind(turn[0].strip()[:6])] + "\r"
                    self._process.stdin.write(" ")
        lines = clean(text).split("\n")
        return "\n".join(lines[1:-1] if command in lines[0] else lines[:-1])


class Answers(dict[str, str]):
    """By command: what it showed. Empty for one that was refused."""

    def __init__(self, where: str) -> None:
        super().__init__()
        self.where = where
        self.system = None
        # What stands before the place to type, which often holds the device's name.
        self.prompt = ""
        # Commands that broke off.
        self.broken: set[str] = set()

    def __missing__(self, key: str) -> str:
        return ""


class Client(ssh.Client):
    """Signs in as a computer is signed in to, with the same check of its host key."""

    def _host_key_kinds(self) -> list[str]:
        # Many devices in use know only the oldest way to prove an RSA key.
        kinds = super()._host_key_kinds()
        return [*kinds, "ssh-rsa"] if "rsa-sha2-256" in kinds else kinds

    async def _fetch(self) -> Answers:
        from app.collectors.cli_systems import QUESTIONS, SYSTEMS

        answers = Answers(self.where)
        async with await self._connect() as line:
            try:
                server = line.get_extra_info("server_version", "")
                answers.system = next(
                    (one for one in SYSTEMS if one.server and one.server in server), None
                )
                if answers.system:
                    for command in answers.system.commands:
                        found = await self._run_plain(line, command)
                        answers[command] = "" if refused(found) else found
                    return answers
                process = await line.create_process(
                    term_type="vt100", term_size=(511, 200), encoding="utf-8", errors="replace"
                )
                shell = _Shell(process, self.where)
                await shell.start()
                answers.prompt = shell.prompt.rstrip(">#$% ").split("(")[0]
                for question in QUESTIONS:
                    answers[question] = await shell.ask(question)
                    answers.system = next(
                        (one for one in SYSTEMS if one.known(answers[question])), None
                    )
                    if answers.system:
                        break
                else:
                    raise CollectorError(
                        f"{self.where} runs a system whose commands are not known here. "
                        "SNMP can read most network devices."
                    )
                for command in answers.system.commands:
                    if command in answers:
                        continue
                    try:
                        found = await shell.ask(command)
                    except TimeoutError:
                        # What comes next would be the rest of this one.
                        answers.broken |= set(answers.system.commands) - set(answers)
                        break
                    answers[command] = "" if refused(found) else found
                process.close()
                return answers
            except TimeoutError as exc:
                raise CollectorError(f"{self.where} did not finish an answer in time.") from exc
            except (OSError, asyncssh.Error) as exc:
                raise CollectorError(f"The connection to {self.where} was lost.") from exc

    async def _run_plain(self, line: asyncssh.SSHClientConnection, command: str) -> str:
        """One command without a command line, for a system that offers that."""
        async with asyncio.timeout(_ANSWER):
            done = await line.run(command, encoding="utf-8", errors="replace")
        return clean(str(done.stdout or ""))[:_LARGEST]


def connect(settings: dict, login: dict[str, str]) -> Client:
    return Client(settings, login)


def check(client: Client) -> tuple[list[tuple[str, int | None, str]], None]:
    answers = client.fetch()
    told = answers.system.read(answers)
    ports = [card for card in told.cards if not card.soft]
    found: list[tuple[str, int | None, str]] = [(answers.system.name, 1, "")]
    for what, there in (
        ("Maker, model and serial number", int(bool(told.model or told.serial))),
        ("Network ports", len(ports)),
        ("Hardware parts", len(told.parts)),
        ("Neighbours", len(told.neighbours)),
        ("VLANs", len(told.vlans)),
        ("MAC addresses seen", len(told.seen)),
        ("IP addresses seen", len(told.arp)),
    ):
        found.append((what, there, ""))
    found += [(command, None, "broke off") for command in sorted(answers.broken)]
    return found, None


def read(client: Client) -> Listing:
    answers = client.fetch()
    told = answers.system.read(answers)
    listing = Listing(scopes={""})
    listing.objects.append(observe(answers, told))
    if answers.broken:
        listing.problems.append(f"No answer in time to: {', '.join(sorted(answers.broken))}.")
        listing.complete = False
    else:
        ports = [
            Port(one.name, one.addresses, one.vlan, one.words, one.parent) for one in told.cards
        ]
        listing.objects += networks(SELF, ports, told.vlans)
    return listing


# ---- one record of it ----


def observe(answers: Answers, told: Told) -> Observed:
    name = told.name or answers.where
    found = Observed(SELF, "device", name)
    real_ports = [card for card in told.cards if not card.soft]
    macs = list(dict.fromkeys(card.mac for card in real_ports if card.mac))
    addresses = [one.split("/")[0] for card in told.cards for one in card.addresses]
    kind = told.device_type or type_of_model(answers.system.product, told.model)
    found.fields = {
        "name": name,
        "device_type": kind,
        "manufacturer": told.maker,
        "model": told.model,
        "serial_number": real(told.serial),
        "os": told.os,
        "firmware": told.firmware,
        "ip_address": ", ".join(dict.fromkeys(addresses)),
        "mac_address": told.base or ", ".join(macs),
    }
    found.identifiers = {("mac", one) for one in (told.base, *macs) if tells_apart(one, "device")}
    if serial := serial_key(told.maker, told.serial):
        found.identifiers.add(("serial", serial))
    found.parts = [part for part in told.parts if part.serial_number != told.serial]
    several = len(macs) > 1 or len(real_ports) == 1
    for card in real_ports:
        details = ", ".join(filter(None, [card.mac if several else "", card.words]))
        found.parts.append(Part(f"port:{card.name}", "port", card.name, details=details))
    found.neighbours = [one for one in told.neighbours if not one.identifiers & found.identifiers]
    found.quiet_ports = {card.name for card in told.cards if not card.up}
    if answers.broken:
        found.keep_parts |= {"port", "psu", "other", "transceiver"} - {p.kind for p in found.parts}
        found.keep_fields |= {key for key, value in found.fields.items() if not value}
        found.keep_links.add("connected_to")
    tables = [
        Table(
            "Neighbours",
            ("Port", "Neighbour", "Its port"),
            [(one.port, one.name, one.remote_port) for one in found.neighbours],
        ),
        Table(
            "Port status",
            ("Port", "State", "Speed", "Description", "MAC address"),
            [
                (one.name, "Up" if one.up else "Down", _speed(one), one.words, one.mac)
                for one in real_ports
            ],
        ),
        Table("VLANs", ("VLAN", "Name"), [(str(n), told.vlans[n]) for n in sorted(told.vlans)]),
        Table("MAC addresses seen", ("VLAN", "MAC address", "Port"), told.seen[:_MOST_ROWS]),
        Table("IP addresses seen", ("IP address", "MAC address", "Port"), told.arp[:_MOST_ROWS]),
    ]
    found.tables = [table for table in tables if table.rows]
    return found


def _speed(card: Card) -> str:
    if not (card.up and card.speed):
        return ""
    return f"{card.speed / 1000:g} Gb/s" if card.speed >= 1000 else f"{card.speed} Mb/s"


def neighbour(port: str, name: str, remote: str, *ids: str, serial: str = "") -> Neighbour | None:
    """``ids``: what it goes by, of which only MAC addresses say which device it is."""
    found = {("mac", mac(one)) for one in ids if mac(one)}
    if serial:
        found.add(("serial", serial))
    shown = name or next((value for _, value in sorted(found)), "")
    # A network card without a name for its port gives its address in that place.
    remote = "" if mac(remote) else remote
    return Neighbour(port, shown, remote, frozenset(found)) if port and shown else None
