"""Network equipment over NETCONF: the standard data models over SSH.

One source is one device. The host key is checked as for a computer (ssh.py). The only
operations sent are ``get``, the closing of the session, and commands that show something:
Junos and Comware have models of their own, but take the commands of their command line here
as well, which are read already (cli_systems.py).
"""

from __future__ import annotations

import asyncio
import re
from typing import Any
from xml.etree import ElementTree
from xml.etree.ElementTree import Element
from xml.sax.saxutils import escape

import asyncssh

from app.collectors import cli, cli_systems, recorder, restconf, yang
from app.collectors.base import CollectorError
from app.collectors.web import Unavailable

_BASE = "urn:ietf:params:xml:ns:netconf:base:1.0"
_CHUNKED = "urn:ietf:params:netconf:base:1.1"
_END = b"]]>]]>"
_HELLO = (
    f'<?xml version="1.0" encoding="UTF-8"?><hello xmlns="{_BASE}"><capabilities>'
    f"<capability>urn:ietf:params:netconf:base:1.0</capability><capability>{_CHUNKED}"
    "</capability></capabilities></hello>"
)
# A word in what a device says it can do, for the systems that take commands, and how.
_TYPED = {
    "xml.juniper.net/netconf/junos": ("Junos", '<command format="text">{}</command>'),
    "h3c.com/netconf": ("Comware", "<CLI><Execution>{}</Execution></CLI>"),
    "hp.com/netconf": ("Comware", "<CLI><Execution>{}</Execution></CLI>"),
}
_ANSWER = 120  # seconds, for one answer
_LARGEST = 64 * 1024 * 1024
# What these say is about the question: the device has no such thing.
_NOT_THERE = ("unknown-element", "unknown-namespace", "operation-not-supported", "data-missing")


class _Broken(Exception):
    """What came is not NETCONF."""


class _Session:
    def __init__(self, process: asyncssh.SSHClientProcess) -> None:
        self._process = process
        self._left = b""
        self._chunked = False
        self._number = 0
        self.capabilities: list[str] = []

    async def start(self) -> None:
        self._process.stdin.write(_HELLO.encode() + _END)
        async with asyncio.timeout(_ANSWER):
            hello = _parsed(await self._until(_END))
        self.capabilities = [
            (one.text or "").strip() for one in hello.iter() if _local(one.tag) == "capability"
        ]
        if _local(hello.tag) != "hello" or not self.capabilities:
            raise _Broken
        self._chunked = _CHUNKED in self.capabilities

    async def _more(self) -> None:
        piece = await self._process.stdout.read(262_144)
        if not piece:
            raise asyncssh.ConnectionLost("the device hung up")
        self._left += piece
        if len(self._left) > _LARGEST:
            raise _Broken

    async def _until(self, end: bytes) -> bytes:
        looked = 0
        while (at := self._left.find(end, looked)) < 0:
            looked = max(len(self._left) - len(end), 0)
            await self._more()
        found, self._left = self._left[:at], self._left[at + len(end) :]
        return found

    async def _take(self, size: int) -> bytes:
        while len(self._left) < size:
            await self._more()
        found, self._left = self._left[:size], self._left[size:]
        return found

    async def _message(self) -> bytes:
        if not self._chunked:
            return await self._until(_END)
        pieces, whole = [], 0
        while True:
            await self._until(b"\n#")
            size = await self._until(b"\n")
            if size == b"#":
                return b"".join(pieces)
            if not re.fullmatch(rb"[1-9]\d{0,9}", size) or (whole := whole + int(size)) > _LARGEST:
                raise _Broken
            pieces.append(await self._take(int(size)))

    async def ask(self, words: str) -> Element:
        self._number += 1
        question = f'<rpc message-id="{self._number}" xmlns="{_BASE}">{words}</rpc>'.encode()
        if self._chunked:
            self._process.stdin.write(b"\n#%d\n%s\n##\n" % (len(question), question))
        else:
            self._process.stdin.write(question + _END)
        async with asyncio.timeout(_ANSWER):
            answer = await self._message()
        recorder.note(words, answer.decode("utf-8", "replace"))
        return _parsed(answer)


def _parsed(raw: bytes) -> Element:
    try:
        return ElementTree.fromstring(raw.strip())
    except ElementTree.ParseError as exc:
        raise _Broken from exc


def _local(tag: object) -> str:
    return str(tag).rpartition("}")[2]


def _tree(node: Element) -> Any:
    """As the JSON of RESTCONF has it, but with every value as text."""
    if not len(node):
        return (node.text or "").strip()
    found: dict[str, list[Any]] = {}
    for one in node:
        found.setdefault(_local(one.tag), []).append(_tree(one))
    return {name: ones if len(ones) > 1 else ones[0] for name, ones in found.items()}


def _question(place: yang.Place) -> str:
    inner = "".join(f"<{name}/>" for name in place.only)
    inner = f"<network-instance>{inner}</network-instance>" if inner else ""
    for name in reversed(place.path[1:]):
        inner = f"<{name}>{inner}</{name}>"
    top = place.path[0]
    asked = f'<{top} xmlns="{place.namespace}">{inner}</{top}>'
    return f'<get><filter type="subtree">{asked}</filter></get>'


def _answered(reply: Element, path: tuple[str, ...]) -> Any:
    data = next((one for one in reply if _local(one.tag) == "data"), None)
    if data is not None and len(data):
        return yang.at(_tree(data), *path)
    for error in (one for one in reply if _local(one.tag) == "rpc-error"):
        about = _tree(error)
        tag = yang.word(about, "error-tag")
        if yang.word(about, "error-severity") == "warning" or tag in _NOT_THERE:
            continue
        if tag == "access-denied":
            raise Unavailable("the login may not read it")
        words = " ".join(yang.word(about, "error-message").split())
        raise Unavailable(words[:200].rstrip(".") or tag or "the device gave an error")
    return None


class _Answered:
    """For yang.ask(), which asks one thing after the other."""

    def __init__(self, session: _Session, loop: asyncio.AbstractEventLoop) -> None:
        self._session, self._loop = session, loop
        found = (re.search(r"[?&]module=([^&]+)", one) for one in session.capabilities)
        self.modules = {one[1] for one in found if one}

    def get(self, place: yang.Place) -> Any:
        waiting = asyncio.run_coroutine_threadsafe(self._session.ask(_question(place)), self._loop)
        return _answered(waiting.result(), place.path)


class Client(cli.Client):
    """Signs in as the command line does, with the same check of the host key."""

    async def _fetch(self) -> yang.Read:
        async with await self._connect() as line:
            try:
                process = await line.create_process(subsystem="netconf", encoding=None)
                session = _Session(process)
                await session.start()
                can = " ".join(session.capabilities)
                if typed := next((how for sign, how in _TYPED.items() if sign in can), None):
                    found = await self._typed(session, *typed)
                else:
                    answered = _Answered(session, asyncio.get_running_loop())
                    found = await asyncio.to_thread(yang.ask, answered)
                await session.ask("<close-session/>")
            except TimeoutError as exc:
                raise CollectorError(f"{self.where} did not finish an answer in time.") from exc
            except (_Broken, asyncssh.ChannelOpenError) as exc:
                raise CollectorError(
                    f"{self.where} let this login in, but does not speak NETCONF there. Check "
                    "that NETCONF is turned on, and the port."
                ) from exc
            except (OSError, asyncssh.Error) as exc:
                raise CollectorError(f"The connection to {self.where} was lost.") from exc
        return restconf.checked(self.where, "NETCONF", found)

    async def _typed(self, session: _Session, name: str, how: str) -> yang.Read:
        system = next(one for one in cli_systems.SYSTEMS if one.name == name)
        answers = cli.Answers(self.where)
        for command in system.commands:
            reply = await session.ask(how.format(escape(command.removesuffix(" | no-more"))))
            shown = cli.clean(
                "\n".join(
                    "".join(one.itertext())
                    for one in reply.iter()
                    if _local(one.tag) in ("output", "Execution")
                )
            )
            # Comware repeats the command first, behind the name of the device.
            if repeated := re.match(rf"\s*<([^<>\n]+)> *{re.escape(command)} *\n", shown):
                answers.prompt, shown = repeated[1], shown[repeated.end() :]
            answers[command] = "" if cli.refused(shown) else shown
        found = yang.Read(system.read(answers))
        found.used = [name] if found.told.firmware else []
        return found


def connect(settings: dict, login: dict[str, str]) -> Client:
    return Client(settings, login)


# Both give the same record of the same models.
check, read = restconf.check, restconf.read
