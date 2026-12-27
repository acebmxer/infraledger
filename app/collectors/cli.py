"""Switches, routers and firewalls over SSH, with the commands their own systems have.

One source is one device. Which system it runs is found with commands that only show
something; then only the commands listed for that system are run (cli_systems.py). None of
them changes anything, not even how the device shows its answers: a page is turned as a
person would turn it.
"""

from __future__ import annotations

import asyncio
import re

import asyncssh

from app.collectors import equipment, recorder, ssh
from app.collectors.base import CollectorError, Listing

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
# What a device writes when it waits for someone to turn the page.
_MORE = re.compile(
    r"((?<!-)-+ ?\(?more\b[^\n]{0,60}|<-+ ?more ?-+>|press any key to continue[^\n]{0,40}"
    r"|press <space>[^\n]{0,80}|lines \d+-\d+[^\n]{0,20})\s*$",
    re.IGNORECASE,
)
_CONTROL = re.compile(r"\x1b(?:\[[0-9;?]*[A-Za-z]|[()][A-Z0-9]|[=>78EDM])|[\x00\x07\x0e\x0f]")
_PROMPT = re.compile(r"^\S[^\n]{0,120}[>#\]$%] ?$")
# How a device says that it does not know a command, or does not allow it.
_REFUSED = re.compile(
    r"^[ \t]*(%? ?invalid (input|command)|% ?(incomplete|unknown|unrecognized|permission|authori)"
    r"|unknown command|command fail|error: |syntax error|unrecognized command|bad command name"
    r"|permission denied|cmd exec error|.{0,40}not authorized)",
    re.IGNORECASE | re.MULTILINE,
)


def clean(raw: str) -> str:
    """Without colours, turned pages and what a cursor wiped out."""
    text = _CONTROL.sub("", raw).replace("\r\n", "\n")
    lines = []
    for line in text.split("\n"):
        if "\b" in line:
            left: list[str] = []
            for letter in line:
                if letter != "\b":
                    left.append(letter)
                elif left:
                    left.pop()
            line = "".join(left)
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
                if not text.strip() or not _MORE.search(clean(text[-600:])):
                    raise CollectorError(
                        f"{self._where} let this login in, but shows no command line."
                    ) from None
                text = ""
                self._process.stdin.write(" ")
                continue
            if not piece:
                raise CollectorError(f"{self._where} let this login in and then hung up.")
            text += piece
            if len(text) > _LARGEST:
                raise CollectorError(f"{self._where} does not stop writing after the sign-in.")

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
        found = "\n".join(lines[1:-1] if command in lines[0] else lines[:-1])
        recorder.note(command, found)
        return found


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

    async def greet(self) -> tuple[str, str]:
        """Only signs in: there is no question that all of them know."""
        async with await self._connect():
            return "", ""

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
        found = clean(str(done.stdout or ""))[:_LARGEST]
        recorder.note(command, found)
        return found


def connect(settings: dict, login: dict[str, str]) -> Client:
    return Client(settings, login)


def check(client: Client) -> tuple[list[tuple[str, int | None, str]], None]:
    answers = client.fetch()
    found = [(answers.system.name, 1, ""), *equipment.counts(answers.system.read(answers))]
    found += [(command, None, "broke off") for command in sorted(answers.broken)]
    return found, None


def read(client: Client) -> Listing:
    answers = client.fetch()
    broken = ", ".join(sorted(answers.broken))
    problems = [f"No answer in time to: {broken}."] if broken else []
    return equipment.listing(answers.where, answers.system.read(answers), problems, nets=not broken)
