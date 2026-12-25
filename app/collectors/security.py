"""How a Linux computer can be signed in to, what its firewall lets in and who may do what as
root: from the files that say so, and not from what the kernel has loaded now, because Docker
and others add rules of their own to that all the time.
"""

from __future__ import annotations

import fnmatch
import hashlib
import re
from collections import Counter
from collections.abc import Iterable, Iterator
from xml.etree import ElementTree
from xml.etree.ElementTree import Element

from app.collectors.base import Part

# Must stay word for word what docs/ssh.md allows for sudo. It has nothing in it that sudo
# reads as a pattern. Private keys are in /etc/ssh too, so that folder itself is not named.
COMMAND = (
    "grep -rI . /etc/sudoers /etc/sudoers.d /etc/ssh/sshd_config /etc/ssh/sshd_config.d "
    "/etc/default/ufw /etc/ufw /etc/firewalld /etc/firewalld/firewalld.conf /etc/iptables "
    "/etc/nftables.conf /etc/nftables /etc/sysconfig/iptables /etc/sysconfig/ip6tables "
    "/etc/sysconfig/nftables.conf"
)
# grep says 2 when some of these are not there, which is so on every computer, and 1 when it
# found nothing at all. sudo says 1 when it refuses.
ANSWERED = (0, 2)

KINDS = ("ssh", "firewall", "sudo")
# (file, name, value)
_Row = tuple[str, str, str]
_LINE = re.compile(r"(/etc/[^:]+):(.*)")
_DENIED = re.compile(r"grep: (/etc/.+): Permission denied")
_LEFT_BEHIND = re.compile(r"(~|\.(old|bak|orig|swp|rpmsave|rpmnew|ucf-\w+|dpkg-\w+|apk-new))$")


def read(out: str, root: bool) -> dict[str, list[Part] | None]:
    """The parts of each of KINDS, or None for what could not all be read."""
    files: dict[str, list[str]] = {}
    denied: list[str] = []
    for line in out.splitlines():
        if told := _LINE.match(line):
            files.setdefault(told[1], []).append(told[2])
        elif refused := _DENIED.match(line):
            denied.append(refused[1])
    files = {name: lines for name, lines in files.items() if not _LEFT_BEHIND.search(name)}
    closed = {_kind(name) for name in denied}
    if not files and not root:
        closed = set(KINDS)
    found: dict[str, list[Part] | None] = {}
    for kind, rows in (("ssh", _ssh), ("firewall", _firewall), ("sudo", _sudo)):
        mine = {name: lines for name, lines in files.items() if _kind(name) == kind}
        found[kind] = None if kind in closed else _parts(kind, rows(mine))
    return found


def _kind(file: str) -> str:
    if file.startswith("/etc/sudoers"):
        return "sudo"
    return "ssh" if file.startswith("/etc/ssh/") else "firewall"


def _parts(kind: str, rows: Iterable[_Row]) -> list[Part]:
    """What is there once goes by its name, so that another value of it is a change. Of
    several with one name, each goes by its value too."""
    rows = list(rows)
    often = Counter((file, name) for file, name, _ in rows)
    found: dict[str, Part] = {}
    for file, name, value in rows:
        own = (file, name) if often[file, name] == 1 else (file, name, value)
        key = f"{kind}:{hashlib.sha256(repr(own).encode()).hexdigest()[:24]}"
        found.setdefault(key, Part(key, kind, name, value, details=file))
    return list(found.values())


def _words(line: str) -> str:
    return " ".join(line.split())


# ---- SSH ----


def _ssh(files: dict[str, list[str]]) -> Iterator[_Row]:
    for file, lines in files.items():
        within = ""
        for line in lines:
            name, _, value = _words(line).replace("=", " ", 1).partition(" ")
            if not name or name.startswith("#"):
                continue
            if name.lower() == "match":
                # What follows is only for these, up to the next one.
                within = "" if value.lower() == "all" else f" ({value})"
            else:
                yield file, name + within, value.strip()


# ---- sudo ----

_WHO = r'(?:\\.|"[^"]*"|[^\s\\",])+'
_RULE = re.compile(rf"({_WHO}(?:\s*,\s*{_WHO})*)\s+(.+)")


def _sudo(files: dict[str, list[str]]) -> Iterator[_Row]:
    for file, lines in files.items():
        folder, _, own = file.rpartition("/")
        if folder != "/etc" and "." in own:
            continue  # sudo skips these as well
        whole = re.sub(r"\\\n", " ", "\n".join(lines))
        for line in map(_words, whole.splitlines()):
            # "#include" and "#1000", for a user by number, are no remarks.
            if re.match(r"#(?!\d)|[@#]include", line) or not line:
                continue
            if alias := re.match(r"(\w+_Alias \w+) ?= ?(.*)", line):
                yield file, alias[1], alias[2]
            elif rule := _RULE.fullmatch(line):
                yield file, rule[1], rule[2]


# ---- the firewall ----


def _firewall(files: dict[str, list[str]]) -> Iterator[_Row]:
    included = [
        pattern
        for file, lines in files.items()
        if file.endswith("nftables.conf")
        for line in lines
        for pattern in re.findall(r'^\s*include "([^"]+)"', line)
    ]
    for file, lines in files.items():
        folder, _, own = file.rpartition("/")
        if file.startswith("/etc/firewalld/"):
            if own.endswith(".xml"):
                rows = _firewalld(folder.rpartition("/")[2].removesuffix("s"), own, lines)
            else:
                rows = _values(lines, "firewalld") if own == "firewalld.conf" else ()
        elif file in ("/etc/default/ufw", "/etc/ufw/ufw.conf"):
            rows = _values(lines, "ufw")
        elif own in ("user.rules", "user6.rules"):
            rows = _ufw(lines, ", IPv6" if own == "user6.rules" else "")
        elif file.startswith("/etc/ufw/"):
            rows = _iptables(lines) if own.endswith(".rules") else ()
        elif own == "nftables.conf" or any(fnmatch.fnmatch(file, one) for one in included):
            rows = _nftables(lines)
        elif folder.startswith("/etc/nftables"):
            rows = ()  # an example, which nothing uses
        else:
            rows = _iptables(lines)
        for name, where in rows:
            yield file, name, where


def _values(lines: list[str], where: str) -> Iterator[tuple[str, str]]:
    """Settings, each as name=value."""
    for line in lines:
        name, sign, value = line.strip().partition("=")
        if sign and not name.startswith("#"):
            yield f"{name.strip()} = {value.strip().strip(chr(34))}", where


def _iptables(lines: list[str]) -> Iterator[tuple[str, str]]:
    table = ""
    for line in map(_words, lines):
        if line.startswith("*"):
            table = line[1:]
        elif chain := re.match(r":(\S+) ([A-Z]+)\b", line):
            yield f"{chain[1]}: {chain[2]} by default", table
        elif line.startswith("-"):
            yield line, table


def _ufw(lines: list[str], version: str) -> Iterator[tuple[str, str]]:
    """What a person added with ufw. The lines between are the same for iptables."""
    for line in lines:
        told = re.match(r"### tuple ### (.+)", line)
        cells = told[1].split() if told else []
        if len(cells) < 7:
            continue
        what, protocol, port, to, from_port, source, *rest = cells
        words = [what.replace("_", " "), protocol if protocol != "any" else ""]
        words.append(f"port {port}" if port != "any" else "")
        apps = [one.replace("%20", " ") for one in rest[:2] if one != "-"] if rest[2:] else []
        words.append(f"({', '.join(apps)})" if len(rest) > 2 and "=" not in rest[1] else "")
        for word, address in (("from", source), ("to", to)):
            words.append(f"{word} {address}" if address not in ("0.0.0.0/0", "::/0") else "")
        words.append(f"from port {from_port}" if from_port != "any" else "")
        way = next((one for one in rest if re.fullmatch(r"(in|out)(_\S+)?", one)), "")
        yield (
            " ".join(filter(None, words)),
            f"ufw {way.replace('_', ' on ').replace('!', ', ')}{version}",
        )


def _nftables(lines: list[str]) -> Iterator[tuple[str, str]]:
    inside: list[str] = []
    for line in map(_words, lines):
        line = re.sub(r"\s*(^|\s)#.*$", "", line).strip()
        opened = line.count("{") - line.count("}")
        if line and line != "}" and not (opened == 1 and line.endswith("{")):
            yield line.rstrip(";"), ", ".join(inside)
        if opened > 0:
            inside.append(line.rstrip("{ "))
        elif opened < 0:
            del inside[opened:]


def _firewalld(what: str, file: str, lines: list[str]) -> Iterator[tuple[str, str]]:
    """What was changed in a zone, service or other list of firewalld."""
    where = f"{what} {file.removesuffix('.xml')}"
    try:
        whole = ElementTree.fromstring("\n".join(lines).strip())
    except ElementTree.ParseError:
        yield "cannot be read: the file is damaged", where
        return
    if target := whole.get("target"):
        yield f"target {target}", where
    for one in whole:
        if one.tag not in ("short", "description"):
            yield _in_words(one), where


def _in_words(one: Element) -> str:
    """<port port="80" protocol="tcp"/> becomes "port 80 tcp"."""
    return _words(" ".join([one.tag, *one.attrib.values(), one.text or "", *map(_in_words, one)]))
