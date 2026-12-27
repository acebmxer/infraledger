"""A computer over SSH: Linux, XCP-ng hosts, and systems based on FreeBSD.

One source is one computer. Only the commands listed here are ever run, each of which
only reads. Serial numbers of the computer and its memory modules, what disks say of
their health, the settings of SSH, the firewall and sudo, and its containers are for root alone;
a rule for sudo can allow exactly those (docs/ssh.md).
"""

from __future__ import annotations

import asyncio
import datetime as dt
import ipaddress
import json
import os
import re
import shlex
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any

import asyncssh

from app.collectors import leases, products, recorder, security, setup, ssh_containers, zfs
from app.collectors.base import CollectorError, Listing, Observed, Part, Refused, Table
from app.collectors.networks import Port, networks
from app.collectors.tls import NotTrusted
from app.collectors.values import (
    HYPERVISORS,
    INSIDE,
    mac,
    real,
    serial_key,
    size_text,
    tells_apart,
)

# The library looks up the name of the user it runs as, and fails for one without a name,
# as with "user:" in a Compose file. It is never sent.
os.environ.setdefault("LOGNAME", "infraledger")

SELF = "self"
# What it can read, as "uname" names them.
SYSTEMS = ("Linux", "FreeBSD")
_CONNECT = 15
_COMMAND = 60
_LARGEST = 8 * 1024 * 1024
_FAILED = 127


@dataclass(frozen=True)
class _Command:
    """One thing to run. ``what`` is how the connection test names it."""

    key: str
    what: str
    line: str
    root: bool = False


# Every file in a folder, as name=value lines.
def _files(folder: str, names: str) -> str:
    return f'for f in {names}; do [ -r {folder}/$f ] && echo "$f=$(cat {folder}/$f)"; done; true'


_NICS = (
    "for d in /sys/class/net/*; do n=${d##*/}; r=no; [ -e $d/device ] && r=yes; "
    "a=$(cat $d/address 2>/dev/null); [ -e $d/bonding_slave/perm_hwaddr ] && "
    "a=$(cat $d/bonding_slave/perm_hwaddr); "
    'echo "$n|$r|$a|$(cat $d/operstate 2>/dev/null)|$(cat $d/speed 2>/dev/null)"; done'
)
# Small systems have no lsblk, or one that knows no options: then the same from the kernel.
_DISKS = (
    "lsblk -dnbP -o NAME,TYPE,SIZE,MODEL,SERIAL,ROTA,TRAN 2>/dev/null || "
    "for d in /sys/block/*; do n=${d##*/}; [ -e $d/device ] || continue; "
    "case $n in sr*) continue;; esac; f() { cat $d/$1 2>/dev/null; }; "
    'echo "NAME=\\"$n\\" TYPE=\\"disk\\" SIZE=\\"$(($(f size) * 512))\\" '
    'MODEL=\\"$(f device/model)\\" SERIAL=\\"$(f device/serial)\\" '
    'ROTA=\\"$(f queue/rotational)\\""; done'
)
_PACKAGES = (
    "if command -v dpkg-query >/dev/null; then dpkg-query -W -f '${Package} ${Version}\\n'; "
    "elif command -v rpm >/dev/null; then rpm -qa --qf '%{NAME} %{VERSION}-%{RELEASE}\\n'; "
    "elif command -v pacman >/dev/null; then pacman -Q; "
    "elif command -v apk >/dev/null; then apk info -v; "
    "elif command -v pkg >/dev/null; then pkg query '%n %v'; fi"
)
# -L and -P: the disks by the names the system itself has for them.
_POOLS = (
    "[ -e /dev/zfs ] && command -v zpool >/dev/null || exit 0; "
    "zpool list -Hp -o name,guid,size,free,health && echo == && zpool status -LP"
)
# What the DHCP servers dnsmasq (also in Pi-hole), ISC and Kea keep, where these are. Only a
# file that everyone may read.
_LEASES = (
    "for f in /var/lib/misc/dnsmasq.leases /var/lib/dnsmasq/dnsmasq.leases /var/db/dnsmasq.leases "
    "/etc/pihole/dhcp.leases /var/lib/dhcp/dhcpd.leases /var/lib/dhcpd/dhcpd.leases "
    "/var/db/dhcpd/dhcpd.leases /var/lib/kea/kea-leases4.csv /var/db/kea/kea-leases4.csv; "
    'do [ -r "$f" ] && echo "== $f" && cat "$f"; done; true'
)
# Only what every user may read: no passwords, nor whether an account is locked.
_ACCOUNTS = _Command("accounts", "Local accounts", "cat /etc/passwd && echo == && cat /etc/group")
# What tells one start from another, the moment of the last one in seconds since 1970, and the
# same on the clock of the computer.
_BOOT = (
    "cat /proc/sys/kernel/random/boot_id; b=$(sed -n 's/^btime //p' /proc/stat); echo $b; "
    "date -d @$b '+%Y-%m-%d %H:%M'"
)
_FREEBSD_BOOT = (
    "echo $(sysctl -n kern.boot_id 2>/dev/null); "
    "b=$(sysctl -n kern.boottime | sed 's/^{ sec = \\([0-9]*\\).*/\\1/'); echo $b; "
    "date -r $b '+%Y-%m-%d %H:%M'"
)
# How the computer is set up. Their results become parts of these kinds.
_SETUP = {
    "accounts": "account",
    "services": "service",
    "mounts": "mount",
    "timers": "job",
    "cron": "job",
    "network": "network",
}
# What these print is not needed in a sample: it is about other devices or people, or can hold
# a password.
_PRIVATE = ("leases", "accounts", "mounts", "cron", "network")
_LINUX = (
    _Command("release", "Operating system", "cat /etc/os-release"),
    _Command("kernel", "Kernel", "uname -r"),
    _Command("host", "Name", "hostname"),
    _Command(
        "dmi",
        "Maker and model",
        _files(
            "/sys/class/dmi/id",
            "sys_vendor product_name product_serial product_uuid board_vendor board_name "
            "board_serial bios_version chassis_type",
        ),
    ),
    _Command(
        "board",
        "Maker and model of a small board",
        "tr -d '\\0' < /proc/device-tree/model; echo; "
        "tr -d '\\0' < /proc/device-tree/serial-number",
    ),
    _Command(
        "synology",
        "Synology model",
        _files("/proc/sys/kernel", "syno_hw_version syno_serial")
        + "; cat /etc.defaults/VERSION 2>/dev/null",
    ),
    _Command(
        "xen",
        "Xen",
        'echo "uuid=$(cat /sys/hypervisor/uuid 2>/dev/null)"; '
        'echo "caps=$(cat /proc/xen/capabilities 2>/dev/null)"; '
        "cat /etc/xensource-inventory 2>/dev/null | grep '^INSTALLATION_UUID='",
    ),
    _Command(
        "inside",
        "Virtual or not",
        "systemd-detect-virt 2>/dev/null || true; "
        "[ -e /.dockerenv ] || [ -e /run/.containerenv ] && echo container; true",
    ),
    _Command("cpu", "Processors", "cat /proc/cpuinfo"),
    _Command("memory", "Memory", "cat /proc/meminfo"),
    _Command("nics", "Network ports", _NICS),
    _Command("addresses", "Addresses", "ip -o addr show"),
    _Command("links", "VLANs", "ip -o -d link show 2>/dev/null || true"),
    _Command("disks", "Disks", _DISKS),
    _Command("pools", "Storage pools", _POOLS),
    _Command("leases", "DHCP leases", _LEASES),
    _Command("packages", "Packages", _PACKAGES),
    _ACCOUNTS,
    _Command("services", "Services", setup.SERVICES),
    _Command("mounts", "Disks at startup", setup.MOUNTS),
    _Command("timers", "Timers", setup.TIMERS),
    _Command("boot", "Last start", _BOOT),
    _Command("cron", "Scheduled jobs", setup.CRON),
    _Command("network", "Network settings", setup.NETWORK),
)
_FREEBSD = (
    _Command("release", "Operating system", "freebsd-version -u; cat /etc/version 2>/dev/null"),
    _Command("kernel", "Kernel", "uname -r"),
    _Command("host", "Name", "hostname"),
    _Command("dmi", "Maker and model", "kenv | grep '^smbios\\.'"),
    _Command("cpu", "Processors", "sysctl -n hw.model; sysctl -n kern.smp.cpus"),
    _Command("memory", "Memory", "sysctl -n hw.physmem"),
    _Command("inside", "Virtual or not", "sysctl -n kern.vm_guest; sysctl -n security.jail.jailed"),
    _Command("nics", "Network ports and addresses", "ifconfig -a"),
    _Command("disks", "Disks", "geom disk list"),
    _Command("pools", "Storage pools", _POOLS),
    _Command("leases", "DHCP leases", _LEASES),
    _Command("packages", "Packages", _PACKAGES),
    _ACCOUNTS,
    _Command("services", "Services", setup.FREEBSD_SERVICES),
    _Command("mounts", "Disks at startup", setup.MOUNTS),
    _Command("boot", "Last start", _FREEBSD_BOOT),
    _Command("cron", "Scheduled jobs", setup.CRON),
    _Command("network", "Network settings", setup.FREEBSD_NETWORK),
)
# Must stay word for word what docs/ssh.md allows for sudo.
_DMIDECODE = _Command("dmidecode", "Serial numbers and memory modules", "dmidecode", root=True)
_SECURITY = _Command("security", "SSH, firewall and sudo settings", security.COMMAND, root=True)
# A disk that is asleep is left asleep.
_SMART = "smartctl --json=c -n standby -i -H -A /dev/{}"
_DISK = re.compile(r"sd[a-z]{1,2}|nvme\d{1,2}|ada\d{1,2}|da\d{1,2}")


# ---- talking to the computer ----


def known_key(raw: str) -> asyncssh.SSHKey:
    return asyncssh.import_public_key(raw)


class Client:
    def __init__(self, settings: Mapping[str, Any], login: Mapping[str, str]) -> None:
        self.host, self.port = settings["host"], settings["port"]
        self.where = self.host if self.port == 22 else f"{self.host} port {self.port}"
        self._trusted = settings.get("host_key")
        self._user = login["username"]
        self._password = login.get("password")
        self._keys = []
        self._answers: _Answers | None = None
        if "private_key" in login:
            passphrase = login.get("passphrase") or None
            try:
                self._keys = [asyncssh.import_private_key(login["private_key"], passphrase)]
            except (asyncssh.KeyImportError, asyncssh.KeyEncryptionError, ValueError) as exc:
                # The library's own words may repeat a part of the key.
                raise CollectorError(
                    "The stored private key cannot be used: it is damaged, or its passphrase "
                    "is missing or wrong."
                ) from exc

    def __enter__(self) -> Client:
        return self

    def __exit__(self, *_: object) -> None:
        pass

    def fetch(self) -> _Answers:
        """Everything it is asked, only once, however often this is called."""
        if self._answers is None:
            self._answers = asyncio.run(self._fetch())
        return self._answers

    def _host_key_kinds(self) -> list[str]:
        return _algorithms(self._trusted)

    async def _connect(self) -> asyncssh.SSHClientConnection:
        if not self._trusted:
            raise NotTrusted(
                f"The host key of {self.where} is not known yet. An admin can look at it under "
                "Test connection and trust it."
            )
        # Nothing of the computer InfraLedger runs on is used: no agent, no keys, no settings.
        options: dict[str, Any] = {
            "username": self._user,
            "known_hosts": ([known_key(self._trusted)], [], []),
            "server_host_key_algs": self._host_key_kinds(),
            "config": None,
            "agent_path": None,
            "client_keys": self._keys or None,
            "password": self._password,
            "preferred_auth": "publickey" if self._keys else "password,keyboard-interactive",
            "connect_timeout": _CONNECT,
            "login_timeout": _CONNECT,
        }
        try:
            return await asyncssh.connect(self.host, self.port, **options)
        except (asyncssh.HostKeyNotVerifiable, asyncssh.KeyExchangeFailed) as exc:
            raise NotTrusted(
                f"{self.where} shows another host key than the trusted one. That is normal "
                "after it was installed again, and a warning sign otherwise. An admin can look "
                "at it under Test connection."
            ) from exc
        except asyncssh.PermissionDenied as exc:
            raise Refused(f"{self.where} does not accept the login of {self._user}.") from exc
        except (TimeoutError, asyncssh.ConnectionLost) as exc:
            raise CollectorError(f"{self.where} did not answer in time over SSH.") from exc
        except (OSError, asyncssh.Error) as exc:
            raise CollectorError(f"{self.where} cannot be reached over SSH: {exc}.") from exc

    async def greet(self) -> tuple[str, str]:
        """Signs in and asks only for its system and its name, for a network discovery."""
        async with await self._connect() as line:
            try:
                told = (await self._run(line, "uname -sn")).out.split()
            except (OSError, asyncssh.Error) as exc:
                raise CollectorError(f"The connection to {self.where} was lost.") from exc
        return (told[0], told[1]) if len(told) == 2 else ("", "")

    async def _fetch(self) -> _Answers:
        async with await self._connect() as line:
            try:
                name = (await self._run(line, "uname -s")).out.strip()
                if name not in SYSTEMS:
                    # Anything but a single word is the complaint of a system without uname.
                    runs = (
                        f"runs {name}"
                        if re.fullmatch(r"[\w.-]{1,40}", name)
                        else "is something else"
                    )
                    raise CollectorError(
                        f"This way is for computers with Linux or FreeBSD, and {self.where} "
                        f"{runs}. For a switch, router or firewall, use SSH command line instead."
                    )
                answers = _Answers(self.where, name)
                for command in _LINUX if name == "Linux" else _FREEBSD:
                    answers.given[command.key] = found = await self._run(line, command.line)
                    recorder.note(command.line, "" if command.key in _PRIVATE else found.out)
                answers.given["dmidecode"] = await self._as_root(line, _DMIDECODE.line)
                recorder.note(_DMIDECODE.line, answers["dmidecode"].out)
                answers.given["security"] = told = await self._as_root(line, _SECURITY.line)
                if told.status not in security.ANSWERED:
                    # Some of these files can often be read by everyone.
                    plain = await self._run(line, f"{_SECURITY.line} 2>&1")
                    answers.given["readable"] = plain
                recorder.note(_SECURITY.line, "")
                if name == "Linux":

                    async def run(command: str) -> ssh_containers.Said:
                        found = await self._run(line, command)
                        recorder.note(command, "")
                        return found.out, found.status

                    answers.containers = await ssh_containers.read(run)
                for disk in answers.disk_names():
                    answers.smart[disk] = await self._as_root(line, _SMART.format(disk))
                    recorder.note(_SMART.format(disk), answers.smart[disk].out)
                return answers
            except (OSError, asyncssh.Error) as exc:
                raise CollectorError(f"The connection to {self.where} was lost.") from exc

    async def _as_root(self, line: asyncssh.SSHClientConnection, command: str) -> _Answer:
        # -n: never ask for a password. root itself may have no sudo.
        return await self._run(
            line, f'if [ "$(id -u)" = 0 ]; then {command}; else sudo -n {command}; fi'
        )

    async def _run(self, line: asyncssh.SSHClientConnection, command: str) -> _Answer:
        """One command, in a plain shell whatever shell the user has."""
        path = "$PATH:/usr/sbin:/sbin:/usr/local/sbin"
        script = f"LC_ALL=C PATH={path}; export LC_ALL PATH; {command}"
        async with line.create_process(
            f"sh -c {shlex.quote(script)}", encoding=None, stdin=asyncssh.DEVNULL
        ) as process:
            try:
                async with asyncio.timeout(_COMMAND):
                    out = bytearray()
                    while chunk := await process.stdout.read(65536):
                        out += chunk
                        if len(out) > _LARGEST:
                            return _Answer("", _FAILED)
                    await process.wait_closed()
            except TimeoutError:
                process.close()
                return _Answer("", _FAILED)
            status = process.exit_status
            return _Answer(out.decode("utf-8", "replace"), _FAILED if status is None else status)


@dataclass(frozen=True)
class _Answer:
    out: str
    status: int

    @property
    def lines(self) -> list[str]:
        return [line.strip() for line in self.out.splitlines() if line.strip()]

    def pairs(self) -> dict[str, str]:
        """name=value lines, with or without quotes."""
        found = {}
        for line in self.lines:
            name, sign, value = line.partition("=")
            if sign:
                found[name.strip()] = value.strip().strip("\"'")
        return found


class _Answers:
    def __init__(self, where: str, system: str) -> None:
        self.where = where
        self.system = system
        self.given: dict[str, _Answer] = {}
        self.smart: dict[str, _Answer] = {}
        self.containers = ssh_containers.Containers()

    def __getitem__(self, key: str) -> _Answer:
        return self.given.get(key, _Answer("", _FAILED))

    def disks(self) -> list[dict[str, str]]:
        """Whole disks, without loop devices, disc drives and what is only memory."""
        if self.system == "FreeBSD":
            return self._geom()
        found = []
        for line in self["disks"].lines:
            row = dict(re.findall(r'(?<![A-Z])([A-Z]+)="([^"]*)"', line))
            name = row.get("NAME", "")
            if row.get("TYPE") == "disk" and not re.match(r"zram|ram|loop|fd|nbd|zd|td[a-z]", name):
                if int(row.get("SIZE") or 0) > 0:
                    found.append({key: value.strip() for key, value in row.items()})
        return found

    def _geom(self) -> list[dict[str, str]]:
        found = []
        for block in self["disks"].out.split("Geom name: ")[1:]:
            row = dict(re.findall(r"^[ \t]+(\w+): (.*)$", block, re.MULTILINE))
            size = re.match(r"\d+", row.get("Mediasize", ""))
            name = block.split("\n", 1)[0].strip()
            if size and int(size[0]) > 0 and not name.startswith("cd"):
                spins = row.get("rotationrate", "")
                found.append(
                    {
                        "NAME": name,
                        "SIZE": size[0],
                        "MODEL": row.get("descr", "").strip(),
                        "SERIAL": row.get("ident", "").strip(),
                        "ROTA": "1" if spins.isdigit() and spins != "0" else "0",
                        "TRAN": "nvme" if name.startswith(("nvd", "nda")) else "",
                    }
                )
        return found

    def disk_names(self) -> list[str]:
        """Those whose health can be asked for. Only names the sudo rule covers."""
        names = [re.sub(r"^(nvme\d+)n\d+$", r"\1", disk["NAME"]) for disk in self.disks()]
        return [name for name in dict.fromkeys(names) if _DISK.fullmatch(name)][:64]


def _algorithms(trusted: str) -> list[str]:
    """Ask for the kind of key that was trusted: a computer has several."""
    kind = known_key(trusted).get_algorithm()
    return ["rsa-sha2-512", "rsa-sha2-256"] if kind == "ssh-rsa" else [kind]


def connect(settings: dict, login: dict[str, str]) -> Client:
    return Client(settings, login)


@dataclass(frozen=True)
class HostKey:
    line: str
    fingerprint: str
    kind: str


async def host_key(host: str, port: int) -> HostKey:
    """The host key the computer shows. No login is sent to it."""
    try:
        async with asyncio.timeout(_CONNECT):
            key = await asyncssh.get_server_host_key(host, port, config=None)
    except (OSError, asyncssh.Error) as exc:
        raise CollectorError(f"No host key could be read from {host} port {port}.") from exc
    if key is None:
        raise CollectorError(f"No host key could be read from {host} port {port}.")
    return describe(key.export_public_key().decode("ascii"))


def fetch_key(host: str, port: int) -> HostKey:
    return asyncio.run(host_key(host, port))


def describe(line: str) -> HostKey:
    key = known_key(line)
    return HostKey(line.strip(), key.get_fingerprint(), key.get_algorithm())


# ---- what the button "Test connection" shows ----

_NOT_ALLOWED = "not permitted, or the program is missing: see the guide"
_CLOSED = "not permitted, or it is not running: see the guide"


def check(client: Client) -> tuple[list[tuple[str, int | None, str]], None]:
    answers = client.fetch()
    computer = _Computer(answers)
    found: list[tuple[str, int | None, str]] = []
    for command in _LINUX if answers.system == "Linux" else _FREEBSD:
        if command.key == "pools":
            pools = computer.pools()
            if pools or answers["pools"].status:
                found.append((command.what, len(pools) or None, "" if pools else "no answer"))
            continue
        if command.key in ("board", "synology", "xen", "inside", "links", "leases", "boot"):
            continue  # only there on some, and used when it is
        if kind := _SETUP.get(command.key):
            # Not every system has all of these.
            listed = computer.setup[kind]
            if listed is None and kind == "account":
                found.append((command.what, None, "no answer"))
            elif listed is not None and command.key != "timers":
                found.append((command.what, len(listed), ""))
            continue
        answer = answers[command.key]
        count = len(answer.lines) if command.key == "packages" else int(bool(answer.lines))
        count = len(answers.disks()) if command.key == "disks" else count
        there = bool(answer.lines)
        found.append((command.what, count if there else None, "" if there else "no answer"))
    if computer.linux:
        listed = [computer.setup[kind] for kind in security.KINDS]
        number = sum(len(some or ()) for some in listed)
        found.append((_SECURITY.what, number or None, _NOT_ALLOWED if None in listed else ""))
    if not computer.virtual:
        allowed = answers["dmidecode"].status == 0
        found.append((_DMIDECODE.what, int(allowed) or None, "" if allowed else _NOT_ALLOWED))
        if answers.smart:
            told = sum(bool(computer.health(name)) for name in answers.smart)
            found.append(("Health of disks", told or None, "" if told else _NOT_ALLOWED))
    for one in answers.containers.told:
        there = one.found is not None
        found.append((one.what, len(one.found or ()) if there else None, "" if there else _CLOSED))
    return found, None


def read(client: Client) -> Listing:
    answers = client.fetch()
    listing = Listing(scopes={""})
    computer = _Computer(answers)
    one = computer.observe()
    if hidden := answers.containers.hidden():
        words = f"{hidden}. The guide for SSH says how to allow it"
        one.facts.append(("Containers that could not be listed", words))
    listing.objects.append(one)
    if not computer.contained:
        if answers["pools"].status:
            listing.problems.append("Storage pools: the command failed.")
            listing.complete = False
        listing.objects += computer.pools()
    listing.objects += computer.networks()
    answers.containers.put_in(listing)
    for key, what in (("nics", "Network ports"), ("disks", "Disks")):
        # Some small systems have no lsblk at all; that is not a failure.
        if answers[key].status not in (0, _FAILED) or (key == "nics" and not answers[key].lines):
            listing.problems.append(f"{what}: the command failed.")
            listing.complete = False
    return listing


# ---- what the answers mean ----


def _zpool_status(words: str) -> dict[str, list[zfs.Group]]:
    """Per pool its groups, from the indented tree that is meant for people."""
    found: dict[str, list[zfs.Group]] = {}
    pool, use, inside = "", "data", False
    for line in words.splitlines():
        if named := re.match(r"\s*pool: (.+)", line):
            pool, use, inside = named[1].strip(), "data", False
            found[pool] = []
        elif re.match(r"\s*NAME\s+STATE", line):
            inside = True
        elif inside and line.startswith("\t"):
            depth = len(line) - len(line.lstrip("\t ")) - 1
            cells = line.split()
            name, state = cells[0], cells[1] if len(cells) > 1 else ""
            # A disk that is missing has only a number.
            disk = name.startswith("/dev/") or name.isdigit()
            if depth == 0:
                use = "data" if name == pool else name
            elif disk and (depth == 2 or not found[pool]):
                found[pool].append(zfs.Group(use, "", [(zfs.disk_name(name), state)]))
            elif depth == 2:
                found[pool].append(zfs.Group(use, name.partition("-")[0], []))
            elif disk:
                found[pool][-1].disks.append((zfs.disk_name(name), state))
        elif not line.strip() or not line.startswith("\t"):
            inside = False
    return found


# As SMBIOS numbers them.
_CHASSIS = {
    "Computer": {3, 4, 5, 6, 7, 8, 9, 10, 13, 14, 15, 16, 30, 31, 32, 35, 36},
    "Server": {17, 23, 25, 28, 29},
}
_CONTAINERS = {"lxc", "lxc-libvirt", "docker", "podman", "container", "openvz", "systemd-nspawn"}


def _sections(text: str) -> list[tuple[str, dict[str, str]]]:
    """dmidecode's answer as (title, {name: value})."""
    found = []
    for block in re.split(r"\n\s*\n", text):
        lines = block.strip("\n").splitlines()
        if len(lines) < 2 or not lines[0].startswith("Handle"):
            continue
        values = {}
        for line in lines[2:]:
            name, sign, value = line.strip().partition(":")
            if sign and value.strip():
                values.setdefault(name, value.strip())
        found.append((lines[1].strip(), values))
    return found


def _package(line: str) -> tuple[str, str]:
    name, _, version = line.partition(" ")
    if not version and (joined := re.fullmatch(r"(.+?)-(\d[^-]*-r\d+)", name)):
        return joined[1], joined[2]  # as Alpine writes them
    return name, version


# Who is in one of these may usually do everything, with sudo or on a NAS.
_ADMINS = {"wheel", "sudo", "admin", "administrators", "builtin_administrators"}
# Below this are the accounts of the system and its services, and above it one for nobody.
_FIRST_PERSON = 1000
_NOBODY = {65533, 65534}


def _accounts(answer: _Answer) -> list[Part]:
    """The accounts that the computer itself keeps, or none when not all of it was read."""
    users, _, groups = answer.out.partition("\n==\n")
    if answer.status or not groups.strip():
        return []
    names: dict[str, str] = {}
    member_of: dict[str, set[str]] = {}
    for line in groups.splitlines():
        cells = line.strip().split(":")
        if len(cells) == 4 and cells[2].isdigit():
            names.setdefault(cells[2], cells[0])
            for user in filter(None, cells[3].split(",")):
                member_of.setdefault(user.strip(), set()).add(cells[0])
    found: dict[str, Part] = {}
    for line in users.splitlines():
        cells = line.strip().split(":")
        # A line that starts with + stands for accounts that are kept elsewhere.
        if len(cells) != 7 or not cells[2].isdigit() or cells[0].startswith(("+", "-", "#")):
            continue
        name, number, shell = cells[0], int(cells[2]), cells[6]
        within = member_of.get(name, set()) | ({names[cells[3]]} if cells[3] in names else set())
        if number == 0 or within & _ADMINS:
            rights = "Administrator"
        elif number < _FIRST_PERSON or number in _NOBODY:
            rights = "System"
        else:
            rights = "Normal"
        # Most accounts have a group of their own, with the same name.
        others = ", ".join(sorted(within - {name}))
        about = [f"ID {number}", f"shell {shell}" if shell else "", f"groups {others}"]
        details = ", ".join(filter(None, about if others else about[:2]))
        found.setdefault(name, Part(f"account:{name}", "account", name, rights, details=details))
    return list(found.values())


class _Computer:
    def __init__(self, answers: _Answers) -> None:
        self.answers = answers
        self.linux = answers.system == "Linux"
        self.sections = _sections(answers["dmidecode"].out)
        self.dmi = self._dmi()
        self.xen = answers["xen"].pairs()
        inside = answers["inside"].lines
        self.contained = bool(_CONTAINERS & set(inside)) or (not self.linux and inside[1:] == ["1"])
        # The first domain of a Xen host is the host itself, though it runs on Xen too.
        self.host = "control_d" in self.xen.get("caps", "")
        maker = f"{self.dmi.get('sys_vendor', '')} {self.dmi.get('product_name', '')}"
        guest = not self.linux and inside[:1] not in ([], ["none"])
        self.setup = self._setup()
        self.virtual = not self.host and (
            self.contained
            or guest
            or bool(HYPERVISORS.search(maker))
            or bool(self.xen.get("uuid", "").strip("0-"))
        )

    def _dmi(self) -> dict[str, str]:
        if self.linux:
            found = self.answers["dmi"].pairs()
        else:
            told = self.answers["dmi"].pairs()
            names = {
                "sys_vendor": "system.maker",
                "product_name": "system.product",
                "product_serial": "system.serial",
                "product_uuid": "system.uuid",
                "board_vendor": "planar.maker",
                "board_name": "planar.product",
                "board_serial": "planar.serial",
                "bios_version": "bios.version",
            }
            found = {key: told.get(f"smbios.{name}", "") for key, name in names.items()}
        # What only root may read, when sudo allows it.
        for key, title, name in (
            ("product_serial", "System Information", "Serial Number"),
            ("product_uuid", "System Information", "UUID"),
            ("board_serial", "Base Board Information", "Serial Number"),
        ):
            values = next((values for there, values in self.sections if there == title), {})
            found[key] = found.get(key) or values.get(name, "")
        return {key: value for key, value in found.items() if value}

    def _setup(self) -> dict[str, list[Part] | None]:
        """How it is set up, by kind of part. None is what could not be read."""
        given = self.answers
        found: dict[str, list[Part] | None] = {"account": _accounts(given["accounts"]) or None}
        for key, read in (
            ("services", setup.services),
            ("mounts", setup.mounts),
            ("network", setup.network),
        ):
            found[_SETUP[key]] = None if given[key].status else read(given[key].out)
        failed = given["cron"].status or (self.linux and given["timers"].status)
        jobs = [*setup.timers(given["timers"].out), *setup.cron(given["cron"].out)]
        found["job"] = None if failed else jobs
        if self.linux:
            told = given["security"]
            root = told.status in security.ANSWERED
            found |= security.read(told.out if root else given["readable"].out, root)
        return found

    # -- parts --

    def _processors(self) -> list[Part]:
        if not self.linux:
            lines = self.answers["cpu"].lines
            threads = f"{lines[1]} threads" if len(lines) > 1 else ""
            return [Part("cpu:1", "cpu", "1", model=lines[0], details=threads)] if lines else []
        sockets: dict[str, list[str]] = {}
        names: dict[str, str] = {}
        for block in self.answers["cpu"].out.split("\n\n"):
            pairs = (line.partition(": ") for line in block.splitlines())
            row = {name.strip(): value for name, colon, value in pairs if colon}
            if "processor" not in row:
                continue
            socket = row.get("physical id", "0")
            sockets.setdefault(socket, []).append(row["processor"])
            names.setdefault(socket, row.get("model name", ""))
        told = "" if self.host else " threads"  # the host's own part of Xen has only some
        return [
            Part(
                f"cpu:{number}",
                "cpu",
                str(number),
                model=re.sub(r"\s+", " ", names[socket]).strip(),
                details=f"{len(sockets[socket])}{told}" if told else "",
            )
            for number, socket in enumerate(sorted(sockets), 1)
            if names[socket]
        ]

    def _modules(self) -> list[Part]:
        found = []
        for title, row in self.sections:
            size = re.match(r"(\d+) (MB|GB)", row.get("Size", ""))
            if title != "Memory Device" or not size:
                continue
            place = real(row.get("Locator")) or str(len(found) + 1)
            bank = real(row.get("Bank Locator"))
            serial = real(row.get("Serial Number"))
            amount = int(size[1]) * (1024 if size[2] == "GB" else 1) * 1024**2
            # Two banks can have a slot of the same name.
            name = f"{place} ({bank})" if any(part.name == place for part in found) else place
            about = [size_text(amount), real(row.get("Type"))]
            about.append(real(row.get("Configured Memory Speed")) or real(row.get("Speed")))
            found.append(
                Part(
                    f"memory:{name}:{serial}",
                    "memory",
                    name,
                    model=f"{real(row.get('Manufacturer'))} {real(row.get('Part Number'))}".strip(),
                    serial_number=serial,
                    details=" ".join(filter(None, about)),
                )
            )
        return found

    def _disks(self) -> list[Part]:
        found: dict[str, Part] = {}
        if self.contained:
            return []  # it sees those of the computer it runs on
        for row in self.answers.disks():
            serial, name = real(row.get("SERIAL")), row["NAME"]
            flash = "NVMe" if row.get("TRAN") == "nvme" or name.startswith("nvme") else "SSD"
            kind = "HDD" if row.get("ROTA") == "1" else flash
            size = size_text(int(row["SIZE"]))
            # sda can be sdb after a restart, so a disk with a serial number goes by that.
            key = f"disk:{serial}" if serial else f"disk:{name}"
            found.setdefault(
                key,
                Part(
                    key,
                    "disk",
                    kind if serial and not self.virtual else name,
                    model=real(row.get("MODEL")),
                    serial_number=serial,
                    details=" ".join(filter(None, [size, (row.get("TRAN") or "").upper()])),
                ),
            )
        return list(found.values())

    def _cards(self) -> list[tuple[str, str, str, int]]:
        """Network cards that exist as such: (name, MAC address, state, speed in Mb/s)."""
        found = []
        if self.linux:
            permanent = self._permanent()
            for line in self.answers["nics"].lines:
                name, physical, address, state, speed = (line.split("|") + [""] * 5)[:5]
                # A container's own card is not a piece of hardware either.
                own = physical == "yes" or (self.contained and re.match(r"e(th|n)", name))
                if own and mac(address):
                    fast = int(speed) if speed.isdigit() else 0
                    found.append((name, permanent.get(name) or mac(address), state, fast))
            return found
        for name, block in self._ifconfig():
            address = re.search(r"\bether ([0-9a-f:]{17})", block)
            perm = re.search(r"\bhwaddr ([0-9a-f:]{17})", block)
            if address and not re.match(
                r"(bridge|vlan|lagg|epair|tap|tun|vnet|wg|carp|pflog|lo)\d", name
            ):
                state = "up" if "status: active" in block else "down"
                found.append((name, mac((perm or address)[1]), state, 0))
        return found

    def _permanent(self) -> dict[str, str]:
        """The address each card was made with, of those that use another one now. For its
        privacy, a wifi card gets a new made-up one every few minutes."""
        found = {}
        for line in self.answers["links"].lines:
            told = re.match(r"\d+: ([^\s:@]++).*? permaddr ([0-9a-f:]{17})\b", line)
            if told and mac(told[2]):
                found[told[1]] = mac(told[2])
        return found

    def _in_use(self) -> str:
        """The addresses that are not those of the cards themselves, with their ports."""
        rows = [line.split("|") for line in self.answers["nics"].lines]
        now = {row[0]: mac(row[2]) for row in rows if len(row) > 2 and row[1] == "yes"}
        return ", ".join(
            f"{now[name]} on {name}"
            for name, own in self._permanent().items()
            if now.get(name, own) not in ("", own)
        )

    def _ifconfig(self) -> list[tuple[str, str]]:
        blocks = re.split(r"^(?=\S+: flags)", self.answers["nics"].out, flags=re.MULTILINE)
        return [(block.split(":", 1)[0], block) for block in blocks if ": flags" in block]

    def _addresses(self) -> tuple[list[str], list[str]]:
        """IPv4 and IPv6, without those that mean something only inside it."""
        if self.linux:
            rows = [
                (words[1], words[3])
                for words in (line.split() for line in self.answers["addresses"].lines)
                if len(words) > 3 and words[2] in ("inet", "inet6") and "temporary" not in words
            ]
        else:
            rows = [
                (name, found)
                for name, block in self._ifconfig()
                for found in re.findall(r"\binet6? ([0-9a-f.:]+)", block)
            ]
        v4: list[str] = []
        v6: list[str] = []
        for name, raw in rows:
            try:
                address = ipaddress.ip_address(raw.split("/")[0].split("%")[0])
            except ValueError:
                continue
            if INSIDE.match(name) or address.is_loopback or address.is_link_local:
                continue
            into = v4 if address.version == 4 else v6
            if str(address) not in into:
                into.append(str(address))
        return v4, v6

    def networks(self) -> list[Observed]:
        """Those it is in: ports, VLANs, bridges and bonds."""
        found = self._linux_ports() if self.linux else self._freebsd_ports()
        return networks(SELF, found, {})

    def _linux_ports(self) -> list[Port]:
        ports: dict[str, Port] = {}
        for line in self.answers["links"].lines:
            told = re.match(r"\d+: ([^\s:@]+)(?:@([^\s:]+))?: ", line)
            if not told:
                continue
            tag = re.search(r"\bvlan protocol \S+ id (\d+)", line)
            mtu = re.search(r"\bmtu (\d+)", line)
            words = re.search(r"\\\s+alias ([^\\]+)", line)
            ports[told[1]] = Port(
                told[1],
                vlan=int(tag[1]) if tag else 0,
                words=words[1].strip() if words else "",
                parent=told[2] or "" if tag else "",
                mtu=int(mtu[1]) if mtu else 0,
            )
        for line in self.answers["links"].lines:
            told = re.match(r"\d+: ([^\s:@]++).*? master (\S+)", line)
            if told and told[2] in ports:
                ports[told[2]].members.append(told[1])
        for line in self.answers["addresses"].lines:
            words = line.split()
            if len(words) > 3 and words[2] in ("inet", "inet6") and "temporary" not in words:
                ports.setdefault(words[1], Port(words[1])).addresses.append(words[3])
        return list(ports.values())

    def _freebsd_ports(self) -> list[Port]:
        found = []
        for name, block in self._ifconfig():
            tag = re.search(r"\bvlan: (\d+)", block)
            mtu = re.search(r"\bmtu (\d+)", block)
            words = re.search(r"^[ \t]+description: (.+)$", block, re.MULTILINE)
            parent = re.search(r"\bparent interface: (\S+)", block)
            port = Port(
                name,
                vlan=int(tag[1]) if tag else 0,
                words=words[1].strip() if words else "",
                parent=parent[1] if parent and tag else "",
                members=re.findall(r"^[ \t]+member: (\S+)", block, re.MULTILINE),
                mtu=int(mtu[1]) if mtu else 0,
            )
            for address, mask in re.findall(r"\binet ([0-9.]+) netmask 0x([0-9a-f]{8})", block):
                port.addresses.append(f"{address}/{int(mask, 16).bit_count()}")
            for address, size in re.findall(r"\binet6 ([0-9a-f:]+) prefixlen (\d+)", block):
                port.addresses.append(f"{address}/{size}")
            found.append(port)
        return found

    # -- health of disks --

    def health(self, name: str) -> str:
        out = self.answers.smart[name].out if name in self.answers.smart else ""
        if "STANDBY" in out or "SLEEP" in out:
            return "asleep, so not asked"
        try:
            told = json.loads(out)
            passed = told["smart_status"]["passed"]
        except (ValueError, KeyError, TypeError):
            return ""
        words = ["passed its own check" if passed else "FAILS its own check"]
        hours = told.get("power_on_time", {}).get("hours")
        if isinstance(hours, int):
            words.append(f"{hours:,} hours on")
        warm = told.get("temperature", {}).get("current")
        if isinstance(warm, int) and warm > 0:
            words.append(f"{warm} °C")
        worn = told.get("nvme_smart_health_information_log", {}).get("percentage_used")
        if isinstance(worn, int):
            words.append(f"{worn}% worn")
        return ", ".join(words)

    def pools(self) -> list[Observed]:
        """The ZFS pools, each made of groups of disks."""
        listed, _, status = self.answers["pools"].out.partition("\n==\n")
        groups = _zpool_status(status)
        serials = {row["NAME"]: real(row.get("SERIAL")) for row in self.answers.disks()}
        found = []
        for line in listed.splitlines():
            cells = line.strip().split("\t")
            if len(cells) != 5:
                continue
            name, guid, size, free, state = cells
            sizes = [int(one) if one.isdigit() else 0 for one in (size, free)]
            found.append(zfs.pool(SELF, name, guid, *sizes, state, groups.get(name, []), serials))
        return found

    # -- all of it --

    def _system(self) -> tuple[str, str]:
        """The operating system, and its version for a NAS or appliance."""
        if not self.linux:
            lines = self.answers["release"].lines
            product = next((line for line in lines[1:] if re.match(r"(TrueNAS|FreeNAS)", line)), "")
            return product or (f"FreeBSD {lines[0]}" if lines else "FreeBSD"), product
        synology = self.answers["synology"].pairs()
        if synology.get("syno_hw_version"):
            version = synology.get("productversion", "")
            return f"DSM {version}".strip(), "synology"
        release = self.answers["release"].pairs()
        return release.get("PRETTY_NAME") or release.get("NAME") or "Linux", ""

    def _fitted(self) -> int:
        """The size of all memory modules, in bytes."""
        fitted = 0
        for title, row in self.sections:
            size = re.match(r"(\d+) (MB|GB)", row.get("Size", ""))
            if title == "Memory Device" and size:
                fitted += int(size[1]) * (1024 if size[2] == "GB" else 1) * 1024**2
        return fitted

    def _memory(self) -> int:
        """In bytes, as the system counts it."""
        if self.host:
            return 0  # only the part that Xen leaves to the host itself
        if not self.linux:
            lines = self.answers["memory"].lines
            return int(lines[0]) if lines and lines[0].isdigit() else 0
        found = re.search(r"^MemTotal:\s+(\d+) kB", self.answers["memory"].out, re.MULTILINE)
        return int(found[1]) * 1024 if found else 0

    def _device_type(self, os: str) -> str:
        if made_for := products.type_of_system(os):
            return made_for
        if self.host:
            return "Server"
        number = self.dmi.get("chassis_type", "")
        for name, numbers in _CHASSIS.items():
            if number.isdigit() and int(number) in numbers:
                return name
        return "Computer" if self.answers["board"].lines else ""

    def observe(self) -> Observed:
        answers = self.answers
        kind = "vm" if self.virtual else "device"
        name = next(iter(answers["host"].lines), "") or answers.where
        found = Observed(SELF, kind, name)
        os, _ = self._system()
        cards = self._cards()
        v4, v6 = self._addresses()
        # Told apart by hardware, a container would pass for the computer it runs on.
        dmi = {} if self.contained else self.dmi
        maker, model = real(dmi.get("sys_vendor")), real(dmi.get("product_name"))
        board_maker, board = real(dmi.get("board_vendor")), real(dmi.get("board_name"))
        serial = real(dmi.get("product_serial"))
        small = answers["board"].lines
        if small and not maker and not self.contained:
            model, serial = small[0], real(small[1]) if len(small) > 1 else ""
            maker = "Raspberry Pi" if small[0].startswith("Raspberry Pi") else small[0].split()[0]
        synology = answers["synology"].pairs()
        if synology.get("syno_hw_version"):
            maker, model = "Synology", synology["syno_hw_version"]
            serial = real(synology.get("syno_serial"))

        found.fields = {
            "name": name,
            "os": os,
            "ip_address": ", ".join(v4 or v6),
            "mac_address": ", ".join(dict.fromkeys(address for _, address, _, _ in cards)),
        }
        if not v4:
            found.fill_fields.add("ip_address")
        modules = [] if self.virtual else self._modules()
        fitted = self._fitted() if modules else 0
        memory = fitted or self._memory()
        if memory:
            found.fields["memory"] = size_text(memory)
            # The system's own count moves a little with its kernel.
            found.sizes["memory"] = memory
            if fitted:
                found.exact_sizes.add("memory")
        if self.virtual:
            count = len(re.findall(r"^processor\s*:", answers["cpu"].out, re.MULTILINE))
            lines = answers["cpu"].lines
            found.fields["cpus"] = str(count) if self.linux else (lines[1] if lines[1:] else "")
        else:
            found.fields |= {
                "device_type": self._device_type(os),
                "manufacturer": maker or board_maker,
                "model": model or board,
                # Self-built: the mainboard is the model, so its number goes with it.
                "serial_number": serial or ("" if model else real(dmi.get("board_serial"))),
                "firmware": dmi.get("bios_version", ""),
            }
        self._recognise(found, dmi, serial, [address for _, address, _, _ in cards])

        root = answers["dmidecode"].status == 0
        if not root:
            found.keep_parts.add("memory")
            found.keep_fields |= {"serial_number"}
        if answers["disks"].status:
            found.keep_parts.add("disk")
        found.parts = [*modules, *self._disks()]
        if not self.virtual:
            found.parts += self._processors()
            if board:
                found.parts.append(
                    Part(
                        "board",
                        "other",
                        "Mainboard",
                        model=f"{board_maker} {board}".strip(),
                        serial_number=real(dmi.get("board_serial")),
                    )
                )
        found.parts += [Part(f"port:{n}", "port", n, details=a) for n, a, _, _ in cards]
        for kind, listed in self.setup.items():
            if listed is None:
                found.keep_parts.add(kind)
            else:
                found.listed_parts.add(kind)
                found.parts += listed
        self._describe(found, v4 + v6, cards)
        return found

    def _recognise(self, found: Observed, dmi: dict[str, str], serial: str, cards: list[str]):
        ids = {("mac", card) for card in cards if tells_apart(card, found.kind)}
        smbios = dmi.get("product_uuid", "").lower()
        if re.fullmatch(r"[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}", smbios):
            # Boards without one of their own repeat a single character.
            if len(set(smbios.replace("-", ""))) > 3 and not smbios.startswith("03000200-0400"):
                ids.add(("uuid" if self.virtual else "smbios", smbios))
        if self.host:
            ids.add(("uuid", self.xen.get("INSTALLATION_UUID", "").lower()))
        elif self.xen.get("uuid", "").strip("0-"):
            ids.add(("uuid", self.xen["uuid"].lower()))
        if not self.virtual:
            ids.add(("serial", serial_key(found.fields["manufacturer"], serial)))
        found.identifiers = {(kind, value) for kind, value in ids if value}

    def _started(self, found: Observed) -> str:
        """Notes when it started, and gives that for people."""
        lines = [line.strip() for line in self.answers["boot"].out.splitlines()]
        if self.contained or len(lines) != 3 or not re.fullmatch(r"\d{9,11}", lines[1]):
            return ""  # a container tells that of the computer it runs on
        found.started = dt.datetime.fromtimestamp(int(lines[1]), dt.UTC)
        found.boot_id = lines[0] if re.fullmatch(r"[0-9a-f-]{32,36}", lines[0]) else ""
        return lines[2]

    def _describe(self, found, addresses: list[str], cards) -> None:
        answers = self.answers
        kernel = next(iter(answers["kernel"].lines), "")
        if kernel and not self.contained:
            found.noted["Kernel"] = kernel
        packages = [] if answers["packages"].status else answers["packages"].lines
        if not packages:
            found.keep_tables.add("Packages")
        health = {name: self.health(name) for name in answers.smart}
        found.facts = [
            ("Kernel", kernel),
            ("Last started", self._started(found)),
            ("All addresses", ", ".join(addresses)),
            ("MAC address in use now", self._in_use() if self.linux else ""),
            ("Packages", str(len(packages)) if packages else ""),
        ]
        disks = [
            (
                row["NAME"],
                real(row.get("MODEL")),
                real(row.get("SERIAL")),
                size_text(int(row["SIZE"])),
                health.get(re.sub(r"^(nvme\d+)n\d+$", r"\1", row["NAME"]), ""),
            )
            for row in ([] if self.contained else answers.disks())
        ]
        ports = [
            (name, state.capitalize(), f"{speed / 1000:g} Gb/s" if speed else "", card)
            for name, card, state, speed in cards
        ]
        tables = [
            Table("Port status", ("Port", "State", "Speed", "MAC address"), ports),
            Table("Disks now", ("Device", "Model", "Serial number", "Size", "Health"), disks),
            Table(
                "DHCP leases",
                ("IP address", "MAC address", "Name"),
                leases.read(answers["leases"].out),
            ),
            Table(
                "Packages",
                ("Name", "Version"),
                sorted(_package(line) for line in packages),
            ),
        ]
        found.tables = [table for table in tables if table.rows]
