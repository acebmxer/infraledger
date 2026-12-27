"""What is set in a group policy, from the files it keeps in the domain's SYSVOL share.

Decoded: security settings, the audit policy, settings kept in the registry, scripts, and
Preferences (app/collectors/ad_preferences.py).
The registry settings show the registry's own names: the friendly ones are in templates
that are often not in the domain. Everything else a policy can hold is only named.

Passwords have no place in the ledger, though people put them in policies: the values of
settings that sound like one, and the parameters of scripts and programs, are left out.
"""

from __future__ import annotations

import csv
import io
import os
import re
import struct
import uuid
from collections.abc import Callable, Iterator, Mapping
from dataclasses import dataclass

import smbclient
import spnego
from smbprotocol.connection import Connection
from smbprotocol.exceptions import SMBException
from smbprotocol.session import Session
from spnego.exceptions import SpnegoError

from app.collectors import ad_preferences, kerberos
from app.collectors.ad_preferences import COMMUNITIES, HIDDEN, NOT_SHOWN, SOUNDS_SECRET
from app.collectors.base import CollectorError

NOT_DECODED = "Present, not decoded"
_LARGEST_FILE = 8 * 1024 * 1024
_MOST_FILES = 5_000
_LONGEST = 400
_CONNECT = 15
# A server that falls silent is asked once more after this many seconds, and given up after
# as many again. The library reads it here, and otherwise takes 20 minutes.
os.environ.setdefault("SMB_EXPERIMENTAL_TRANSPORT_RECEIVE_TIMEOUT", "30")


@dataclass(frozen=True)
class Setting:
    # "Computer" or "User", and what sort of setting it is.
    area: str
    name: str
    value: str


# ---- reading the files ----


class Files:
    """The share with the policies, read over an encrypted connection of its own.

    ``ticket`` is that of the directory, for the server with this ``name``. Where there is none,
    or the share does not take it, the sign-in is NTLM, unless only Kerberos may be used."""

    def __init__(
        self,
        host: str,
        username: str,
        password: str,
        *,
        ticket: kerberos.Ticket | None = None,
        name: str = "",
        no_kerberos: str = "",
        only_kerberos: bool = False,
    ) -> None:
        self.host = host
        self._login = kerberos.NtlmOnly(username, password)
        self._ticket, self._name = ticket, name
        self._no_kerberos, self._only_kerberos = no_kerberos, only_kerberos
        self._open: dict[str, Connection] = {}
        self._how: dict[str, object] = {}

    def close(self) -> None:
        try:
            smbclient.reset_connection_cache(fail_on_error=False, connection_cache=self._open)
        except (OSError, SMBException):
            pass  # it is thrown away in any case

    @property
    def signed_in(self) -> str:
        """How, for the connection test, or empty when nothing was read."""
        if not self._how:
            return ""
        return kerberos.instead("NTLM", self._no_kerberos) if self._no_kerberos else "Kerberos"

    def _connect(self) -> None:
        """Once, at the first file."""
        if self._how:
            return
        if self._ticket:
            try:
                return self._sign_in(self._ticket.credential, self._name)
            except _NotTaken as exc:
                self._no_kerberos = kerberos.why(exc, "the file share")
                if self._only_kerberos:
                    raise
        self._sign_in(self._login, self.host)

    def _sign_in(self, login: spnego.Password | spnego.KerberosCCache, name: str) -> None:
        connection = Connection(uuid.uuid4(), self.host, 445)
        connection.connect(timeout=_CONNECT)
        self._open[f"{self.host.lower()}:445"] = connection
        session = Session(
            connection, username=login, require_encryption=True, hostname_override=name
        )
        try:
            session.connect()
        except (SMBException, SpnegoError) as exc:
            self.close()
            raise _NotTaken(str(exc)) from exc
        self._how = {
            "username": login,
            "encrypt": True,
            "connection_timeout": _CONNECT,
            "connection_cache": self._open,
        }

    def policy(self, domain: str, guid: str) -> dict[str, bytes | None]:
        """Every file of one policy by its path, in lower case with slashes. The contents
        only of those that are decoded."""
        top = rf"\\{self.host}\SYSVOL\{domain}\Policies\{{{guid.upper()}}}"
        found: dict[str, bytes | None] = {}
        try:
            self._connect()
            for path in self._walk(top):
                name = path[len(top) + 1 :].replace("\\", "/").lower()
                found[name] = self._read(path) if _reads(name) else None
        except (OSError, SMBException, SpnegoError, ValueError, _TooMuch, _NotTaken) as exc:
            words = f"The files of a policy cannot be read: {_why(exc)}."
            if isinstance(exc, _NotTaken) and self._no_kerberos:
                if self._only_kerberos:
                    words = kerberos.only("the file share", self._no_kerberos)
                else:
                    words = kerberos.tried_before(words, self._no_kerberos)
            raise CollectorError(words) from exc
        return found

    def _walk(self, folder: str) -> Iterator[str]:
        folders, seen = [folder], 0
        while folders:
            here = folders.pop()
            for entry in smbclient.scandir(here, **self._how):
                seen += 1
                if seen > _MOST_FILES:
                    raise _TooMuch
                if entry.is_dir():
                    folders.append(f"{here}\\{entry.name}")
                else:
                    yield f"{here}\\{entry.name}"

    def _read(self, path: str) -> bytes:
        with smbclient.open_file(path, mode="rb", share_access="r", **self._how) as file:
            data = file.read(_LARGEST_FILE + 1)
        if len(data) > _LARGEST_FILE:
            raise _TooMuch
        return data


class _NotTaken(Exception):
    """The file share did not take the sign-in."""


class _TooMuch(Exception):
    """A policy larger than any real one."""


def _why(exc: Exception) -> str:
    """In words of our own: the library's hold addresses and codes."""
    text = str(exc)
    if isinstance(exc, _TooMuch):
        return "they are too large"
    if "ACCESS_DENIED" in text or isinstance(exc, PermissionError):
        return "this account may not read them"
    if "ACCOUNT_RESTRICTION" in text or "0xc000006e" in text:
        return "the account may not sign in there, as in the group Protected Users"
    if "NOT_SUPPORTED" in text:
        return "the file share does not take the sign-in, as when NTLM is turned off"
    if "LOGON_FAILURE" in text or isinstance(exc, SpnegoError | _NotTaken):
        return "the file share does not accept the login"
    if "OBJECT" in text and "NOT_FOUND" in text or isinstance(exc, FileNotFoundError):
        return "they are not there"
    return "the file share (port 445) does not answer, or not with encryption"


_SECURITY = "machine/microsoft/windows nt/secedit/gpttmpl.inf"
_AUDIT = "machine/microsoft/windows nt/audit/audit.csv"
_REGISTRY = re.compile(r"(machine|user)/registry\.pol")
_SCRIPTS = re.compile(r"(machine|user)/scripts/(ps)?scripts\.ini")
_PREFERENCES = re.compile(r"(machine|user)/preferences/([^/]+)/\2\.xml")


def _reads(name: str) -> bool:
    return bool(
        name in (_SECURITY, _AUDIT, "gpo.cmt")
        or _REGISTRY.fullmatch(name)
        or _SCRIPTS.fullmatch(name)
        or _PREFERENCES.fullmatch(name)
    )


# ---- text files ----


def _text(raw: bytes) -> str:
    if raw.startswith((b"\xff\xfe", b"\xfe\xff")):
        return raw.decode("utf-16", "replace")
    if raw[1:2] == b"\0":
        return raw.decode("utf-16-le", "replace")
    return raw.decode("utf-8-sig", "replace")


def _sections(raw: bytes) -> dict[str, list[tuple[str, str]]]:
    """An .ini file as {section: [(name, value)]}. A line without = has an empty value."""
    found: dict[str, list[tuple[str, str]]] = {}
    current: list[tuple[str, str]] = []
    for line in _text(raw).splitlines():
        line = line.strip()
        if line.startswith("[") and line.endswith("]"):
            current = found.setdefault(line[1:-1].strip().lower(), [])
        elif line and not line.startswith(";"):
            name, _, value = line.partition("=")
            current.append((name.strip(), value.strip()))
    return found


def comment(files: Mapping[str, bytes | None]) -> str:
    """What the policy's maker wrote about it."""
    return _text(files.get("gpo.cmt") or b"").strip("\0\r\n ")


# ---- security settings ----

_ON = {"0": "Disabled", "1": "Enabled"}
_AUDITED = {"0": "No auditing", "1": "Success", "2": "Failure", "3": "Success and failure"}
_START = {"2": "Automatic", "3": "Manual", "4": "Disabled"}
_ACCESS = {
    "minimumpasswordlength": "Minimum password length",
    "passwordhistorysize": "Passwords remembered",
    "minimumpasswordage": "Minimum password age in days",
    "maximumpasswordage": "Maximum password age in days",
    "passwordcomplexity": "Password must meet complexity requirements",
    "cleartextpassword": "Store passwords using reversible encryption",
    "requirelogontochangepassword": "Require sign-in to change the password",
    "lockoutbadcount": "Failed sign-ins before a lockout",
    "resetlockoutcount": "Reset the count of failed sign-ins after minutes",
    "lockoutduration": "Lockout duration in minutes",
    "allowadministratorlockout": "Allow Administrator account lockout",
    "forcelogoffwhenhourexpire": "Force logoff when logon hours expire",
    "newadministratorname": "Rename administrator account",
    "newguestname": "Rename guest account",
    "enableadminaccount": "Administrator account",
    "enableguestaccount": "Guest account",
    "lsaanonymousnamelookup": "Allow anonymous SID/Name translation",
    "maxticketage": "Maximum lifetime for user ticket in hours",
    "maxrenewage": "Maximum lifetime for user ticket renewal in days",
    "maxserviceage": "Maximum lifetime for service ticket in minutes",
    "maxclockskew": "Maximum clock difference in minutes",
    "ticketvalidateclient": "Enforce user logon restrictions",
}
_SWITCHES = {
    "passwordcomplexity",
    "cleartextpassword",
    "requirelogontochangepassword",
    "allowadministratorlockout",
    "forcelogoffwhenhourexpire",
    "enableadminaccount",
    "enableguestaccount",
    "lsaanonymousnamelookup",
    "ticketvalidateclient",
}
_EVENTS = {
    "auditsystemevents": "Audit system events",
    "auditlogonevents": "Audit logon events",
    "auditobjectaccess": "Audit object access",
    "auditprivilegeuse": "Audit privilege use",
    "auditpolicychange": "Audit policy change",
    "auditaccountmanage": "Audit account management",
    "auditprocesstracking": "Audit process tracking",
    "auditdsaccess": "Audit directory service access",
    "auditaccountlogon": "Audit account logon events",
}
_RIGHTS = {
    "seassignprimarytokenprivilege": "Replace a process level token",
    "seauditprivilege": "Generate security audits",
    "sebackupprivilege": "Back up files and directories",
    "sebatchlogonright": "Log on as a batch job",
    "sechangenotifyprivilege": "Bypass traverse checking",
    "secreateglobalprivilege": "Create global objects",
    "secreatepagefileprivilege": "Create a pagefile",
    "secreatepermanentprivilege": "Create permanent shared objects",
    "secreatesymboliclinkprivilege": "Create symbolic links",
    "secreatetokenprivilege": "Create a token object",
    "sedebugprivilege": "Debug programs",
    "sedelegatesessionuserimpersonateprivilege": "Obtain an impersonation token for another "
    "user in the same session",
    "sedenybatchlogonright": "Deny log on as a batch job",
    "sedenyinteractivelogonright": "Deny log on locally",
    "sedenynetworklogonright": "Deny access to this computer from the network",
    "sedenyremoteinteractivelogonright": "Deny log on through Remote Desktop Services",
    "sedenyservicelogonright": "Deny log on as a service",
    "seenabledelegationprivilege": "Enable computer and user accounts to be trusted for delegation",
    "seimpersonateprivilege": "Impersonate a client after authentication",
    "seincreasebasepriorityprivilege": "Increase scheduling priority",
    "seincreasequotaprivilege": "Adjust memory quotas for a process",
    "seincreaseworkingsetprivilege": "Increase a process working set",
    "seinteractivelogonright": "Allow log on locally",
    "seloaddriverprivilege": "Load and unload device drivers",
    "selockmemoryprivilege": "Lock pages in memory",
    "semachineaccountprivilege": "Add workstations to domain",
    "semanagevolumeprivilege": "Perform volume maintenance tasks",
    "senetworklogonright": "Access this computer from the network",
    "seprofilesingleprocessprivilege": "Profile single process",
    "serelabelprivilege": "Modify an object label",
    "seremoteinteractivelogonright": "Allow log on through Remote Desktop Services",
    "seremoteshutdownprivilege": "Force shutdown from a remote system",
    "serestoreprivilege": "Restore files and directories",
    "sesecurityprivilege": "Manage auditing and security log",
    "seservicelogonright": "Log on as a service",
    "seshutdownprivilege": "Shut down the system",
    "sesyncagentprivilege": "Synchronize directory service data",
    "sesystemenvironmentprivilege": "Modify firmware environment values",
    "sesystemprofileprivilege": "Profile system performance",
    "sesystemtimeprivilege": "Change the system time",
    "setakeownershipprivilege": "Take ownership of files or other objects",
    "setcbprivilege": "Act as part of the operating system",
    "setimezoneprivilege": "Change the time zone",
    "setrustedcredmanaccessprivilege": "Access Credential Manager as a trusted caller",
    "seundockprivilege": "Remove computer from docking station",
}
# Sections that only give a security descriptor per file, key or service.
_ONLY_NAMED = {
    "file security": "Permissions on files",
    "registry keys": "Permissions on registry keys",
    "application log": "Settings of the application log",
    "security log": "Settings of the security log",
    "system log": "Settings of the system log",
}

Names = Callable[[str], str]


def _people(value: str, name_of: Names) -> str:
    """*S-1-5-32-544,alice as names."""
    names = [name_of(one.strip().lstrip("*")) for one in value.split(",") if one.strip()]
    return ", ".join(sorted(names, key=str.lower)) or "Nobody"


def _security(raw: bytes, name_of: Names) -> Iterator[Setting]:
    for section, lines in _sections(raw).items():
        area = "Computer, security"
        for name, value in lines:
            key, plain = name.lower(), value.strip('"')
            match section:
                case "system access" | "kerberos policy":
                    shown = _ON.get(plain, plain) if key in _SWITCHES else plain
                    yield Setting(area, _ACCESS.get(key, name), shown)
                case "event audit":
                    yield Setting(area, _EVENTS.get(key, name), _AUDITED.get(plain, plain))
                case "privilege rights":
                    yield Setting(area, _RIGHTS.get(key, name), _people(value, name_of))
                case "registry values":
                    kind, _, data = value.partition(",")
                    data = data.strip('"') or "Empty"
                    yield Setting(area, *_guarded(name, data, int(kind) if kind.isdigit() else 0))
                case "group membership":
                    who, _, how = name.rpartition("__")
                    words = "Members of" if how.lower() == "members" else "Groups that hold"
                    group = name_of(who.lstrip("*"))
                    yield Setting(area, f"{words} {group}", _people(value, name_of))
                case "service general setting":
                    service, *rest = next(csv.reader([name]), [name])
                    start = rest[0] if rest else plain.split(",")[0]
                    yield Setting(area, f"Service {service}", _START.get(start, start))
        if section in _ONLY_NAMED and lines:
            yield Setting(area, _ONLY_NAMED[section], NOT_DECODED)


def _audit(raw: bytes) -> Iterator[Setting]:
    for row in csv.DictReader(io.StringIO(_text(raw))):
        name, value = row.get("Subcategory"), row.get("Setting Value")
        if name and value is not None:
            yield Setting("Computer, audit", name.strip(), _AUDITED.get(value.strip(), value))


# ---- settings kept in the registry ----

_TEXT, _EXPANDED, _NUMBER, _LINES, _LONG_NUMBER = 1, 2, 4, 7, 11


def _guarded(name: str, value: str, kind: int) -> tuple[str, str]:
    """What may be told of a value: its name and itself. ``kind``: its type in the registry.
    Numbers and switches say how passwords are handled; text may be one, also of digits."""
    key, _, last = name.rpartition("\\")
    number = kind in (_NUMBER, _LONG_NUMBER)
    secret = SOUNDS_SECRET.search(last.rpartition("/")[2]) or COMMUNITIES.search(key)
    if secret and not number and value != "Empty":
        value = HIDDEN
    return ad_preferences.shown_at(key, last, number), value


def _registry_value(kind: int, data: bytes) -> str:
    if kind in (_TEXT, _EXPANDED):
        return data.decode("utf-16-le", "replace").rstrip("\0") or "Empty"
    if kind == _LINES:
        lines = data.decode("utf-16-le", "replace").rstrip("\0").split("\0")
        return ", ".join(filter(None, lines)) or "Empty"
    if kind == _NUMBER and len(data) == 4 or kind == _LONG_NUMBER and len(data) == 8:
        return str(int.from_bytes(data, "little"))
    return f"{len(data)} bytes"


def _registry(raw: bytes, side: str) -> Iterator[Setting]:
    """Registry.pol: [key;value;type;size;data], again and again, in UTF-16."""
    if raw[:8] != b"PReg\x01\0\0\0":
        raise ValueError("not a registry policy file")
    at = 8

    def text() -> str:
        nonlocal at
        end = at
        while raw[end : end + 2] != b"\0\0":
            end += 2
            if end >= len(raw):
                raise ValueError("cut off")
        found = raw[at:end].decode("utf-16-le", "replace")
        at = end + 2
        return found

    def expect(sign: str) -> None:
        nonlocal at
        if raw[at : at + 2] != sign.encode("utf-16-le"):
            raise ValueError("damaged")
        at += 2

    while at < len(raw):
        expect("[")
        key = text()
        expect(";")
        name = text()
        expect(";")
        kind = struct.unpack_from("<I", raw, at)[0]
        at += 4
        expect(";")
        size = struct.unpack_from("<I", raw, at)[0]
        at += 4
        expect(";")
        data = raw[at : at + size]
        at += size
        expect("]")
        gone = re.match(r"\*\*(del\.|delvals|deletevalues|deletekeys|soft\.|securekey)", name, re.I)
        area = f"{side}, registry"
        if not gone:
            full = f"{key}\\{name}" if name else key
            yield Setting(area, *_guarded(full, _registry_value(kind, data), kind))
        elif gone[1].lower() in ("del.", "soft."):
            full = f"{key}\\{name[gone.end() :]}"
            removed = ad_preferences.shown_at(key, name[gone.end() :], True)
            if gone[1].lower() == "del.":
                yield Setting(area, removed, "Removed from the registry")
            else:
                full, value = _guarded(full, _registry_value(kind, data), kind)
                yield Setting(area, full, f"{value}, only when nothing is set yet")
        elif gone[1].lower() == "delvals":
            everything = ad_preferences.shown_at(key, "*", False)
            yield Setting(area, everything, "Everything else in this key is removed")
        elif gone[1].lower() != "securekey":
            names = data.decode("utf-16-le", "replace").rstrip("\0")
            if gone[1].lower() == "deletekeys":
                removed = ad_preferences.shown_at(f"{key}\\{names}", "", False)
            else:
                removed = ad_preferences.shown_at(key, names, True)
            yield Setting(area, removed, "Removed from the registry")


# ---- scripts ----


def _scripts(raw: bytes, side: str, powershell: bool) -> Iterator[Setting]:
    for section, lines in _sections(raw).items():
        if section not in ("startup", "shutdown", "logon", "logoff"):
            continue
        given = {name.lower(): value for name, value in lines}
        number = 0
        while script := given.get(f"{number}cmdline"):
            kind = "PowerShell script" if powershell else "script"
            extra = ", with parameters" if given.get(f"{number}parameters") else ""
            name = f"{section.capitalize()} {kind} {number + 1}"
            yield Setting(f"{side}, scripts", name, script + extra)
            number += 1


# ---- a whole policy ----

_ALSO = (
    (r"(machine|user)/preferences/([^/]+)/.*", "Preferences: {}"),
    (r"(machine|user)/applications/.*\.aas()", "Software installation"),
    (r"(machine|user)/documents & settings/.*()", "Folder redirection"),
    (r"(machine|user)/microsoft/ieak/.*()", "Internet Explorer maintenance"),
    (r"(machine|user)/vgp/vtla/(.+)/manifest\.xml", "Samba: {}"),
)
_IGNORED = re.compile(
    r"gpt\.ini|gpo\.cmt|(machine|user)/(comment\.cmtx|scripts/.*|vgp/.*|adm/.*)|adm/.*", re.I
)
# Kept in the directory instead of in files, by the ID of what applies it.
_IN_DIRECTORY = {
    "0acdd40c-75ac-47ab-baa0-bf6de7e7fe63": "Wireless networks",
    "b587e2b1-4d59-4e7e-aed9-22b9df11d053": "Wired networks",
    "e437bc1c-aa7d-11d2-a382-00c04f991e27": "IP security",
}


def settings(
    files: Mapping[str, bytes | None], extensions: Mapping[str, str], name_of: Names
) -> tuple[list[Setting], list[str]]:
    """Everything set in a policy, and the files that could not be understood.
    ``extensions``: per side, which parts of Windows the policy says it is for."""
    found: list[Setting] = []
    damaged: list[str] = []
    for name, raw in sorted(files.items()):
        side = "User" if name.startswith("user/") else "Computer"
        if raw is None:
            found += _named(name, side)
            continue
        try:
            if name == _SECURITY:
                found += _security(raw, name_of)
            elif name == _AUDIT:
                found += _audit(raw)
            elif _REGISTRY.fullmatch(name):
                found += _registry(raw, side)
            elif _SCRIPTS.fullmatch(name):
                found += _scripts(raw, side, "/psscripts" in name)
            elif _PREFERENCES.fullmatch(name):
                area = f"{side}, preferences"
                found += [Setting(area, *one) for one in ad_preferences.items(_text(raw))]
        except (ValueError, struct.error, csv.Error):
            damaged.append(name)
    for side, text in extensions.items():
        for guid, words in _IN_DIRECTORY.items():
            if f"[{{{guid}}}" in text.lower():
                found.append(Setting(f"{side}, other", words, NOT_DECODED))
    once: dict[tuple[str, str], Setting] = {}
    for one in found:
        name, number = one.name, 1
        # Two communities of SNMP have the same name here, and are not the same.
        while NOT_SHOWN in name and (one.area, name) in once:
            number += 1
            name = f"{one.name} ({number})"
        once[one.area, name] = Setting(one.area, name, one.value)
    return [
        Setting(one.area, one.name[:_LONGEST], one.value[:_LONGEST]) for one in once.values()
    ], damaged


def _named(name: str, side: str) -> Iterator[Setting]:
    for pattern, words in _ALSO:
        if match := re.fullmatch(pattern, name):
            yield Setting(f"{side}, other", words.format(match[2]), NOT_DECODED)
            return
    if not _IGNORED.fullmatch(name):
        yield Setting(f"{side}, other", f"File {name}", NOT_DECODED)
