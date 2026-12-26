"""A Synology NAS over the API of its own pages (DSM 6 and newer).

Only the questions listed here are ever asked, each of which only reads. All of them are sent
as the body of a POST, because addresses of pages end up in logs. The login never goes over an
unencrypted line.
"""

from __future__ import annotations

import datetime as dt
import json
import re
from collections.abc import Mapping
from typing import Any, NamedTuple

from app.collectors.base import CollectorError, Listing, Observed, Part, Refused, Table
from app.collectors.networks import Port, networks
from app.collectors.values import mac, real, serial_key, size_text, tells_apart
from app.collectors.values import text as _text
from app.collectors.web import Unavailable, Web

SELF = "self"
_AUTH = "SYNO.API.Auth"


class _Question(NamedTuple):
    what: str
    api: str
    method: str
    # The newest version whose answer is known here.
    version: int
    given: dict[str, str] = {}
    # Comes with a package, or is only on some models.
    extra: bool = False


_QUESTIONS = {
    "about": _Question("Model and serial number", "SYNO.DSM.Info", "getinfo", 2),
    "system": _Question("System", "SYNO.Core.System", "info", 3),
    "network": _Question("Network ports", "SYNO.DSM.Network", "list", 2),
    "storage": _Question("Disks and volumes", "SYNO.Storage.CGI.Storage", "load_info", 1),
    "shares": _Question("Shared folders", "SYNO.Core.Share", "list", 1),
    "packages": _Question("Packages", "SYNO.Core.Package", "list", 2),
    "guests": _Question("Virtual machines", "SYNO.Virtualization.Guest", "list", 2, extra=True),
}

# Why a sign-in was refused, by number.
_REFUSALS = {
    400: "the username or password is wrong",
    401: "the account is turned off",
    402: "the account may not sign in to DSM",
    403: "the account wants a code of a second step, which nobody can type in here",
    404: "the account wants a code of a second step, which nobody can type in here",
    406: "the account must first set up a second step to sign in",
    407: "it has blocked the address of InfraLedger after too many wrong sign-ins",
    408: "the password has expired",
    409: "the password has expired",
    410: "the password must be changed first",
    411: "the account is locked",
}
# The API, the method or the version does not exist.
_NOT_THERE = (102, 103, 104)
_NOT_ALLOWED = (105, 160)
# The session ended, or was ended by another.
_SIGNED_OUT = (106, 107, 119)

_LAYOUTS = {
    "basic": "Basic",
    "raid_linear": "JBOD",
    "raid_0": "RAID 0",
    "raid_1": "RAID 1",
    "raid_5": "RAID 5",
    "raid_6": "RAID 6",
    "raid_10": "RAID 10",
    "raid_5+spare": "RAID 5 with a spare",
    "raid_f1": "RAID F1",
    "shr": "SHR",
    "shr_without_disk_protect": "SHR without protection",
    "shr_with_1_disk_protect": "SHR",
    "shr_with_2_disk_protect": "SHR-2",
}
# A port of the box itself; with Open vSwitch it has that in front.
_CARD = re.compile(r"(?:ovs_)?(eth\d+)")


# ---- talking to it ----


class _Told(Exception):
    """It answered with the number of an error."""

    def __init__(self, code: int) -> None:
        super().__init__(f"it answered with error {code}")
        self.code = code


class Client:
    def __init__(self, settings: Mapping[str, Any], login: Mapping[str, str]) -> None:
        host, port = settings["host"], settings["port"]
        self.where = host if port == 5001 else f"{host} port {port}"
        self.host = host
        self._url = f"https://{f'[{host}]' if ':' in host else host}:{port}"
        self._certificate = settings.get("certificate")
        self._login = login
        # What goes with every question once signed in.
        self._session: dict[str, str] = {}
        self._read: tuple[dict[str, Any], dict[str, str]] | None = None

    def __enter__(self) -> Client:
        return self

    def __exit__(self, *_: object) -> None:
        pass

    def fetch(self) -> tuple[dict[str, Any], dict[str, str]]:
        """What each question was answered with, and per question why it was not. Asked only
        once, however often it is called."""
        if self._read is None:
            web = Web(self._url, {}, self._certificate)
            try:
                self._read = self._fetch(web)
            finally:
                web.close()
        return self._read

    def _fetch(self, web: Web) -> tuple[dict[str, Any], dict[str, str]]:
        names = ",".join([_AUTH, *(one.api for one in _QUESTIONS.values())])
        try:
            # Which of them it has, and where. It tells this to everyone, so no login is sent
            # to anything that is no Synology.
            given = {"api": "SYNO.API.Info", "version": "1", "method": "query", "query": names}
            there = self._ask(web, "query.cgi", given)
            if not isinstance(there, dict) or _AUTH not in there:
                raise Unavailable("the answer is not from its API")
        except (Unavailable, _Told) as exc:
            raise CollectorError(
                f"{self.where} does not answer as a Synology does: {exc}. It needs DSM 6 or "
                "newer, and the port of its pages over HTTPS, usually 5001."
            ) from exc
        self._sign_in(web, there)
        try:
            return self._ask_all(web, there)
        finally:
            try:
                self._call(web, there, _AUTH, "logout", 7, quiet=True)
            except (CollectorError, Unavailable, _Told):
                pass  # it ends by itself after a while

    def _sign_in(self, web: Web, there: dict[str, Any]) -> None:
        given = {
            "account": self._login["username"],
            "passwd": self._login["password"],
            "format": "sid",
            "enable_syno_token": "yes",
        }
        try:
            told = self._call(web, there, _AUTH, "login", 7, given, quiet=True)
        except _Told as exc:
            if exc.code in _REFUSALS:
                raise Refused(
                    f"{self.where} does not accept the login: {_REFUSALS[exc.code]}."
                ) from exc
            raise CollectorError(f"{self.where} did not let the user sign in: {exc}.") from exc
        except Unavailable as exc:
            raise CollectorError(f"{self.where} did not let the user sign in: {exc}.") from exc
        session = _text(_dict(told).get("sid"))
        if not session:
            raise CollectorError(f"{self.where} did not let the user sign in: it gave no session.")
        self._session = {"_sid": session}
        # Wanted where the protection against forged questions is turned on.
        if token := _text(_dict(told).get("synotoken")):
            self._session["SynoToken"] = token

    def _ask_all(self, web: Web, there: dict[str, Any]) -> tuple[dict[str, Any], dict[str, str]]:
        answers: dict[str, Any] = {}
        failed: dict[str, str] = {}
        for key, one in _QUESTIONS.items():
            if one.api not in there:
                answers[key] = None
                continue
            try:
                answers[key] = self._call(web, there, one.api, one.method, one.version, one.given)
            except _Told as exc:
                if exc.code in _SIGNED_OUT:
                    raise CollectorError(f"{self.where} ended the session too early.") from exc
                if exc.code in _NOT_THERE:
                    answers[key] = None
                elif exc.code in _NOT_ALLOWED:
                    failed[key] = "only a user in the group administrators may read it"
                else:
                    failed[key] = str(exc)
            except Unavailable as exc:
                failed[key] = str(exc)
        return answers, failed

    def _call(
        self,
        web: Web,
        there: dict[str, Any],
        api: str,
        method: str,
        version: int,
        given: Mapping[str, str] | None = None,
        *,
        quiet: bool = False,
    ) -> Any:
        about = _dict(there[api])
        path = _text(about.get("path"))
        if not re.fullmatch(r"\w[\w/]*\.cgi", path):
            raise Unavailable("it does not say where to ask")
        newest = about.get("maxVersion")
        version = min(version, newest) if isinstance(newest, int) else version
        body = {"api": api, "version": str(version), "method": method}
        return self._ask(web, path, body | dict(given or {}) | self._session, quiet=quiet)

    @staticmethod
    def _ask(web: Web, path: str, given: dict[str, str], *, quiet: bool = False) -> Any:
        """``quiet``: about the session, so no part of a sample."""
        name = f"{given['api']} {given['method']}"
        answer = web.ask("POST", f"/webapi/{path}", data=given, note="" if quiet else name)
        if answer.is_redirect:
            raise web.elsewhere(answer)
        if answer.status_code != 200:
            raise Unavailable(f"it answered with error {answer.status_code}")
        try:
            told = json.loads(answer.content)
        except ValueError as exc:
            raise Unavailable("the answer is not from its API") from exc
        if not isinstance(told, dict) or "success" not in told:
            # DSM 6 can give the storage without anything around it.
            if isinstance(told, dict) and "disks" in told:
                return told
            raise Unavailable("the answer is not from its API")
        if told["success"] is not True:
            code = _dict(told.get("error")).get("code")
            raise _Told(code if isinstance(code, int) else 100)
        return told.get("data")


def connect(settings: dict, login: dict[str, str]) -> Client:
    return Client(settings, login)


# Where the list is in an answer, for counting.
_LISTS = {"network": "interfaces", "shares": "shares", "packages": "packages", "guests": "guests"}


def check(client: Client) -> tuple[list[tuple[str, int | None, str]], None]:
    answers, failed = client.fetch()
    found: list[tuple[str, int | None, str]] = []
    for key, one in _QUESTIONS.items():
        if key in failed:
            found.append((one.what, None, failed[key]))
        elif key == "storage" and answers[key] is not None:
            for name, what in (("disks", "Disks"), ("volumes", "Volumes")):
                found.append((what, len(_rows(answers[key], name)), ""))
        elif answers[key] is not None:
            count = len(_rows(answers[key], _LISTS[key])) if key in _LISTS else 1
            found.append((one.what, count, ""))
        elif not one.extra:
            found.append((one.what, None, "this version of DSM does not offer it"))
    return found, None


def read(client: Client) -> Listing:
    answers, failed = client.fetch()
    if not (_dict(answers.get("about")) or _dict(answers.get("system"))):
        why = failed.get("system") or failed.get("about") or "the answer is empty"
        raise CollectorError(f"System: {why}.")
    listing = Listing(scopes={""})
    nas = _Nas(client.host, answers, set(failed))
    listing.objects = [nas.observe(), *nas.storage(), *nas.networks()]
    listing.problems = [f"{_QUESTIONS[key].what}: {why}." for key, why in failed.items()]
    listing.complete = not failed
    return listing


# ---- what the answers mean ----


def _dict(value: object) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _rows(value: object, name: str) -> list[dict[str, Any]]:
    rows = _dict(value).get(name)
    return [row for row in rows if isinstance(row, dict)] if isinstance(rows, list) else []


def _number(value: object) -> int:
    """It writes sizes as text, and others as a number."""
    if isinstance(value, str) and value.isascii() and value.isdigit():
        return int(value)
    whole = isinstance(value, int) and not isinstance(value, bool)
    return value if whole and value > 0 else 0


def _state(value: object) -> str:
    """ "has_not_run_yet" as "Has not run yet"."""
    return _text(value).replace("_", " ").capitalize()


def _warm(value: object) -> str:
    return f"{_number(value)} °C" if _number(value) else ""


class _Nas:
    def __init__(self, where: str, answers: dict[str, Any], failed: set[str]) -> None:
        self.where = where
        self.failed = failed
        self.about = _dict(answers.get("about"))
        self.system = _dict(answers.get("system"))
        self.network = _dict(answers.get("network"))
        self.ports = _rows(self.network, "interfaces")
        storage = answers.get("storage")
        self.disks = _rows(storage, "disks")
        self.pools = _rows(storage, "storagePools")
        self.volumes = _rows(storage, "volumes")
        self.shares = _rows(answers.get("shares"), "shares")
        self.packages = _rows(answers.get("packages"), "packages")
        self.guests = _rows(answers.get("guests"), "guests")
        self.model = real(self.system.get("model")) or real(self.about.get("model"))
        # DSM as a virtual machine, on a Synology or elsewhere.
        self.virtual = self.model.replace(" ", "").lower().startswith("virtualdsm")

    # -- parts --

    def _cards(self) -> list[tuple[str, str]]:
        """(name, MAC address)"""
        found = {}
        for row in self.ports:
            if named := _CARD.fullmatch(_text(row.get("id"))):
                found.setdefault(named[1], mac(_text(row.get("mac"))))
        return list(found.items())

    def _addresses(self) -> tuple[list[str], list[str]]:
        found: dict[str, list[str]] = {"ip": [], "ipv6": []}
        for row in self.ports:
            for version, into in found.items():
                for one in _rows(row, version):
                    address = _text(one.get("address"))
                    # What it gives itself when nothing else does is no address to find it at.
                    local = address.startswith(("169.254.", "127.")) or one.get("scope") == "link"
                    if address and not local and address not in into:
                        into.append(address)
        return found["ip"], found["ipv6"]

    def _disk_parts(self) -> list[Part]:
        found: dict[str, Part] = {}
        for row in self.disks:
            serial, name = real(row.get("serial")), self._disk_name(row)
            if not (serial or name):
                continue
            bus = _text(row.get("diskType")).upper().replace("NVME", "NVMe")
            kind = "HDD" if not row.get("isSsd") else "NVMe" if "NVMe" in bus else "SSD"
            # The keys and names are those of SSH: it is the same disk in either way.
            key = f"disk:{serial}" if serial else f"disk:{name}"
            size = size_text(_number(row.get("size_total")))
            found.setdefault(
                key,
                Part(
                    key,
                    "disk",
                    kind if serial and not self.virtual else name,
                    model=real(row.get("model")),
                    serial_number=serial,
                    details=" ".join(filter(None, [size, bus])),
                ),
            )
        return list(found.values())

    @staticmethod
    def _disk_name(row: dict[str, Any]) -> str:
        # The long one also says in which expansion unit it is.
        return _text(row.get("longName")) or _text(row.get("name")) or _text(row.get("id"))

    # -- its volumes --

    def storage(self) -> list[Observed]:
        """Each volume, and each pool that has none, such as one for iSCSI alone."""
        pools = {_text(row.get("id")): row for row in self.pools}
        found, used = [], set()
        for row in self.volumes:
            within = _text(row.get("pool_path"))
            used.add(within)
            path = _text(row.get("vol_path")) or f"/{_text(row.get('id')).replace('_', '')}"
            kind = _text(row.get("fs_type"))
            called = {"btrfs": "Btrfs", "ext4": "ext4"}.get(kind, kind)
            words = f"Volume ({called})" if called else "Volume"
            found.append(self._store(f"volume:{path}", path, words, row, pools.get(within, {})))
        for key, row in pools.items():
            if key and key not in used:
                name = f"Storage Pool {_number(row.get('num_id')) or key}"
                found.append(self._store(f"pool:{key}", name, "Storage pool", row, row))
        return found

    def _store(
        self, key: str, name: str, kind: str, row: dict[str, Any], pool: dict[str, Any]
    ) -> Observed:
        found = Observed(key, "storage", name, links={("part_of", SELF)})
        sizes = _dict(row.get("size"))
        size, used = _number(sizes.get("total")), _number(sizes.get("used"))
        found.fields = {"name": name, "storage_type": kind, "capacity": size_text(size)}
        if size:
            found.sizes["capacity"] = size
        layout = _text(pool.get("device_type")) or _text(row.get("device_type"))
        named = [one for one in pool.get("disks") or row.get("disks") or [] if _text(one)]
        spare = {_text(one.get("id")) for one in _rows(pool, "spares")}
        counted = f" of {len(named)} disks" if len(named) > 1 else ""
        number = _number(pool.get("num_id"))
        found.facts = [
            ("State", _state(row.get("status"))),
            ("Layout", _LAYOUTS.get(layout, _state(layout)) + counted if layout else ""),
            ("Storage pool", str(number or "") if pool is not row else ""),
            ("Free", size_text(size - used) if size and "used" in sizes else ""),
        ]
        disks = {_text(one.get("id")): one for one in self.disks}
        rows = [
            (
                self._disk_name(disks.get(one, {})) or one,
                real(disks.get(one, {}).get("serial")),
                "Spare" if one in spare else "Data",
                _state(disks.get(one, {}).get("status")),
            )
            for one in [*named, *sorted(spare - set(named))]
        ]
        if rows:
            found.tables = [Table("Disks", ("Disk", "Serial number", "Use", "State"), rows)]
        return found

    # -- the networks it is in --

    def networks(self) -> list[Observed]:
        found = []
        for row in self.ports:
            port = Port(_text(row.get("id")))
            for one in _rows(row, "ip"):
                port.addresses.append(f"{_text(one.get('address'))}/{_text(one.get('netmask'))}")
            for one in _rows(row, "ipv6"):
                port.addresses.append(f"{_text(one.get('address'))}/{one.get('prefix_length')}")
            found.append(port)
        return networks(SELF, found, {})

    # -- all of it --

    def observe(self) -> Observed:
        kind = "vm" if self.virtual else "device"
        name = _text(self.network.get("hostname")) or self.where
        found = Observed(SELF, kind, name)
        cards = self._cards()
        v4, v6 = self._addresses()
        serial = real(self.system.get("serial")) or real(self.about.get("serial"))
        version = _text(self.system.get("firmware_ver")) or _text(self.about.get("version_string"))
        memory = _number(self.system.get("ram_size")) or _number(self.about.get("ram"))
        cores = _number(self.system.get("cpu_cores"))
        found.fields = {
            "name": name,
            "os": version if version.startswith("DSM") else f"DSM {version}".strip(),
            "ip_address": ", ".join(v4 or v6),
            "mac_address": ", ".join(dict.fromkeys(card for _, card in cards if card)),
            "memory": size_text(memory * 1024**2),
        }
        if memory:
            found.sizes["memory"] = memory * 1024**2
            found.exact_sizes.add("memory")
        if self.virtual:
            found.fields["cpus"] = str(cores or "")
        else:
            found.fields |= {
                "device_type": "NAS",
                "manufacturer": "Synology",
                "model": self.model,
                "serial_number": serial,
            }
            words = [_text(self.system.get(f"cpu_{key}")) for key in ("vendor", "family", "series")]
            # It writes this one in capitals.
            chip = " ".join(filter(None, words)).replace("INTEL", "Intel")
            if chip:
                about = f"{cores} cores" if cores > 1 else ""
                found.parts.append(Part("cpu:1", "cpu", "1", model=chip, details=about))
        if number := serial_key("Synology", serial):
            found.identifiers.add(("serial", number))
        found.identifiers |= {("mac", card) for _, card in cards if tells_apart(card, kind)}
        found.parts += self._disk_parts()
        found.parts += [Part(f"port:{n}", "port", n, details=card) for n, card in cards]
        if "storage" in self.failed:
            found.keep_parts.add("disk")
        if "system" in self.failed:
            found.keep_parts.add("cpu")
        if "network" in self.failed:
            found.fill_fields.add("name")
            found.keep_parts.add("port")
            found.keep_fields |= {"ip_address", "mac_address"}
        self._describe(found, v4 + v6)
        return found

    def _describe(self, found: Observed, addresses: list[str]) -> None:
        running = _number(self.about.get("uptime"))
        since = dt.datetime.now(dt.UTC) - dt.timedelta(seconds=min(running, 10**9))
        if running:
            found.started = since
        if "packages" in self.failed:
            found.keep_tables.add("Packages")
        found.facts = [
            ("All addresses", ", ".join(addresses)),
            ("Running since", since.strftime("%Y-%m-%d %H:%M UTC") if running else ""),
        ]
        warm = self.system.get("sys_temp") or self.about.get("temperature")
        disks = [
            (
                self._disk_name(row),
                real(row.get("model")),
                real(row.get("serial")),
                size_text(_number(row.get("size_total"))),
                _warm(row.get("temp")),
                _state(row.get("smart_status")),
            )
            for row in self.disks
        ]
        shares = [
            (
                _text(row.get("name")),
                _text(row.get("vol_path")),
                "Yes" if _number(row.get("encryption")) else "",
                _text(row.get("desc")),
            )
            for row in self.shares
        ]
        guests = [
            (
                _text(row.get("name")),
                _state(row.get("status")),
                str(_number(row.get("vcpu_num")) or ""),
                # In KiB, unlike the memory of the NAS itself.
                size_text(_number(row.get("vram_size")) * 1024),
            )
            for row in self.guests
        ]
        usb = [
            (
                _text(row.get("product")),
                _text(row.get("producer")),
                _state(row.get("cls")).replace("Ups", "UPS"),
            )
            for row in _rows(self.system, "usb_dev")
            if row.get("cls") != "hub"
        ]
        packages = [
            (_text(row.get("name")) or _text(row.get("id")), _text(row.get("version")))
            for row in self.packages
        ]
        drives = ("Disk", "Model", "Serial number", "Size", "Temperature", "Health")
        tables = [
            Table("Disks now", drives, disks),
            Table("Shared folders", ("Name", "Volume", "Encrypted", "Description"), sorted(shares)),
            Table("Virtual machines", ("Name", "State", "CPUs", "Memory"), sorted(guests)),
            Table("USB devices", ("Device", "Maker", "Kind"), sorted(usb)),
            Table("Temperatures", ("Sensor", "Now"), [("System", _warm(warm))] if warm else []),
            Table("Packages", ("Name", "Version"), sorted(packages)),
        ]
        found.tables = [table for table in tables if table.rows]
