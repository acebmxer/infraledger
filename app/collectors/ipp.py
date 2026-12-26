"""Printers over IPP, the protocol that computers print with.

One question is asked, for what the printer tells about itself, and nothing is printed. It
needs no login, so none is ever sent.
"""

from __future__ import annotations

import datetime as dt
import ipaddress
import re
import struct
from collections.abc import Mapping
from typing import Any

import httpx

from app.collectors import recorder, tls
from app.collectors.base import CollectorError, Listing, Observed
from app.collectors.values import real, serial_key
from app.collectors.web import Unavailable, Web

SELF = "self"
# Where printers have it, the usual place first.
_PATHS = ("/ipp/print", "/ipp/printer", "/ipp", "/")
_GET_PRINTER_ATTRIBUTES = 0x000B
_OLD_VERSION = 0x0503  # the printer does not know this version of the protocol
_WANTED = (
    "color-supported",
    "marker-levels",
    "marker-names",
    "media-ready",
    "pages-per-minute",
    "pages-per-minute-color",
    "printer-device-id",
    "printer-dns-sd-name",
    "printer-firmware-name",
    "printer-firmware-string-version",
    "printer-impressions-completed",
    "printer-info",
    "printer-location",
    "printer-make-and-model",
    "printer-name",
    "printer-serial-number",
    "printer-state",
    "printer-state-reasons",
    "printer-supply",
    "printer-supply-description",
    "printer-up-time",
    "printer-uuid",
    "sides-supported",
)
_STATES = {3: "Ready", 4: "Printing", 5: "Stopped"}
_LONGEST_UPTIME = 50 * 366 * 86400
_LARGEST = 4 * 1024 * 1024
_MOST_SUPPLIES = 100

Values = dict[str, list[Any]]


# ---- the protocol ----


def question(uri: str, version: tuple[int, int]) -> bytes:
    def one(tag: int, name: str, value: str) -> bytes:
        given, called = value.encode(), name.encode()
        size = struct.pack(">H", len(given))
        return struct.pack(">BH", tag, len(called)) + called + size + given

    message = struct.pack(">BBHI", *version, _GET_PRINTER_ATTRIBUTES, 1) + b"\x01"
    message += one(0x47, "attributes-charset", "utf-8")
    message += one(0x48, "attributes-natural-language", "en")
    message += one(0x45, "printer-uri", uri)
    for number, name in enumerate(_WANTED):
        message += one(0x44, "" if number else "requested-attributes", name)
    return message + b"\x03"


def answer(raw: bytes) -> tuple[int, Values]:
    """The status and the values by name. What is made of several values is left out."""
    try:
        _, _, status, _ = struct.unpack_from(">BBHI", raw)
        found: Values = {}
        at, name, depth = 8, "", 0
        while raw[at] != 0x03:
            tag = raw[at]
            at += 1
            if tag < 0x10:  # the next group
                continue
            (size,) = struct.unpack_from(">H", raw, at)
            called = raw[at + 2 : at + 2 + size]
            at += 2 + size
            (size,) = struct.unpack_from(">H", raw, at)
            value = raw[at + 2 : at + 2 + size]
            at += 2 + size
            if len(value) < size:
                raise ValueError
            if called and not depth:
                name = called.decode("ascii", "replace")
            depth += {0x34: 1, 0x37: -1}.get(tag, 0)
            if depth == 0 and tag >= 0x20 and tag != 0x37:
                found.setdefault(name, []).append(_value(tag, value))
        return status, found
    except (struct.error, IndexError, ValueError) as exc:
        raise Unavailable("the answer is not from a printer") from exc


def _value(tag: int, raw: bytes) -> Any:
    if tag in (0x21, 0x23):
        return struct.unpack(">i", raw)[0]
    if tag == 0x22:
        return raw != b"\x00"
    if tag in (0x35, 0x36):  # with its language in front
        (size,) = struct.unpack_from(">H", raw)
        raw = raw[4 + size :]
    return raw.decode("utf-8", "replace").strip("\x00 \r\n\t")


# ---- talking to it ----


class Client:
    def __init__(self, settings: Mapping[str, Any], login: Mapping[str, str]) -> None:
        self.host, self._port = settings["host"], settings["port"]
        self.where = self.host if self._port == 631 else f"{self.host} port {self._port}"
        self._found: Values | None = None

    def __enter__(self) -> Client:
        return self

    def __exit__(self, *_: object) -> None:
        pass

    def fetch(self) -> Values:
        """What it tells. Asked only once, however often this is called."""
        if self._found is None:
            plain = self._ask("http")
            try:
                self._found = plain or self._ask("https")
            except CollectorError as exc:
                # What answered over HTTP, though not as a printer, says more than this.
                if plain is None or exc.__cause__ is None:
                    raise
        if not self._found:
            raise CollectorError(
                f"{self.where} does not answer as a printer does. IPP may be turned off there."
            )
        return self._found

    def _ask(self, scheme: str) -> Values | None:
        """None: only over the other scheme."""
        place = f"{f'[{self.host}]' if ':' in self.host else self.host}:{self._port}"
        # Nothing secret is sent, so there is no need to know who answers.
        web = Web(f"{scheme}://{place}", {}, None, tls.unchecked(), largest=_LARGEST)
        try:
            for path in _PATHS:
                uri = f"{'ipps' if scheme == 'https' else 'ipp'}://{place}{path}"
                for version in ((2, 0), (1, 1)):
                    got = web.ask(
                        "POST",
                        path,
                        content=question(uri, version),
                        headers={"Content-Type": "application/ipp"},
                        note="",  # it is no text; what it says is noted below
                    )
                    if scheme == "http" and (got.status_code == 426 or got.is_redirect):
                        return None
                    if got.status_code in (401, 403):
                        raise CollectorError(
                            f"{self.where} tells about itself only to who signs in, or not to "
                            "this address. Allow IPP without a login there."
                        )
                    if got.status_code != 200:
                        break
                    status, found = answer(got.content)
                    recorder.note(f"Get-Printer-Attributes {path}", found)
                    if status == _OLD_VERSION:
                        continue
                    if status < 0x0100 and found.get("printer-make-and-model"):
                        return found
                    break
        except Unavailable as exc:
            raise CollectorError(f"{self.where} cannot be read over IPP: {exc}.") from exc
        except CollectorError as exc:
            # Where only TLS is spoken, plain words mostly end the connection.
            hung_up = isinstance(exc.__cause__, httpx.RemoteProtocolError | httpx.ReadError)
            if scheme == "http" and hung_up:
                return None
            raise
        finally:
            web.close()
        return {}


def connect(settings: dict, login: dict[str, str]) -> Client:
    return Client(settings, login)


def check(client: Client) -> tuple[list[tuple[str, int | None, str]], None]:
    found = client.fetch()
    maker, model, serial = _made(found)
    return [
        ("Maker and model", int(bool(maker and model)), ""),
        ("Serial number", int(bool(serial)), ""),
        ("Ink, toner and other supplies", len(_supplies(found)), ""),
    ], None


def read(client: Client) -> Listing:
    found = client.fetch()
    return Listing([_observe(client.host, found)], scopes={""})


# ---- what the answers mean ----


def _first(found: Values, name: str) -> Any:
    return next(iter(found.get(name, ())), "")


def _made(found: Values) -> tuple[str, str, str]:
    """Maker, model and serial number."""
    raw = str(_first(found, "printer-device-id"))
    pairs = (piece.partition(":")[::2] for piece in raw.split(";") if ":" in piece)
    told = {key.strip().upper(): real(value) for key, value in pairs}

    def one(*names: str) -> str:
        return next((told[name] for name in names if told.get(name)), "")

    whole = real(_first(found, "printer-make-and-model"))
    maker = one("MFG", "MANUFACTURER") or whole.partition(" ")[0]
    model = whole or one("MDL", "MODEL")
    for start in dict.fromkeys((maker, whole.partition(" ")[0])):
        # The whole name mostly starts with the maker.
        if start and model.lower().startswith(f"{start.lower()} "):
            model = model[len(start) :].strip()
            break
    # Kinds of driver, and no part of the name.
    model = re.sub(r",? cups\b.*", "", model, flags=re.IGNORECASE | re.DOTALL)
    while model.lower().endswith(" driverless"):
        model = model[: -len(" driverless")].removesuffix(",")
    serial = real(_first(found, "printer-serial-number"))
    return maker, model, serial or one("SN", "SERN", "SERIAL", "SERIALNUMBER")


def _supplies(found: Values) -> list[tuple[str, str]]:
    """Each with how much is left, where the printer knows."""
    names, levels = found.get("marker-names", []), found.get("marker-levels", [])
    if not names:
        names, levels = found.get("printer-supply-description", []), []
        for raw in found.get("printer-supply", [])[:_MOST_SUPPLIES]:
            # type=toner;maxcapacity=100;level=50;
            about = dict(re.findall(r"(?<!\w)(\w+)=([^;]*)", str(raw)))
            try:
                most, left = int(about["maxcapacity"]), int(about["level"])
            except (KeyError, ValueError):
                most, left = 0, -1
            levels.append(100 * left // most if most > 0 and left >= 0 else -1)
    rows = []
    for number, name in enumerate(names):
        left = levels[number] if number < len(levels) else -1
        # Negative numbers mean "some" and "no idea".
        words = f"{left}%" if isinstance(left, int) and 0 <= left <= 100 else "Not told"
        rows.append((str(name), words))
    return rows


def _observe(host: str, found: Values) -> Observed:
    maker, model, serial = _made(found)
    names = ("printer-dns-sd-name", "printer-info", "printer-name")
    name = next((str(_first(found, key)) for key in names if _first(found, key)), host)
    one = Observed(SELF, "device", name)
    firmware = [str(value) for value in found.get("printer-firmware-string-version", []) if value]
    one.fields = {
        "name": name,
        "device_type": "Printer",
        "manufacturer": maker,
        "model": model,
        "serial_number": serial,
        "firmware": ", ".join(dict.fromkeys(firmware)),
    }
    try:
        # It tells none, but it answers at this one.
        one.fields["ip_address"] = str(ipaddress.ip_address(host))
        one.fill_fields.add("ip_address")
    except ValueError:
        pass
    if number := serial_key(maker, serial):
        one.identifiers.add(("serial", number))
    reasons = [str(why) for why in found.get("printer-state-reasons", []) if why != "none"]
    sides = found.get("sides-supported", [])
    uptime = _first(found, "printer-up-time")
    running = ""
    if isinstance(uptime, int) and 0 < uptime < _LONGEST_UPTIME:
        started = dt.datetime.now(dt.UTC) - dt.timedelta(seconds=uptime)
        running = started.strftime("%Y-%m-%d %H:%M UTC")
    speed = str(_first(found, "pages-per-minute") or "")
    one.facts = [
        ("State", _STATES.get(_first(found, "printer-state"), "")),
        ("Needs attention", ", ".join(map(_reason, reasons))),
        ("Location set there", str(_first(found, "printer-location"))),
        ("Pages printed", str(_first(found, "printer-impressions-completed") or "")),
        ("Colour", {True: "Yes", False: "No"}.get(_first(found, "color-supported"), "")),
        ("Prints on both sides", ("Yes" if len(sides) > 1 else "No") if sides else ""),
        ("Pages a minute", speed),
        ("Paper in it", ", ".join(dict.fromkeys(map(_paper, found.get("media-ready", []))))),
        ("Running since", running),
        *_supplies(found),
    ]
    return one


def _reason(raw: str) -> str:
    """ "toner-low-warning" as "toner low"."""
    return re.sub(r"-(report|warning|error)$", "", raw).replace("-", " ")


def _paper(raw: object) -> str:
    """ "iso_a4_210x297mm" as "A4"."""
    pieces = str(raw).split("_")
    return pieces[1].replace("-", " ").capitalize() if len(pieces) > 2 else str(raw)
