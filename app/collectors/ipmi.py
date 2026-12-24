"""Servers over IPMI: what almost every management board of the last twenty years can tell,
also while the server is off. Less than Redfish, but older boards have nothing else.

Only commands that read are sent, with the rights of an ordinary user.
"""

from __future__ import annotations

import datetime as dt
import math
import uuid
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from typing import Any

from app.collectors import recorder, server
from app.collectors.base import CollectorError, Listing, Part, Table
from app.collectors.ipmi_client import (
    APP,
    CHASSIS,
    GROUP,
    LAN,
    SENSOR,
    STORAGE,
    Failed,
    Session,
    Silent,
)
from app.collectors.server import Told
from app.collectors.values import real

_MOST_RECORDS = 1000
_MOST_FRUS = 64
_EPOCH = dt.datetime(1996, 1, 1, tzinfo=dt.UTC)
# Who made the board, by the number that companies have with IANA. For boards whose own
# description leaves it out.
_MAKERS = {
    2: "IBM",
    11: "HP",
    343: "Intel",
    674: "Dell",
    5771: "Cisco",
    7244: "Quanta",
    10368: "Fujitsu",
    10876: "Supermicro",
    15370: "Gigabyte",
    19046: "Lenovo",
    47196: "HPE",
    49622: "ASRock Rack",
}
# What a sensor or a part belongs to, by its number in the standard.
_SUPPLY = 10
_DEGREES, _FAHRENHEIT, _WATTS, _TURNS = 1, 2, 6, 18
_TEMPERATURE, _FAN = 1, 4


# ---- what a board has written down about a part ----


@dataclass
class Label:
    """The description of one part, such as the server or a power supply (a "FRU")."""

    case_serial: str = ""
    board: list[str] = field(default_factory=list)
    made: str = ""
    product: list[str] = field(default_factory=list)


def _texts(area: bytes, start: int) -> list[str]:
    """The texts of an area, each with its length and how it is written in front of it."""
    found: list[str] = []
    place = start
    while place < len(area) and area[place] != 0xC1:
        how, size = area[place] >> 6, area[place] & 0x3F
        raw = area[place + 1 : place + 1 + size]
        if how == 3:
            words = raw.decode("latin-1")
        elif how == 2:  # four characters in three bytes
            bits = int.from_bytes(raw, "little")
            words = "".join(chr((bits >> 6 * n & 0x3F) + 32) for n in range(len(raw) * 8 // 6))
        elif how == 1:
            digits = "0123456789 -.   "
            words = "".join(digits[one >> 4] + digits[one & 15] for one in raw)
        else:
            words = "" if not any(raw) else raw.hex()
        found.append(" ".join(words.replace("\0", " ").split()))
        place += 1 + size
    return found


def label(ask: Callable[[int, int], bytes]) -> Label | None:
    """``ask``: gives so many bytes from a place in it. None when there is nothing."""
    head = ask(0, 8)
    if len(head) < 8 or head[0] & 0x0F != 1 or sum(head) & 0xFF:
        return None
    found = Label()

    def area(place: int) -> bytes:
        start = place * 8
        size = ask(start, 2)
        return ask(start, size[1] * 8) if place and len(size) == 2 else b""

    if case := area(head[2]):
        found.case_serial = (_texts(case, 3) + ["", ""])[1]
    if board := area(head[3]):
        # maker, product, serial number, part number
        found.board = _texts(board, 6)[:4]
        minutes = int.from_bytes(board[3:6], "little")
        if minutes:
            found.made = (_EPOCH + dt.timedelta(minutes=minutes)).date().isoformat()
    if product := area(head[4]):
        # maker, name, part number, version, serial number, asset tag
        found.product = _texts(product, 3)[:6]
    found.board += [""] * (4 - len(found.board))
    found.product += [""] * (6 - len(found.product))
    return found


# ---- its sensors ----


def _signed(value: int, bits: int) -> int:
    return value - (1 << bits) if value >> (bits - 1) else value


# How a value is bent before it is shown, by its number in the standard.
_CURVES: dict[int, Callable[[float], float]] = {
    0: lambda x: x,
    1: math.log,
    2: math.log10,
    3: math.log2,
    4: math.exp,
    5: lambda x: 10**x,
    6: lambda x: 2**x,
    7: lambda x: 1 / x,
    8: lambda x: x * x,
    9: lambda x: x**3,
    10: math.sqrt,
    11: math.cbrt,
}


def measured(record: bytes, raw: int) -> float | None:
    """What a raw reading means, by the formula in the record of its sensor."""
    how = record[20] >> 6
    if how == 3:
        return None
    value = raw if how == 0 else _signed(raw, 8) + (how == 1 and raw > 127)
    factor = _signed(record[24] | (record[25] & 0xC0) << 2, 10)
    offset = _signed(record[26] | (record[27] & 0xC0) << 2, 10)
    result, shift = _signed(record[29] >> 4, 4), _signed(record[29] & 15, 4)
    try:
        return _CURVES[record[23] & 0x7F]((factor * value + offset * 10.0**shift) * 10.0**result)
    except (KeyError, ValueError, OverflowError, ZeroDivisionError):
        return None


def _name_of(record: bytes, place: int) -> str:
    return next(iter(_texts(record[place:], 0)), "") if len(record) > place else ""


# ---- reading ----


class _Reader:
    """Everything that is asked in one session."""

    def __init__(self, session: Session) -> None:
        self._session = session
        self.failed: dict[str, str] = {}
        self._whole = True  # whether a record is asked for in one piece
        self._silences = 0

    def must(self, area: int, command: int) -> bytes:
        return self._session.ask(area, command)

    def ask(self, area: int, command: int, data: bytes = b"") -> bytes:
        """The answer, or nothing where the board has none or keeps it from this user."""
        try:
            return self._session.ask(area, command, data, tries=2)
        except Failed:
            return b""
        except Silent:
            self._silences += 1
            if self._silences > 3:
                raise  # it is not about one command any more
            return b""

    def records(self) -> list[bytes]:
        """The list of sensors and parts."""
        found: list[bytes] = []
        try:
            kept = self._session.ask(STORAGE, 0x22)
            number = 0
            while number != 0xFFFF and len(found) < _MOST_RECORDS:
                for again in range(3):
                    try:
                        record, following = self._record(kept, number)
                        break
                    except Failed as exc:
                        # Someone else read the list too, so our place in it is gone.
                        if exc.code != 0xC5 or again == 2:
                            raise
                        kept = self._session.ask(STORAGE, 0x22)
                found.append(record)
                if record[3:4] in (b"\x01", b"\x02", b"\x11"):  # others hold anything at all
                    recorder.note(f"sensor or part {number}", record)
                if following == number:
                    break
                number = following
        except Failed as exc:
            self.failed["Sensors and list of parts"] = str(exc)
        return found

    def _record(self, kept: bytes, number: int) -> tuple[bytes, int]:
        def piece(start: int, size: int) -> tuple[bytes, int]:
            data = kept[:2] + number.to_bytes(2, "little") + bytes([start, size])
            told = self._session.ask(STORAGE, 0x23, data)
            return told[2:], int.from_bytes(told[:2], "little")

        if self._whole:
            try:
                return piece(0, 0xFF)
            except Failed as exc:
                if exc.code == 0xC5:
                    raise
                self._whole = False  # too much at once for this board
        record, following = piece(0, 5)
        size = 5 + record[4] if len(record) == 5 else 0
        while len(record) < size:
            more, _ = piece(len(record), min(16, size - len(record)))
            if not more:
                break
            record += more
        return record, following

    def label(self, number: int) -> Label | None:
        about = self.ask(STORAGE, 0x10, bytes([number]))
        if len(about) < 3:
            return None
        size, words = int.from_bytes(about[:2], "little"), about[2] & 1

        def get(start: int, wanted: int) -> bytes:
            found = b""
            wanted = min(wanted, size - start)
            step = 32
            while len(found) < wanted:
                place = start + len(found)
                many = min(step, wanted - len(found))
                if words:
                    place, many = place // 2, (many + 1) // 2
                data = bytes([number]) + place.to_bytes(2, "little") + bytes([many])
                told = self.ask(STORAGE, 0x11, data)
                if len(told) < 2 and step == 32:
                    step = 16  # too much at once for this board
                    continue
                if len(told) < 2:
                    break
                found += told[1:]
            return found[:wanted]

        found = label(get)
        # Not its bytes: those have the serial number in them where nobody would see it.
        recorder.note(f"description of part {number}", vars(found) if found else None)
        return found

    def text(self, number: int) -> str:
        """One of the texts that a system can leave with its board."""
        first = self.ask(APP, 0x59, bytes([0, number, 0, 0]))
        if len(first) < 5:
            return ""
        size, found = first[3], first[4:]
        for block in range(1, min(size, 255) // 16 + 2):
            if len(found) >= size:
                break
            more = self.ask(APP, 0x59, bytes([0, number, block, 0]))
            if len(more) < 3:
                break
            found += more[2:]
        try:
            return " ".join(found[:size].decode("utf-8").replace("\0", " ").split())
        except UnicodeDecodeError:
            return ""


class Client:
    def __init__(self, settings: Mapping[str, Any], login: Mapping[str, str]) -> None:
        host, port = settings["host"], settings["port"]
        self.where = host if port == 623 else f"{host} port {port}"
        self._how = (host, port, login["username"], login["password"])
        self._found: tuple[Told, dict[str, str]] | None = None

    def __enter__(self) -> Client:
        return self

    def __exit__(self, *_: object) -> None:
        pass

    def fetch(self) -> tuple[Told, dict[str, str]]:
        """What it told, and what went wrong. Asked only once, however often this is called."""
        if self._found is None:
            with Session(*self._how) as session:
                reader = _Reader(session)
                try:
                    told = _tell(reader)
                except Failed as exc:
                    raise CollectorError(f"{self.where} tells nothing over IPMI: {exc}.") from exc
                self._found = told, reader.failed
        return self._found


def connect(settings: dict, login: dict[str, str]) -> Client:
    return Client(settings, login)


def check(client: Client) -> tuple[list[tuple[str, int | None, str]], None]:
    told, failed = client.fetch()
    # It never tells the others, so they are not listed as if this server had none.
    known = {"Maker, model and serial number", "Power supplies", "Other parts", "Temperatures"}
    found = [row for row in server.counts(told) if row[0] in known]
    return [*found, *((what, None, why) for what, why in failed.items())], None


def read(client: Client) -> Listing:
    told, failed = client.fetch()
    return server.listing(client.where, told, [f"{what}: {why}." for what, why in failed.items()])


def _tell(reader: _Reader) -> Told:
    told = Told()
    # The one thing that every board answers.
    about = reader.must(APP, 0x01)
    maker = int.from_bytes(about[6:9], "little") & 0xFFFFF if len(about) >= 9 else 0
    version = f"{about[2] & 0x7F}.{about[3]:02x}" if len(about) > 3 else ""
    main = reader.label(0) or Label(board=[""] * 4, product=[""] * 6)
    _identity(told, main, maker)
    records = reader.records()
    _parts(told, reader, records)
    told.parts.append(
        Part(
            "manager", "other", "Management board", details=f"firmware {version}" if version else ""
        )
    )
    _sensors(told, reader, records)
    _system(told, reader, main)
    _own_address(told, reader)
    if reader.failed:
        told.unread = {"psu", "other"}
    return told


def _identity(told: Told, main: Label, maker: int) -> None:
    board_maker, board, board_serial, board_part = map(real, main.board)
    product_maker, product, part, _, serial, tag = map(real, main.product)
    told.maker = product_maker or board_maker or _MAKERS.get(maker, "")
    told.model = product or part or board
    told.asset_tag = tag
    # Only the number of the whole server: that of its case or mainboard is another.
    told.serial = serial
    if board or board_serial:
        told.parts.append(
            Part(
                "board",
                "other",
                "Mainboard",
                f"{board_maker} {board or board_part}".strip(),
                board_serial,
                f"made {main.made}" if main.made else "",
            )
        )
    told.facts.append(("Product number", part if part != told.model else ""))
    case = real(main.case_serial)
    told.facts.append(("Serial number of the case", case if case != serial else ""))


def _parts(told: Told, reader: _Reader, records: list[bytes]) -> None:
    """The other parts that have a description, such as power supplies."""
    # 0x11: where a description is. Only those that the board itself keeps.
    listed = [
        (record[6], record[12], _name_of(record, 15))
        for record in records
        if len(record) > 15 and record[3] == 0x11 and record[5] >> 1 == 0x10 and record[7] & 0x80
    ]
    supplies = 0
    serials = {told.serial, *(part.serial_number for part in told.parts)}
    for number, belongs, name in list(dict.fromkeys(listed))[:_MOST_FRUS]:
        found = reader.label(number) if number else None
        if found is None:
            continue
        maker, model, part, _, serial, _ = map(real, found.product)
        if not (model or part or serial):
            maker, model, serial, part = map(real, found.board)
        model = model or part
        if not (model or serial) or (serial and serial in serials):
            continue
        serials.add(serial)
        kind, shown = "other", name or f"Part {number}"
        if belongs == _SUPPLY:
            supplies += 1
            kind, shown = "psu", f"Power supply {supplies}"
        words = server.whole_name(maker, model)
        told.parts.append(Part(f"{kind}:{number}:{serial}", kind, shown, words, serial))


def _sensors(told: Told, reader: _Reader, records: list[bytes]) -> None:
    warm, fans, used = [], [], 0.0
    for record in records:
        # 0x01: a sensor that measures something, with the formula for its readings.
        if len(record) < 48 or record[3] != 0x01 or record[5] != 0x20:
            continue
        unit, kind = record[21], record[12]
        if unit not in (_DEGREES, _FAHRENHEIT, _WATTS, _TURNS) and kind != _FAN:
            continue
        now = reader.ask(SENSOR, 0x2D, record[7:8])
        recorder.note(f"reading of sensor {record[7:8].hex()}", now)
        # Not every sensor is awake, least of all while the server is off.
        if len(now) < 2 or now[1] & 0x20 or not now[1] & 0x40:
            continue
        value = measured(record, now[0])
        name = _name_of(record, 47)
        if value is None or not name:
            continue
        if kind == _TEMPERATURE and unit in (_DEGREES, _FAHRENHEIT):
            value = (value - 32) / 1.8 if unit == _FAHRENHEIT else value
            warm.append((name, f"{value:.0f} °C"))
        elif kind == _FAN:
            fans.append((name, f"{value:.0f} RPM" if unit == _TURNS else f"{value:.0f}%", ""))
        elif unit == _WATTS and not used:
            used = value
    # An extension that most boards have: what the whole server uses now.
    now = reader.ask(GROUP, 0x02, b"\xdc\x01\x00\x00")
    if len(now) > 2 and now[0] == 0xDC:
        used = int.from_bytes(now[1:3], "little") or used
    told.facts.append(("Power use", f"{used:.0f} W" if used else ""))
    told.tables.append(Table("Temperatures", ("Sensor", "Now"), warm))
    told.tables.append(Table("Fans", ("Fan", "Speed", "Health"), fans))


def _system(told: Told, reader: _Reader, main: Label) -> None:
    power = reader.ask(CHASSIS, 0x01)
    told.off = bool(power) and not power[0] & 1
    guid = reader.ask(APP, 0x37)
    told.facts = [
        ("Power", "" if not power else "Off" if told.off else "On"),
        # Boards do not agree on the order of its bytes, so nothing is recognised by it.
        ("ID of the board", str(uuid.UUID(bytes=guid)) if len(guid) == 16 and any(guid) else ""),
        *told.facts,
    ]
    told.firmware = real(reader.text(1))
    told.name = real(reader.text(2))
    told.os = real(reader.text(4)) or real(reader.text(3))


def _own_address(told: Told, reader: _Reader) -> None:
    """Many boards tell this only to a user with more rights. Then it stays empty."""
    channel = reader.ask(APP, 0x42, b"\x0e")
    number = channel[0] & 0x0F if channel else 1

    def setting(which: int) -> bytes:
        return reader.ask(LAN, 0x02, bytes([number, which, 0, 0]))[1:]

    address, card = setting(3), setting(5)
    if len(address) == 4 and (found := server.usable(".".join(map(str, address)))):
        told.own_addresses.append(found)
    if len(card) == 6:
        told.own_cards = server.own_cards([card.hex(":")])
