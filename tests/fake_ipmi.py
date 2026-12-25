"""A pretend management board for tests, over real IPMI 2.0 (RMCP+) and UDP."""

from __future__ import annotations

import hmac
import os
import socket
import struct
import threading

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

LOGIN = {"username": "reader", "password": "S3cret-password"}
_DIGESTS = {17: ("sha256", 3, 4, 16), 3: ("sha1", 1, 1, 12)}


# ---- what a board has written down ----


def _text(words: str) -> bytes:
    return bytes([0xC0 | len(words)]) + words.encode("latin-1")


def _area(body: bytes) -> bytes:
    body = b"\x01\x00" + body + b"\xc1"
    body += bytes(-(len(body) + 1) % 8)
    body = body[:1] + bytes([(len(body) + 1) // 8]) + body[2:]
    return body + bytes([-sum(body) & 0xFF])


def fru(case: tuple = (), board: tuple = (), product: tuple = (), minutes: int = 0) -> bytes:
    """``case``: part number, serial number. ``board``: maker, product, serial number, part
    number. ``product``: maker, name, part number, version, serial number, asset tag."""
    areas = [
        _area(b"\x17" + b"".join(map(_text, case))) if case else b"",
        _area(b"\0" + minutes.to_bytes(3, "little") + b"".join(map(_text, board)))
        if board
        else b"",
        _area(b"\0" + b"".join(map(_text, product))) if product else b"",
    ]
    head, place = b"\x01\x00", 1
    for one in areas:
        head += bytes([place if one else 0])
        place += len(one) // 8
    head += b"\x00\x00"
    return head + bytes([-sum(head) & 0xFF]) + b"".join(areas)


def sensor(number: int, name: str, kind: int, unit: int, factor: int = 1, power: int = 0) -> bytes:
    """The record of a sensor that measures something."""
    body = bytes([0x20, 0, number, 7, 1, 0x7F, 0x68, kind, 1]) + bytes(6)
    body += bytes([0, unit, 0, 0, factor & 0xFF, factor >> 2 & 0xC0, 0, 0, 0, (power & 15) << 4])
    body += bytes(17) + _text(name)
    return b"\x51\x01" + bytes([len(body)]) + body


def locator(number: int, name: str, belongs: int) -> bytes:
    """The record of a part that has a description of its own."""
    body = bytes([0x20, number, 0x80, 0, 0, 0x10, 0, belongs, 1, 0]) + _text(name)
    return b"\x51\x11" + bytes([len(body)]) + body


FRUS = {
    0: fru(
        case=("0ABCD1X01", "CASE001"),
        board=("DELL", "PowerEdge R640", "CNFCP0000X0001", "0X45NXA01"),
        product=("DELL", "PowerEdge R640", "", "01", "7ABC123", "RACK-7"),
        minutes=13_000_000,
    ),
    1: fru(product=("DELL", "PWR SPLY,750W,RDNT,DELTA", "0Y26KXA00", "", "CNDED0000X0001", "")),
    2: fru(board=("DELL", "PERC H740P", "CNBRC0000X0002", "0D4MTG")),
}
RECORDS = [
    sensor(1, "Inlet Temp", 1, 1),
    sensor(2, "Fan1 RPM", 4, 18, factor=120),
    sensor(3, "Pwr Consumption", 0x0B, 6, factor=2),
    sensor(4, "Exhaust Temp", 1, 1),
    locator(1, "PS1", 10),
    locator(2, "PERC1", 11),
    locator(3, "Riser", 16),
]
# Sensor: its reading, and whether it is awake.
READINGS = {1: (23, True), 2: (60, True), 3: (84, True), 4: (0, False)}


class FakeIpmi:
    def __init__(self, suites: tuple[int, ...] = (17, 3), login: dict[str, str] = LOGIN) -> None:
        self.login, self.suites = dict(login), suites
        self.frus, self.records, self.readings = dict(FRUS), list(RECORDS), dict(READINGS)
        self.texts = {1: "2.21.2", 2: "db01.example.com", 4: "Debian GNU/Linux 13"}
        self.card, self.on = "3cecef000001", True
        # The most it gives of a record or description in one answer.
        self.most = 255
        # Commands it says nothing to, and how many packets it loses first.
        self.silent: set[tuple[int, int]] = set()
        self.lose = 0
        self.unknown_is_silent = False
        # (area, command, data) of everything asked, and what happened with sign-ins.
        self.asked: list[tuple[int, int, bytes]] = []
        self.signed_in = self.failed = self.closed = 0
        self._line = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self._line.bind(("127.0.0.1", 0))
        self.port = self._line.getsockname()[1]
        self.settings = {"host": "127.0.0.1", "port": self.port}
        self._session: dict = {}
        self._last: tuple[bytes, bytes] | None = None
        threading.Thread(target=self._serve, daemon=True).start()

    def close(self) -> None:
        self._line.close()

    def _serve(self) -> None:
        while True:
            try:
                packet, address = self._line.recvfrom(4096)
            except OSError:
                return
            if self.lose:
                self.lose -= 1
                continue
            if answer := self._answer(packet[4:]):
                self._line.sendto(packet[:4] + answer, address)

    def _answer(self, part: bytes) -> bytes:
        if part[0] == 0:  # without a session
            found = self._command(part[10:])
            return bytes(9) + bytes([len(found)]) + found if found else b""
        kind, body = part[1], part[12:]
        if kind == 0xC0:
            return self._inside(part)
        step = {0x10: self._open, 0x12: self._second, 0x14: self._last_step}[kind](body)
        head = bytes([6, kind + 1]) + bytes(8)
        return head + struct.pack("<H", len(step)) + step if step else b""

    # -- the sign-in --

    def _open(self, body: bytes) -> bytes:
        wanted = next(n for n, (_, auth, *_) in _DIGESTS.items() if auth == body[12])
        if wanted not in self.suites:
            return body[:1] + b"\x04"  # some leave out the rest
        self._session = {"me": body[4:8], "id": os.urandom(4), "suite": _DIGESTS[wanted]}
        return body[:1] + b"\0\x02\0" + body[4:8] + self._session["id"] + body[8:]

    def _sign(self, key: bytes, data: bytes) -> bytes:
        return hmac.new(key, data, self._session["suite"][0]).digest()

    def _second(self, body: bytes) -> bytes:
        now = self._session
        name = body[28 : 28 + body[27]].decode()
        if name != self.login["username"]:
            return b"" if self.unknown_is_silent else body[:1] + b"\x0d\0\0" + now["me"]
        now |= {"theirs": body[8:24], "mine": os.urandom(16), "guid": bytes(range(16))}
        now["who"] = body[24:25] + body[27 : 28 + body[27]]
        now["key"] = self.login["password"].encode().ljust(20, b"\0")
        data = now["me"] + now["id"] + now["theirs"] + now["mine"] + now["guid"] + now["who"]
        proof = self._sign(now["key"], data)
        return body[:1] + bytes(3) + now["me"] + now["mine"] + now["guid"] + proof

    def _last_step(self, body: bytes) -> bytes:
        now = self._session
        if body[8:] != self._sign(now["key"], now["mine"] + now["me"] + now["who"]):
            self.failed += 1
            return body[:1] + b"\x0f\0\0" + now["me"]
        secret = self._sign(now["key"], now["theirs"] + now["mine"] + now["who"])
        now["k1"] = self._sign(secret, b"\x01" * 20)
        now["k2"] = self._sign(secret, b"\x02" * 20)[:16]
        self.signed_in += 1
        proof = self._sign(secret, now["theirs"] + now["id"] + now["guid"])
        return body[:1] + bytes(3) + now["me"] + proof[: now["suite"][3]]

    # -- after it --

    def _inside(self, part: bytes) -> bytes:
        now = self._session
        size = now["suite"][3]
        signed, proof = part[:-size], part[-size:]
        assert proof == self._sign(now["k1"], signed)[:size], "a wrong signature"
        body = part[12 : 12 + struct.unpack_from("<H", part, 10)[0]]
        lock = Cipher(algorithms.AES(now["k2"]), modes.CBC(body[:16])).decryptor()
        message = lock.update(body[16:]) + lock.finalize()
        found = self._command(message[: -message[-1] - 1])
        if not found:
            return b""
        fill = -(len(found) + 1) % 16
        start = os.urandom(16)
        lock = Cipher(algorithms.AES(now["k2"]), modes.CBC(start)).encryptor()
        body = start + lock.update(found + bytes(range(1, fill + 1)) + bytes([fill]))
        out = b"\x06\xc0" + now["me"] + part[6:10] + struct.pack("<H", len(body)) + body
        fill = -(len(out) + 2) % 4
        out += b"\xff" * fill + bytes([fill, 7])
        return out + self._sign(now["k1"], out)[:size]

    def _command(self, message: bytes) -> bytes:
        area, number, command, data = message[1] >> 2, message[4], message[5], message[6:-1]
        self.asked.append((area, command, data))
        if (area, command) in self.silent:
            return b""
        code, answer = self._do(area, command, data)
        head = bytes([0x81, (area | 1) << 2])
        body = bytes([0x20, number, command, code]) + answer
        return head + bytes([-sum(head) & 0xFF]) + body + bytes([-sum(body) & 0xFF])

    def _do(self, area: int, command: int, data: bytes) -> tuple[int, bytes]:
        match area, command:
            case 0x06, 0x38:
                return 0, b"\x01\x80\x04\x02" + bytes(4)
            case 0x06, 0x01:
                return 0, b"\x20\x01\x06\x10\x02\xdf\xa2\x02\x00\x00\x01"
            case 0x06, 0x37:
                return 0, bytes.fromhex("4c4c4544004110108042b7c04f313233")
            case 0x06, 0x3C:
                self.closed += 1
                return 0, b""
            case 0x06, 0x42:
                return 0, b"\x01\x04\x01\x80" + bytes(5)
            case 0x06, 0x59:
                words = self.texts.get(data[1])
                if words is None:
                    return 0x80, b""
                whole = bytes([0, len(words)]) + words.encode()
                place = 16 * data[2]
                return 0, bytes([0x11, data[2]]) + whole[place : place + 16].ljust(16, b"\0")
            case 0x00, 0x01:
                return 0, bytes([self.on, 0, 0])
            case 0x0A, 0x10:
                found = self.frus.get(data[0])
                return (0, len(found).to_bytes(2, "little") + b"\0") if found else (0xCB, b"")
            case 0x0A, 0x11:
                if data[3] > self.most:
                    return 0xCA, b""
                place = int.from_bytes(data[1:3], "little")
                found = self.frus[data[0]][place : place + data[3]]
                return 0, bytes([len(found)]) + found
            case 0x0A, 0x22:
                return 0, b"\x07\x00"
            case 0x0A, 0x23:
                return self._record(data)
            case 0x04, 0x2D:
                value, awake = self.readings[data[0]]
                return 0, bytes([value, 0x40 if awake else 0x20, 0xC0])
            case 0x0C, 0x02:
                card = bytes.fromhex(self.card)
                known = {3: b"\xc0\x00\x02\x3c", 5: card}
                return (0, b"\x11" + known[data[1]]) if self.card else (0xD4, b"")
            case 0x2C, 0x02:
                return 0, b"\xdc\xa8\x00" + bytes(14)
        return 0xC1, b""

    def _record(self, data: bytes) -> tuple[int, bytes]:
        place, start, many = int.from_bytes(data[2:4], "little"), data[4], data[5]
        if not self.records:
            return 0xCB, b""
        if many > self.most:
            return 0xCA, b""
        whole = place.to_bytes(2, "little") + self.records[place]
        following = place + 1 if place + 1 < len(self.records) else 0xFFFF
        return 0, following.to_bytes(2, "little") + whole[start : start + many]
