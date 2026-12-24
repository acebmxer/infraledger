"""IPMI 2.0 over the network (RMCP+): one signed and encrypted session with a management board.

Only sessions that are both signed and encrypted are opened. The board has to prove that it
knows the password too, before the last step of the sign-in: a wrong password is noticed here,
and the board never counts a failed sign-in.
"""

from __future__ import annotations

import hashlib
import hmac
import os
import socket
import struct
import time
from dataclasses import dataclass

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

from app.collectors.base import CollectorError, Refused

_WAIT = 2.0  # seconds, for one answer
_TRIES = 4
_LONGEST = 240  # seconds, for everything
_USER = 2  # the lowest level of rights that may read
_RMCP = b"\x06\x00\xff\x07"
_BOARD, _ME = 0x20, 0x81
_IPMI, _OPEN, _OPENED, _RAKP1, _RAKP2, _RAKP3, _RAKP4 = 0x00, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15

APP, CHASSIS, SENSOR, STORAGE, LAN, GROUP = 0x06, 0x00, 0x04, 0x0A, 0x0C, 0x2C


class Failed(Exception):
    """The board answered one command with an error."""

    def __init__(self, code: int) -> None:
        super().__init__(
            "the user may not read it"
            if code == 0xD4
            else f"the board answered with error {code:#04x}"
        )
        self.code = code


class Silent(CollectorError):
    """The board did not answer one command. Some do that where others tell of an error."""


@dataclass(frozen=True)
class _Suite:
    """How a session is signed. All of them encrypt with AES-128."""

    number: int
    sign_in: int
    integrity: int
    digest: str
    length: int  # of the signature of each message


_SUITES = (_Suite(17, 3, 4, "sha256", 16), _Suite(3, 1, 1, "sha1", 12))


def _sum(data: bytes) -> int:
    return -sum(data) & 0xFF


class Session:
    def __init__(self, host: str, port: int, username: str, password: str) -> None:
        self.where = host if port == 623 else f"{host} port {port}"
        self._name, self._password = username.encode(), password.encode()
        if len(self._name) > 16 or len(self._password) > 20:
            raise CollectorError(
                "IPMI allows at most 16 characters for a username and 20 for a password."
            )
        self._until = time.monotonic() + _LONGEST
        self._suite: _Suite | None = None
        self._k1 = self._k2 = b""
        self._id = 0  # the board's name for this session
        self._me = b""  # and ours
        self._sent = 0
        self._number = 0
        try:
            family, kind, proto, _, address = socket.getaddrinfo(
                host, port, type=socket.SOCK_DGRAM
            )[0]
            self._line = socket.socket(family, kind, proto)
            self._line.connect(address)
        except OSError as exc:
            raise CollectorError(f"{self.where} cannot be reached: {exc}.") from exc

    def __enter__(self) -> Session:
        try:
            self._sign_in()
        except BaseException:
            self._line.close()
            raise
        return self

    def __exit__(self, *_: object) -> None:
        try:
            # Boards allow only a few at a time.
            self.ask(APP, 0x3C, struct.pack("<I", self._id), tries=1)
        except (Failed, CollectorError):
            pass  # it ends by itself after a while
        finally:
            self._line.close()

    # -- one question, one answer --

    def ask(self, area: int, command: int, data: bytes = b"", tries: int = _TRIES) -> bytes:
        """What the board answers to a command, or Failed."""
        self._number = (self._number + 1) % 64
        head = bytes([_BOARD, area << 2])
        body = bytes([_ME, self._number << 2, command]) + data
        message = head + bytes([_sum(head)]) + body + bytes([_sum(body)])
        for _ in range(tries):
            self._send(self._sealed(message) if self._suite else self._plain(message))
            for packet in self._packets():
                found = self._opened(packet) if self._suite else self._unwrapped(packet)
                # 0: to, 1: area, 3: from, 4: number, 5: command, 6: result, then the answer.
                if (
                    len(found) >= 8
                    and found[1] >> 2 == area | 1
                    and found[4] >> 2 == self._number
                    and found[5] == command
                ):
                    if found[6]:
                        raise Failed(found[6])
                    return found[7:-1]
        raise Silent(f"{self.where} stopped answering over IPMI.")

    def _send(self, packet: bytes) -> None:
        try:
            self._line.send(packet)
        except OSError as exc:
            raise self._unreachable(exc) from exc

    def _unreachable(self, exc: OSError) -> CollectorError:
        if isinstance(exc, ConnectionRefusedError):
            return CollectorError(
                f"{self.where} does not answer over IPMI: nothing listens there. Check that IPMI "
                "over LAN is turned on, and that this is the address of the management board."
            )
        return CollectorError(f"{self.where} cannot be reached: {exc}.")

    def _packets(self):
        """What arrives until it is time to ask again."""
        now = time.monotonic()
        if now > self._until:
            raise CollectorError(f"{self.where} takes too long to answer over IPMI.")
        until = now + _WAIT
        while (left := until - time.monotonic()) > 0:
            self._line.settimeout(left)
            try:
                packet = self._line.recv(4096)
            except TimeoutError:
                return
            except OSError as exc:
                raise self._unreachable(exc) from exc
            if packet[:1] == b"\x06" and packet[3:4] == b"\x07":
                yield packet

    # -- before the sign-in --

    @staticmethod
    def _plain(message: bytes) -> bytes:
        return _RMCP + bytes(9) + bytes([len(message)]) + message

    @staticmethod
    def _unwrapped(packet: bytes) -> bytes:
        return packet[14 : 14 + packet[13]] if len(packet) > 14 and packet[4] == 0 else b""

    def _step(self, kind: int, answer: int, body: bytes) -> bytes:
        """One step of the sign-in. Its first byte tells which question an answer is to."""
        packet = _RMCP + bytes([0x06, kind]) + bytes(8) + struct.pack("<H", len(body)) + body
        for _ in range(_TRIES):
            self._send(packet)
            for got in self._packets():
                if len(got) >= 18 and got[4] == 0x06 and got[5] & 0x3F == answer:
                    found = got[16 : 16 + struct.unpack_from("<H", got, 14)[0]]
                    if len(found) >= 2 and found[0] == body[0]:
                        return found
        raise Silent(f"{self.where} did not answer in time over IPMI.")

    def _sign_in(self) -> None:
        self._knock()
        me = os.urandom(4)
        suite, board = self._open(me)
        rights = bytes([0x10 | _USER])  # the user goes by its name alone
        name = bytes([len(self._name)]) + self._name
        mine = os.urandom(16)
        first = b"\x01\0\0\0" + board + mine + rights + b"\0\0" + name
        try:
            answer = self._step(_RAKP1, _RAKP2, first)
        except Silent as exc:
            # It has answered until now. Some boards say nothing about a user they do not know.
            raise self._wrong() from exc
        if answer[1]:
            self._refused(answer[1])
        size = hashlib.new(suite.digest).digest_size
        if len(answer) < 40 + size:
            raise CollectorError(f"{self.where} gave an answer that is not IPMI 2.0.")
        theirs, guid, proof = answer[8:24], answer[24:40], answer[40 : 40 + size]
        key = self._password.ljust(20, b"\0")

        def signed(by: bytes, data: bytes) -> bytes:
            return hmac.new(by, data, suite.digest).digest()

        right = signed(key, me + board + mine + theirs + guid + rights + name)
        if not hmac.compare_digest(proof, right):
            raise self._wrong()
        secret = signed(key, mine + theirs + rights + name)
        last = self._step(
            _RAKP3, _RAKP4, b"\x02\0\0\0" + board + signed(key, theirs + me + rights + name)
        )
        if last[1]:
            self._refused(last[1])
        if not hmac.compare_digest(
            last[8 : 8 + suite.length], signed(secret, mine + board + guid)[: suite.length]
        ):
            raise CollectorError(f"{self.where} could not prove that it is the same board.")
        self._k1 = signed(secret, b"\x01" * 20)
        self._k2 = signed(secret, b"\x02" * 20)[:16]
        self._id = struct.unpack("<I", board)[0]
        self._me = me
        self._suite = suite

    def _knock(self) -> None:
        """Whether IPMI 2.0 is there. Every board tells that without a sign-in."""
        try:
            told = self.ask(APP, 0x38, bytes([0x8E, _USER]))
        except Failed:
            return
        except Silent as exc:
            raise CollectorError(
                f"{self.where} does not answer over IPMI. Check that IPMI over LAN is turned on, "
                "that this is the address of the management board, and that UDP port 623 is not "
                "blocked."
            ) from exc
        if len(told) > 3 and not (told[1] & 0x80 and told[3] & 0x02):
            raise CollectorError(
                f"{self.where} only has IPMI 1.5, which does not encrypt, so it is not used."
            )

    def _open(self, me: bytes) -> tuple[_Suite, bytes]:
        # 1 and 2 are the later steps. A late answer about one suite is not one about the other.
        for tag, suite in zip((0, 3), _SUITES, strict=True):
            body = bytes([tag, _USER, 0, 0]) + me
            for kind, number in ((0, suite.sign_in), (1, suite.integrity), (2, 1)):
                body += bytes([kind, 0, 0, 8, number, 0, 0, 0])
            answer = self._step(_OPEN, _OPENED, body)
            if answer[1] == 0 and len(answer) >= 12:
                return suite, answer[8:12]
            if answer[1] == 0x01:
                raise CollectorError(
                    f"{self.where} has no free session. Boards allow only a few at a time, so try "
                    "again later."
                )
        raise CollectorError(
            f"{self.where} offers no session over IPMI that is signed and encrypted "
            "(cipher suite 17 or 3)."
        )

    def _wrong(self) -> Refused:
        return Refused(
            f"{self.where} does not accept the login over IPMI. It may be wrong, or the user may "
            "not use IPMI over LAN. IPMI cuts a password off after 20 characters."
        )

    def _refused(self, code: int) -> None:
        # No such user, no such rights, or a signature that is wrong.
        if code in (0x09, 0x0A, 0x0C, 0x0D, 0x0F):
            raise self._wrong()
        raise CollectorError(
            f"{self.where} did not let the user sign in over IPMI (error {code:#04x})."
        )

    # -- after it --

    def _sealed(self, message: bytes) -> bytes:
        self._sent += 1
        fill = -(len(message) + 1) % 16
        start = os.urandom(16)
        lock = Cipher(algorithms.AES(self._k2), modes.CBC(start)).encryptor()
        body = message + bytes(range(1, fill + 1)) + bytes([fill])
        body = start + lock.update(body) + lock.finalize()
        part = bytes([0x06, 0xC0 | _IPMI]) + struct.pack("<IIH", self._id, self._sent, len(body))
        part += body
        fill = -(len(part) + 2) % 4
        part += b"\xff" * fill + bytes([fill, 0x07])
        return (
            _RMCP
            + part
            + hmac.new(self._k1, part, self._suite.digest).digest()[: self._suite.length]
        )

    def _opened(self, packet: bytes) -> bytes:
        """The message in it, or nothing when it is not from this session."""
        size = self._suite.length
        part, proof = packet[4:-size], packet[-size:]
        if len(part) < 12 or part[:2] != bytes([0x06, 0xC0 | _IPMI]) or part[2:6] != self._me:
            return b""
        right = hmac.new(self._k1, part, self._suite.digest).digest()[:size]
        if not hmac.compare_digest(proof, right):
            return b""
        body = part[12 : 12 + struct.unpack_from("<H", part, 10)[0]]
        if len(body) < 32 or len(body) % 16:
            return b""
        lock = Cipher(algorithms.AES(self._k2), modes.CBC(body[:16])).decryptor()
        found = lock.update(body[16:]) + lock.finalize()
        return found[: -found[-1] - 1]
