"""A WebSocket (RFC 6455), as far as asking and being answered needs it: text both ways,
over TLS only, from the side of the client.

Blocking, with a limit on how long and how large an answer may be.
"""

from __future__ import annotations

import base64
import hashlib
import os
import socket
import ssl
import struct
import time

_MAGIC = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
_TEXT, _BINARY, _CLOSE, _PING, _PONG = 0x1, 0x2, 0x8, 0x9, 0xA
_LARGEST = 64 * 1024 * 1024
_LONGEST_HEAD = 64 * 1024


class Broken(Exception):
    """The line was closed, or what came over it is no WebSocket. ``status`` is the HTTP
    status when the server refused to open one."""

    def __init__(self, words: str, status: int = 0) -> None:
        super().__init__(words)
        self.status = status


class WebSocket:
    def __init__(self, host: str, port: int, path: str, trust: ssl.SSLContext, wait: float):
        """Opens it. Raises OSError, which ssl.SSLError is one of, or Broken."""
        self._until = time.monotonic() + wait
        plain = socket.create_connection((host, port), timeout=wait)
        try:
            self._line = trust.wrap_socket(plain, server_hostname=host)
        except BaseException:
            plain.close()
            raise
        self._read = b""
        try:
            self._open(f"[{host}]" if ":" in host else host, port, path)
        except BaseException:
            self._line.close()
            raise

    def _open(self, host: str, port: int, path: str) -> None:
        key = base64.b64encode(os.urandom(16)).decode("ascii")
        self._line.sendall(
            f"GET {path} HTTP/1.1\r\nHost: {host}:{port}\r\nUpgrade: websocket\r\n"
            f"Connection: Upgrade\r\nSec-WebSocket-Key: {key}\r\n"
            "Sec-WebSocket-Version: 13\r\nUser-Agent: InfraLedger\r\n\r\n".encode("ascii")
        )
        while b"\r\n\r\n" not in self._read:
            if len(self._read) > _LONGEST_HEAD:
                raise Broken("it does not answer like a web server")
            self._more()
        head, _, self._read = self._read.partition(b"\r\n\r\n")
        first, *lines = head.decode("latin-1").split("\r\n")
        words = first.split(" ", 2)
        if len(words) < 2 or not words[0].startswith("HTTP/1.") or not words[1].isdigit():
            raise Broken("it does not answer like a web server")
        if words[1] != "101":
            raise Broken(f"it answered with status {words[1]}", int(words[1]))
        pairs = (line.partition(":") for line in lines)
        given = {name.strip().lower(): value.strip() for name, _, value in pairs}
        proof = base64.b64encode(hashlib.sha1((key + _MAGIC).encode("ascii")).digest())
        if given.get("sec-websocket-accept") != proof.decode("ascii"):
            raise Broken("what answers is no WebSocket")

    def close(self) -> None:
        try:
            self._send(_CLOSE, struct.pack(">H", 1000))
        except OSError:
            pass
        self._line.close()

    # -- bytes --

    def _more(self) -> None:
        left = self._until - time.monotonic()
        if left <= 0:
            raise TimeoutError("the answer took too long")
        self._line.settimeout(left)
        some = self._line.recv(65536)
        if not some:
            raise Broken("the connection was closed")
        self._read += some

    def _take(self, count: int) -> bytes:
        if len(self._read) < count:
            parts, there = [self._read], len(self._read)
            while there < count:
                self._read = b""
                self._more()
                parts.append(self._read)
                there += len(self._read)
            self._read = b"".join(parts)
        found, self._read = self._read[:count], self._read[count:]
        return found

    def _send(self, kind: int, content: bytes) -> None:
        size = len(content)
        if size < 126:
            head = struct.pack(">BB", 0x80 | kind, 0x80 | size)
        elif size < 65536:
            head = struct.pack(">BBH", 0x80 | kind, 0x80 | 126, size)
        else:
            head = struct.pack(">BBQ", 0x80 | kind, 0x80 | 127, size)
        # What a client sends is always masked, for the sake of old proxies.
        mask = os.urandom(4)
        covered = bytes(one ^ mask[place & 3] for place, one in enumerate(content))
        self._line.sendall(head + mask + covered)

    # -- messages --

    def send(self, words: str, wait: float) -> None:
        """``wait``: how many seconds this and the answers to it may take."""
        self._until = time.monotonic() + wait
        self._line.settimeout(wait)
        self._send(_TEXT, words.encode("utf-8"))

    def receive(self) -> str:
        """The next message, whole."""
        parts: list[bytes] = []
        total = 0
        while True:
            first, second = self._take(2)
            size = second & 0x7F
            if first & 0x70 or second & 0x80:
                raise Broken("what came is no WebSocket message")
            if size == 126:
                (size,) = struct.unpack(">H", self._take(2))
            elif size == 127:
                (size,) = struct.unpack(">Q", self._take(8))
            total += size
            if total > _LARGEST:
                raise Broken("the answer is too large")
            kind, content = first & 0x0F, self._take(size)
            if kind == _CLOSE:
                raise Broken("the connection was closed")
            if kind == _PING:
                self._send(_PONG, content)
            if kind in (_PING, _PONG):
                total -= size
                continue
            if kind not in ((0,) if parts else (_TEXT, _BINARY)):
                raise Broken("what came is no WebSocket message")
            parts.append(content)
            if first & 0x80:
                return b"".join(parts).decode("utf-8", "replace")
