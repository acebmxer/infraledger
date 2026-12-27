"""A pretend TrueNAS: its API over a real WebSocket with TLS. Every name, address and serial
number is made up.

``answers`` holds what each method answers. What is in ``errors`` is
sent instead, as the "error" of JSON-RPC.
"""

from __future__ import annotations

import base64
import hashlib
import json
import socket
import ssl
import struct
import threading
from pathlib import Path

from app.config import Settings
from app.tls import certificate

KEY = "1-S3cretTrueNASkey"
CARD = "3c:ec:ef:00:00:01"
_MAGIC = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"


def _answers() -> dict[str, object]:
    return {
        "system.info": {
            "version": "TrueNAS-25.10.1",
            "hostname": "vault",
            "physmem": 67_200_000_000,
            "model": "Intel(R) Xeon(R)  E-2334 CPU @ 3.40GHz",
            "cores": 8,
            "physical_cores": 4,
            "boottime": {"$date": 1_760_000_000_000},
            "system_serial": "S400000X1234567",
            "system_product": "X12STH-F",
            "system_manufacturer": "Supermicro",
            "ecc_memory": True,
        },
        "interface.query": [
            {
                "name": "eno1",
                "type": "PHYSICAL",
                "state": {
                    "link_state": "LINK_STATE_UP",
                    "active_media_subtype": "10Gbase-T",
                    "link_address": CARD,
                    "permanent_link_address": CARD,
                    "aliases": [
                        {"type": "INET", "address": "192.0.2.30", "netmask": 24},
                        {"type": "INET6", "address": "fe80::1", "netmask": 64},
                    ],
                },
            },
            {
                "name": "eno2",
                "type": "PHYSICAL",
                "state": {
                    "link_state": "LINK_STATE_DOWN",
                    "link_address": "3c:ec:ef:00:00:02",
                    "aliases": [],
                },
            },
        ],
        "disk.query": [
            {
                "name": "sda",
                "serial": "ZL200001",
                "size": 18_000_207_937_536,
                "model": "ST18000NM000J",
                "type": "HDD",
                "bus": "ATA",
                "pool": "tank",
                "passwd": "S3cret-disk-password",
            },
            {
                "name": "nvme0n1",
                "serial": "S6AB00001",
                "size": 500_107_862_016,
                "model": "Samsung SSD 980",
                "type": "SSD",
                "bus": "UNKNOWN",
                "pool": None,
            },
        ],
        "disk.temperatures": {"sda": 34, "nvme0n1": None},
        "pool.query": [
            {
                "name": "tank",
                "guid": "11112222333344445555",
                "topology": {
                    "data": [
                        {
                            "name": "mirror-0",
                            "type": "MIRROR",
                            "status": "DEGRADED",
                            "children": [
                                {"type": "DISK", "disk": "sda", "status": "ONLINE", "children": []},
                                {"type": "DISK", "disk": None, "name": "987", "status": "UNAVAIL"},
                            ],
                        }
                    ],
                    "cache": [
                        {"type": "DISK", "disk": "nvme0n1", "status": "ONLINE", "children": []}
                    ],
                    "log": [],
                },
                "status": "DEGRADED",
                "healthy": False,
                "size": 35_998_797_987_840,
                "free": 12_000_000_000_000,
            }
        ],
        "app.query": [
            {
                "name": "jellyfin",
                "state": "RUNNING",
                "human_version": "10.10.7_1.2.3",
                "upgrade_available": True,
                "active_workloads": {
                    "images": ["docker.io/jellyfin/jellyfin:10.10.7"],
                    "used_ports": [
                        {
                            "container_port": 8096,
                            "protocol": "tcp",
                            "host_ports": [
                                {"host_port": 30013, "host_ip": "0.0.0.0"},
                                {"host_port": 30013, "host_ip": "::"},
                            ],
                        }
                    ],
                    "container_details": [{"id": "ab" * 32, "service_name": "jellyfin"}],
                },
            }
        ],
        "vm.query": [
            {
                "name": "builder",
                "status": {"state": "STOPPED"},
                "vcpus": 1,
                "cores": 2,
                "threads": 2,
                "memory": 4096,
            }
        ],
        "alert.list": [
            {
                "level": "CRITICAL",
                "datetime": {"$date": 1_760_000_000_000},
                "formatted": "Pool tank is <b>DEGRADED</b>.<br>",
                "klass": "VolumeStatus",
                "dismissed": False,
            },
            {"level": "INFO", "formatted": "Seen already", "klass": "Old", "dismissed": True},
        ],
    }


class FakeTruenas:
    def __init__(self, folder: Path) -> None:
        self.answers = _answers()
        self.errors: dict[str, dict] = {}
        self.key = KEY
        # Every (method, params) but the signing in, and how often that was tried.
        self.asked: list[tuple[str, list]] = []
        self.logins = 0
        # "web" (no WebSocket there), "mute" (hangs up after the login), "" (as it should be)
        self.trouble = ""
        self.new_certificate(folder)
        self._socket = socket.create_server(("127.0.0.1", 0))
        self.port = self._socket.getsockname()[1]
        threading.Thread(target=self._serve, daemon=True).start()

    def new_certificate(self, folder: Path) -> None:
        folder.mkdir(exist_ok=True)
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        files = certificate(Settings(None, "", cert_dir=folder, hostname="truenas.example.com"))
        context.load_cert_chain(*files)
        self.certificate = Path(files[0]).read_text()
        self._context = context

    def close(self) -> None:
        # Closing alone does not wake the thread that waits for a connection.
        try:
            self._socket.shutdown(socket.SHUT_RDWR)
        except OSError:
            return  # closed already
        self._socket.close()

    def _serve(self) -> None:
        while True:
            try:
                line, _ = self._socket.accept()
            except OSError:
                return
            threading.Thread(target=self._talk, args=(line, self._context), daemon=True).start()

    def _talk(self, plain: socket.socket, context: ssl.SSLContext) -> None:
        try:
            with context.wrap_socket(plain, server_side=True) as line, line.makefile("rb") as read:
                self._open(line, read)
        except (OSError, EOFError):
            pass  # a client that hangs up is part of the tests

    def _open(self, line: ssl.SSLSocket, read) -> None:
        first = read.readline().decode()
        headers = {}
        while (row := read.readline().decode().strip()) != "":
            name, _, value = row.partition(":")
            headers[name.lower()] = value.strip()
        if self.trouble == "web" or not first.startswith("GET /api/current "):
            line.sendall(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n")
            return
        proof = hashlib.sha1((headers["sec-websocket-key"] + _MAGIC).encode()).digest()
        line.sendall(
            b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
            b"Sec-WebSocket-Accept: " + base64.b64encode(proof) + b"\r\n\r\n"
        )
        known = False
        while (question := self._message(read)) is not None:
            method, given = question["method"], question.get("params")
            answer = {"jsonrpc": "2.0", "id": question.get("id")}
            if method == "auth.login_with_api_key":
                self.logins += 1
                known = given == [self.key]
                answer["result"] = known
            elif not known and method != "close me":
                answer["error"] = {"code": -32001, "message": "x", "data": {"error": 207}}
            elif self.trouble == "mute" or method == "close me":
                return
            else:
                self.asked.append((method, given))
                if method in self.errors:
                    answer["error"] = self.errors[method]
                else:
                    answer["result"] = self.answers[method]
            self._say(line, answer)

    @staticmethod
    def _message(read) -> dict | None:
        """The next question. What a client sends must be masked."""
        while True:
            first, second = read.read(2) or (0x88, 0x80)
            if first & 0x0F == 8:
                return None
            assert second & 0x80
            size = second & 0x7F
            if size == 126:
                (size,) = struct.unpack(">H", read.read(2))
            mask = read.read(4)
            content = bytes(one ^ mask[i % 4] for i, one in enumerate(read.read(size)))
            if first == 0x81:
                return json.loads(content)
            assert (first, content) == (0x8A, b"still there?")

    @staticmethod
    def _say(line: ssl.SSLSocket, answer: dict) -> None:
        """In two pieces, with a ping and an event before it, as a server may."""

        def frame(first: int, content: bytes) -> bytes:
            size = len(content)
            if size < 126:
                return struct.pack(">BB", first, size) + content
            if size < 65536:
                return struct.pack(">BBH", first, 126, size) + content
            return struct.pack(">BBQ", first, 127, size) + content

        event = json.dumps({"jsonrpc": "2.0", "method": "collection_update", "params": {}})
        content = json.dumps(answer).encode()
        half = len(content) // 2
        line.sendall(frame(0x81, event.encode()) + frame(0x89, b"still there?"))
        line.sendall(frame(0x01, content[:half]) + frame(0x80, content[half:]))
