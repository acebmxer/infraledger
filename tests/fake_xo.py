"""A pretend Xen Orchestra: the parts of its REST API that are read, over real HTTP(S).

``data`` starts as tests/xo_sample.json, answers of a real one with every name, address,
serial number and ID replaced. Change it, or set ``faults``, to play something out.
"""

from __future__ import annotations

import datetime as dt
import json
import queue
import ssl
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

from app.config import Settings
from app.tls import certificate

TOKEN = "S3cret-xo-token"
SAMPLE = Path(__file__).parent / "xo_sample.json"
_TYPES = {"VM": "vms", "host": "hosts", "SR": "srs", "network": "networks", "pool": "pools"}


class _Server(ThreadingHTTPServer):
    def handle_error(self, request: object, client_address: object) -> None:
        """A client that hangs up is part of the tests."""


class FakeXo:
    def __init__(self, tls_dir: Path | None = None) -> None:
        self.data: dict[str, list[dict]] = json.loads(SAMPLE.read_text())
        # collection: a status code, "cut" (the line drops), "junk", or a function to run first
        self.faults: dict[str, object] = {}
        self.token = TOKEN
        self.expires = dt.datetime.now(dt.UTC) + dt.timedelta(days=180)
        # Everything anyone asked for, as (method, path).
        self.asked: list[tuple[str, str]] = []
        self.subscriptions: list[dict] = []
        self._streams: list[queue.Queue] = []

        fake = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args: object) -> None:
                pass

            def do_GET(self) -> None:
                fake._get(self)

            def do_POST(self) -> None:
                fake._post(self)

        self.server = _Server(("127.0.0.1", 0), Handler)
        self.server.daemon_threads = True
        scheme = "http"
        if tls_dir:
            self.new_certificate(tls_dir)
            scheme = "https"
        self.url = f"{scheme}://127.0.0.1:{self.server.server_port}"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def new_certificate(self, folder: Path) -> None:
        """Self-signed, and for another name than the address it is reached at."""
        folder.mkdir(exist_ok=True)
        self._context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        files = certificate(Settings(None, "", keys_dir=folder, hostname="xo.example.com"))
        self._context.load_cert_chain(*files)
        plain = getattr(self, "_plain", self.server.socket)
        self._plain = plain
        fake = self

        class Socket:
            """Accepts with whichever certificate is current."""

            def accept(self):
                conn, address = plain.accept()
                return fake._context.wrap_socket(
                    conn, server_side=True, do_handshake_on_connect=False
                ), address

            def __getattr__(self, name: str):
                return getattr(plain, name)

        self.server.socket = Socket()

    def close(self) -> None:
        self.drop_streams()
        self.server.shutdown()
        self.server.server_close()

    # -- playing something out --

    def one(self, collection: str, name: str) -> dict:
        return next(row for row in self.data[collection] if row["name_label"] == name)

    def remove(self, collection: str, name: str, *, tell: bool = False) -> dict:
        row = self.one(collection, name)
        self.data[collection].remove(row)
        if tell:
            kind = next(key for key, value in _TYPES.items() if value == collection)
            self.tell("remove", {"id": row["id"], "$subscription": kind})
        return row

    def tell(self, event: str, content: dict) -> None:
        for stream in self._streams:
            stream.put(f"event: {event}\ndata: {json.dumps(content)}\n\n")

    def drop_streams(self) -> None:
        for stream in self._streams:
            stream.put(None)
        self._streams.clear()

    # -- answering --

    def _send(self, handler: BaseHTTPRequestHandler, status: int, content: object, **headers):
        body = content.encode() if isinstance(content, str) else json.dumps(content).encode()
        handler.send_response(status)
        for name, value in headers.items():
            handler.send_header(name, value)
        handler.send_header("Content-Length", str(len(body)))
        handler.end_headers()
        handler.wfile.write(body)

    def _known(self, handler: BaseHTTPRequestHandler) -> bool:
        self.asked.append((handler.command, handler.path))
        if handler.headers.get("Cookie") == f"authenticationToken={self.token}":
            return True
        self._send(handler, 401, {"error": "invalid credentials"})
        return False

    def _get(self, handler: BaseHTTPRequestHandler) -> None:
        if not self._known(handler):
            return
        parts = urlsplit(handler.path)
        name = parts.path.removeprefix("/rest/v0/")
        fault = self.faults.get(name)
        if callable(fault):
            fault()
        elif fault == "cut":
            handler.send_response(200)
            handler.send_header("Content-Length", "100000")
            handler.end_headers()
            handler.wfile.write(b"[{")
            handler.close_connection = True
            return
        elif fault == "junk":
            return self._send(handler, 200, "<html>a proxy's own page</html>")
        elif fault:
            return self._send(handler, fault, {"error": "no"})
        if name == "users/me":
            return self._send(handler, 307, "", Location="/rest/v0/users/me-1")
        if name == "users/me-1/authentication_tokens":
            moment = int(self.expires.timestamp() * 1000)
            tokens = [{"id": "S3cret-other", "expiration": 1}, {"id": TOKEN, "expiration": moment}]
            return self._send(handler, 200, tokens)
        if name == "events":
            return self._stream(handler)
        if name not in self.data:
            return self._send(handler, 404, {"error": "no such object"})
        fields = parse_qs(parts.query).get("fields", [""])[0].split(",")
        rows = [
            {key: row[key] for key in fields if key in row} | {"href": f"/{name}/x"}
            for row in self.data[name]
        ]
        self._send(handler, 200, rows)

    def _stream(self, handler: BaseHTTPRequestHandler) -> None:
        events: queue.Queue = queue.Queue()
        handler.send_response(200)
        handler.send_header("Content-Type", "text/event-stream")
        handler.end_headers()
        handler.wfile.write(b'event: init\ndata: {"id":"conn-1"}\n\n')
        handler.wfile.flush()
        self._streams.append(events)
        while (event := events.get()) is not None:
            try:
                handler.wfile.write(event.encode())
                handler.wfile.flush()
            except OSError:
                return
        handler.close_connection = True

    def _post(self, handler: BaseHTTPRequestHandler) -> None:
        if not self._known(handler):
            return
        body = json.loads(handler.rfile.read(int(handler.headers["Content-Length"])))
        self.subscriptions.append(body)
        self._send(handler, 201, {"id": body["collection"]})
