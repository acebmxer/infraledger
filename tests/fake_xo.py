"""A pretend Xen Orchestra: the parts of its REST API that are read, over real HTTP(S).

``data`` starts as tests/xo_sample.json, answers of a real one with every name, address,
serial number and ID replaced. Change it, or set ``faults``, to play something out.
"""

from __future__ import annotations

import datetime as dt
import json
import queue
from http.server import BaseHTTPRequestHandler
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

from tests.fake_web import FakeWeb

TOKEN = "S3cret-xo-token"
SAMPLE = Path(__file__).parent / "xo_sample.json"
_TYPES = {"VM": "vms", "host": "hosts", "SR": "srs", "network": "networks", "pool": "pools"}
_TYPES |= {"VM-template": "vm-templates", "VM-snapshot": "vm-snapshots"}


class FakeXo(FakeWeb):
    def __init__(self, tls_dir: Path | None = None) -> None:
        self.data: dict[str, list[dict]] = json.loads(SAMPLE.read_text())
        # collection: a status code, "cut" (the line drops), "junk", or a function to run first
        self.faults: dict[str, object] = {}
        self.token = TOKEN
        self.expires = dt.datetime.now(dt.UTC) + dt.timedelta(days=180)
        self.subscriptions: list[dict] = []
        # What it does not report as it happens.
        self.unknown: set[str] = set()
        self._streams: list[queue.Queue] = []

        super().__init__(tls_dir)

    def close(self) -> None:
        self.drop_streams()
        super().close()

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
        if body["collection"] in self.unknown:
            return self._send(handler, 422, {"error": "validation failed"})
        self.subscriptions.append(body)
        self._send(handler, 201, {"id": body["collection"]})
