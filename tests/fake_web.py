"""A pretend web server for tests, over real HTTP(S). What it answers is up to each kind."""

from __future__ import annotations

import datetime as dt
import json
import ssl
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

from app.config import Settings
from app.security import utcnow
from app.tls import certificate


def in_the_past(monkeypatch: pytest.MonkeyPatch) -> None:
    """Certificates made from now on ended years ago."""
    monkeypatch.setattr("app.tls.utcnow", lambda: utcnow() - dt.timedelta(days=2000))


class _Server(ThreadingHTTPServer):
    def handle_error(self, request: object, client_address: object) -> None:
        """A client that hangs up is part of the tests."""


class FakeWeb:
    def __init__(self, tls_dir: Path | None = None) -> None:
        # Everything anyone asked for, as (method, path).
        self.asked: list[tuple[str, str]] = []
        fake = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args: object) -> None:
                pass

            def do_GET(self) -> None:
                fake._get(self)

            def do_POST(self) -> None:
                fake._post(self)

            def do_DELETE(self) -> None:
                fake._delete(self)

        self.server = _Server(("127.0.0.1", 0), Handler)
        self.server.daemon_threads = True
        scheme = "http"
        if tls_dir:
            self.new_certificate(tls_dir)
            scheme = "https"
        self.url = f"{scheme}://127.0.0.1:{self.server.server_port}"
        # It looks this often, in seconds, whether it is to stop.
        threading.Thread(target=self.server.serve_forever, args=(0.02,), daemon=True).start()

    def new_certificate(self, folder: Path) -> None:
        """Self-signed, and for another name than the address it is reached at."""
        folder.mkdir(exist_ok=True)
        self._context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        files = certificate(Settings(None, "", keys_dir=folder, hostname="web.example.com"))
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
        self.server.shutdown()
        self.server.server_close()

    def _get(self, handler: BaseHTTPRequestHandler) -> None:
        self._send(handler, 405, "")

    def _post(self, handler: BaseHTTPRequestHandler) -> None:
        self._send(handler, 405, "")

    def _delete(self, handler: BaseHTTPRequestHandler) -> None:
        self._send(handler, 405, "")

    def _send(self, handler: BaseHTTPRequestHandler, status: int, content: object, **headers):
        body = content.encode() if isinstance(content, str) else json.dumps(content).encode()
        handler.send_response(status)
        for name, value in headers.items():
            handler.send_header(name, value)
        handler.send_header("Content-Length", str(len(body)))
        handler.end_headers()
        handler.wfile.write(body)
