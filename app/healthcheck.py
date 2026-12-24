"""The containers' health checks: ``python -m app.healthcheck web`` or ``worker``."""

from __future__ import annotations

import http.client
import os
import ssl
import sys
import time

from app.serve import PORT
from app.worker import HEARTBEAT, ROUND_SECONDS


def web_ok() -> bool:
    if os.environ.get("INFRALEDGER_TLS", "self").strip().lower() in ("", "self"):
        # Only asks itself whether it answers; there is nobody to impersonate.
        context = ssl._create_unverified_context()
        conn = http.client.HTTPSConnection("127.0.0.1", PORT, timeout=4, context=context)
    else:
        conn = http.client.HTTPConnection("127.0.0.1", PORT, timeout=4)
    try:
        conn.request("GET", "/healthz")
        return conn.getresponse().status == 200
    except OSError:
        return False
    finally:
        conn.close()


def worker_ok() -> bool:
    try:
        return time.time() - HEARTBEAT.stat().st_mtime < 3 * ROUND_SECONDS
    except OSError:
        return False


if __name__ == "__main__":
    good = worker_ok() if sys.argv[1:] == ["worker"] else web_ok()
    sys.exit(0 if good else 1)
