"""Readers that misbehave, for tests/test_reading.py. They are here because another process
imports them by their name."""

from __future__ import annotations

import os
import re
import signal
from contextlib import nullcontext
from pathlib import Path

from app.collectors.base import CollectorError, Listing, Observed, Refused, remembered
from app.collectors.tls import NotTrusted


def opened(what: object = None):
    return nullcontext(what)


def refusing():
    raise Refused("It does not accept the login of u.")


def busy(at: object = None):
    """What a slow pattern does: Python lets no other thread work meanwhile."""
    if isinstance(at, Path):
        at.write_text(str(os.getpid()))
    re.match(r"(a+)+$", "a" * 60 + "b")


def fine(client: object) -> Listing:
    return Listing([Observed("1", "device", "box")], scopes={""})


def talkative(client: object) -> Listing:
    print("a library says hello")
    os.write(1, b"and another one")
    given = sorted(key for key in os.environ if key.startswith("INFRALEDGER_"))
    return Listing(status={"settings": given, "path": "PATH" in os.environ})


def learning(client: object) -> Listing:
    before = dict(remembered)
    remembered["192.0.2.1", 161, "new"] = (1, 3, 6)
    return Listing(status={"before": before})


def refused(client: object) -> Listing:
    raise Refused("no")


def not_trusted(client: object) -> Listing:
    raise NotTrusted("unknown certificate")


class Odd(CollectorError):
    """Made from a number, so it cannot be packed like others."""

    def __init__(self, code: int) -> None:
        super().__init__(f"error {code:#04x}")


def odd(client: object) -> Listing:
    raise Odd(7)


def broken(client: object) -> Listing:
    raise RuntimeError("inside")


def killed(client: object) -> Listing:
    os.kill(os.getpid(), signal.SIGKILL)
    return Listing()
