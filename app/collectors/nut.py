"""UPS units, as a server with Network UPS Tools (NUT) knows them: a computer or NAS that a UPS
is connected to.

Only its lists are asked for. It takes no login for that, so none is sent.
"""

from __future__ import annotations

import re
import shlex
import socket
import time
from collections.abc import Mapping
from typing import Any

from app.collectors.base import CollectorError, Listing, Observed, Part
from app.collectors.values import mac, real, serial_key

PORT = 3493
_WAIT = 10
_LONGEST = 60  # seconds, for everything
_LARGEST = 4 * 1024 * 1024
_STATES = {
    "OL": "On mains power",
    "OB": "On battery",
    "LB": "Battery low",
    "HB": "Battery high",
    "RB": "Battery needs to be replaced",
    "CHRG": "Charging",
    "DISCHRG": "Discharging",
    "BYPASS": "Bypassed",
    "CAL": "Calibrating",
    "OFF": "Off",
    "OVER": "Overloaded",
    "TRIM": "Lowering the voltage",
    "BOOST": "Raising the voltage",
    "FSD": "Shutting down",
    "ALARM": "Alarm",
}


class _Refused(Exception):
    """One question got an error for an answer; the others may not."""


_WHY = {
    "ACCESS-DENIED": "this address may not read it",
    "DATA-STALE": "it has lost the connection to the UPS",
    "DRIVER-NOT-CONNECTED": "it has no connection to the UPS",
}


class Client:
    def __init__(self, settings: Mapping[str, Any]) -> None:
        self._at = settings["host"], settings["port"]
        self.where = self._at[0] if self._at[1] == PORT else f"{self._at[0]} port {self._at[1]}"
        self._until = time.monotonic() + _LONGEST
        self._rest, self._size = b"", 0
        self._line: socket.socket | None = None

    def __enter__(self) -> Client:
        return self

    def __exit__(self, *_: object) -> None:
        if self._line:
            self._line.close()

    def _next(self) -> str:
        while b"\n" not in self._rest:
            got = self._line.recv(65536)
            self._size += len(got)
            if not got or self._size > _LARGEST or time.monotonic() > self._until:
                raise CollectorError(f"{self.where} broke off, or tells too much.")
            self._rest += got
        line, self._rest = self._rest.split(b"\n", 1)
        return line.decode("utf-8", "replace").strip()

    def ask(self, words: str) -> list[str]:
        """The lines of a list, or the one line of any other answer."""
        try:
            if self._line is None:
                self._line = socket.create_connection(self._at, timeout=_WAIT)
            self._line.sendall(f"{words}\n".encode())
            first = self._next()
            if first.startswith("ERR "):
                raise _Refused(_WHY.get(first.split()[1], f"it answered with {first[4:60]}"))
            if first != f"BEGIN {words}":
                return [first]
            found = []
            while (line := self._next()) != f"END {words}":
                found.append(line)
            return found
        except TimeoutError as exc:
            raise CollectorError(f"{self.where} did not answer in time.") from exc
        except OSError as exc:
            raise CollectorError(
                f"{self.where} cannot be reached: {exc}. Check that NUT runs there and listens to "
                "other computers."
            ) from exc

    def units(self) -> dict[str, str]:
        """The name of each UPS, with its description."""
        try:
            lines = self.ask("LIST UPS")
        except _Refused as exc:
            raise CollectorError(f"{self.where} does not list its UPS units: {exc}.") from exc
        rows = [_words(line) for line in lines]
        found = {row[1]: row[2] for row in rows if len(row) == 3 and row[0] == "UPS"}
        # What it says here goes into a question.
        if len(found) != len(lines) or not all(re.fullmatch(r"[\w.@-]+", name) for name in found):
            raise CollectorError(f"{self.where} does not answer as Network UPS Tools does.")
        return found

    def about(self, name: str) -> dict[str, str]:
        rows = [_words(line) for line in self.ask(f"LIST VAR {name}")]
        return {row[2]: row[3].strip() for row in rows if len(row) == 4}

    def version(self) -> str:
        try:
            found = re.search(r"(?<!\d)\d+(\.\d+)+", self.ask("VER")[0])
        except _Refused:
            return ""
        return found[0] if found else ""


def _words(line: str) -> list[str]:
    try:
        return shlex.split(line)
    except ValueError:
        return []


def connect(settings: dict, login: dict[str, str]) -> Client:
    return Client(settings)


def check(client: Client) -> tuple[list[tuple[str, int | None, str]], None]:
    found: list[tuple[str, int | None, str]] = []
    for name in client.units():
        try:
            found.append((name, len(client.about(name)), ""))
        except _Refused as exc:
            found.append((name, None, str(exc)))
    return found or [("UPS units", 0, "")], None


def read(client: Client) -> Listing:
    listing = Listing(scopes={""})
    for name, words in client.units().items():
        try:
            listing.objects.append(_observe(name, words, client.about(name)))
        except _Refused as exc:
            listing.also_present.add(name)
            listing.problems.append(f"{name}: {exc}.")
    listing.status = {"version": client.version()}
    return listing


# ---- what the answers mean ----


def _time(seconds: str) -> str:
    try:
        minutes = round(float(seconds) / 60)
    except ValueError:
        return ""
    return f"{minutes} minutes" if minutes != 1 else "1 minute"


def _observe(key: str, words: str, told: dict[str, str]) -> Observed:
    def one(*names: str) -> str:
        return next((real(told.get(name)) for name in names if real(told.get(name))), "")

    def number(name: str, unit: str) -> str:
        value = told.get(name, "").strip()
        return f"{value}{unit}" if value else ""

    maker, model = one("device.mfr", "ups.mfr"), one("device.model", "ups.model")
    serial = one("device.serial", "ups.serial")
    # Without a description, this is what stands there.
    said = "" if words.lower().startswith("description unavailable") else words
    name = said or key
    found = Observed(key, "device", name)
    pdu = one("device.type") == "pdu"
    found.fields = {
        "name": name,
        "device_type": "PDU" if pdu else "UPS",
        "manufacturer": maker,
        "model": model,
        "serial_number": serial,
        "firmware": one("ups.firmware"),
        "mac_address": mac(one("device.macaddr")),
    }
    if own := serial_key(maker, serial):
        found.identifiers.add(("serial", own))
    battery = " ".join(filter(None, [one("battery.type"), number("battery.voltage.nominal", " V")]))
    if battery or one("battery.date", "battery.mfr.date"):
        # The date changes when a person puts in a new one.
        date = one("battery.date", "battery.mfr.date")
        found.parts.append(Part("battery", "other", "Battery", battery, details=date))
    states = [_STATES.get(state, state) for state in told.get("ups.status", "").split()]
    found.facts = [
        ("Name in NUT", key),
        ("State", ", ".join(states)),
        ("Alarm", one("ups.alarm")),
        ("Battery charge", number("battery.charge", "%")),
        ("Time left on battery", _time(told.get("battery.runtime", ""))),
        ("Load", number("ups.load", "%")),
        ("Power it can give", number("ups.realpower.nominal", " W")),
        ("Apparent power it can give", number("ups.power.nominal", " VA")),
        ("Input voltage", number("input.voltage", " V")),
        ("Output voltage", number("output.voltage", " V")),
        ("Temperature", number("ups.temperature", " °C") or number("battery.temperature", " °C")),
        ("Last self-test", one("ups.test.result")),
        ("Location set there", one("device.location")),
    ]
    return found
