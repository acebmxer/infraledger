"""Asking a device over SNMP: signing in, reading single values and walking tables.

Knows nothing of what the values mean; app/collectors/snmp.py does. Only GET and
GETBULK are ever sent.
"""

from __future__ import annotations

import asyncio
import time
from collections.abc import Mapping
from typing import Any

from pyasn1.type import univ
from pysnmp.hlapi.v3arch import asyncio as hlapi
from pysnmp.proto import errind, rfc1905

from app.collectors import recorder
from app.collectors.base import CollectorError, Refused, remembered

Oid = tuple[int, ...]

_AUTH = {
    "MD5": hlapi.usmHMACMD5AuthProtocol,
    "SHA-1": hlapi.usmHMACSHAAuthProtocol,
    "SHA-256": hlapi.usmHMAC192SHA256AuthProtocol,
    "SHA-512": hlapi.usmHMAC384SHA512AuthProtocol,
}
# Two ways to make a 256-bit key from a password are in use, and devices do not say
# which one is theirs.
_PRIVACY = {
    "DES": (hlapi.usmDESPrivProtocol,),
    "AES-128": (hlapi.usmAesCfb128Protocol,),
    "AES-256": (hlapi.usmAesBlumenthalCfb256Protocol, hlapi.usmAesCfb256Protocol),
}
# Which one it was, so that a device does not count a wrong one at every read.
# By host, port and user.
_worked = remembered
_TIMEOUT = 3
_RETRIES = 2
_ROWS_AT_ONCE = 25
_MOST_ROWS = 50_000
# For everything asked of one device.
_LONGEST = 300
_TRIES = 3
_PAUSE = 0.3


class Unanswered(Exception):
    """One table could not be read whole; the others may still be."""


class _WrongLogin(Refused):
    """The user or the sign-in password, whatever the encryption is."""


def _privacy(login: Any) -> Any:
    return getattr(login, "privacy_protocol", None)


def oid(text: str) -> Oid:
    return tuple(map(int, text.split(".")))


def _plain(value: Any) -> int | bytes | str | None:
    """A value as Python has it: a number, bytes, or an OID as text."""
    if isinstance(value, univ.Null):  # also "no such object" and "end of the list"
        return None
    if isinstance(value, univ.Integer):
        return int(value)
    if isinstance(value, univ.OctetString):
        return bytes(value)
    if isinstance(value, univ.ObjectIdentifier):
        return ".".join(map(str, value))
    return None


class Session:
    """One device, for the length of one read. Use it inside one asyncio loop."""

    def __init__(
        self,
        host: str,
        port: int,
        kind: str,
        login: Mapping[str, str],
        *,
        timeout: float = _TIMEOUT,
        retries: int = _RETRIES,
    ) -> None:
        self.where = host if port == 161 else f"{host} port {port}"
        self._address = (host, port)
        self._patience = {"timeout": timeout, "retries": retries}
        self._logins = self._sign_ins(kind, login)
        self._known = (host, port, login.get("username", ""))
        self._logins.sort(key=lambda one: _privacy(one) != _worked.get(self._known))
        self._engine = hlapi.SnmpEngine()
        self._until = time.monotonic() + _LONGEST

    @staticmethod
    def _sign_ins(kind: str, login: Mapping[str, str]) -> list[Any]:
        if kind == "snmp_v2c":
            return [hlapi.CommunityData(login["community"], mpModel=1)]
        return [
            hlapi.UsmUserData(
                login["username"],
                authKey=login["auth_password"],
                privKey=login["privacy_password"],
                authProtocol=_AUTH[login["auth_protocol"]],
                privProtocol=privacy,
            )
            for privacy in _PRIVACY[login["privacy_protocol"]]
        ]

    async def open(self) -> None:
        """Find the address and a sign-in the device answers, or say why there is none."""
        transport = (
            hlapi.Udp6TransportTarget if ":" in self._address[0] else hlapi.UdpTransportTarget
        )
        try:
            self._target = await transport.create(self._address, **self._patience)
        except Exception as exc:  # the library's own, for a name that is not found
            raise CollectorError(f"{self.where} was not found.") from exc
        problem: CollectorError | None = None
        for login in self._logins:
            self._login = login
            try:
                await self.get("1.3.6.1.2.1.1.2.0")
            except Unanswered:
                pass  # it answered, if only to say no to this one
            except _WrongLogin:
                raise  # another way to make the key does not help, and may count as an attack
            except CollectorError as exc:
                problem = problem or exc
                continue
            _worked[self._known] = _privacy(login)
            return
        raise problem

    def close(self) -> None:
        self._engine.close_dispatcher()

    async def __aenter__(self) -> Session:
        try:
            await self.open()
        except BaseException:
            self.close()
            raise
        return self

    async def __aexit__(self, *_: object) -> None:
        self.close()

    def _explain(self, problem: Any) -> CollectorError:
        # Compared by class: the texts are the library's to change.
        if isinstance(problem, errind.UnknownUserName | errind.UnknownSecurityName):
            return _WrongLogin(f"{self.where} does not know this SNMPv3 user.")
        if isinstance(
            problem, errind.WrongDigest | errind.AuthenticationFailure | errind.AuthenticationError
        ):
            return _WrongLogin(
                f"{self.where} does not accept the SNMPv3 sign-in password or method."
            )
        if isinstance(problem, errind.DecryptionError | errind.UnsupportedSecurityLevel):
            return Refused(
                f"{self.where} does not accept the SNMPv3 encryption password or method."
            )
        if isinstance(problem, errind.RequestTimedOut):
            return CollectorError(
                f"{self.where} did not answer over SNMP. It may be off, SNMP may be off there or "
                "closed to this server, or the login may be wrong: many devices then stay silent."
            )
        return CollectorError(f"{self.where} did not answer over SNMP as expected ({problem}).")

    async def _ask(self, command: Any, *before: int, names: list[Oid]) -> list[tuple[Oid, Any]]:
        """One request, repeated when the device fails for a moment, as some do at first."""
        asked = [hlapi.ObjectType(hlapi.ObjectIdentity(name)) for name in names]
        status = 0
        for attempt in range(_TRIES):
            if time.monotonic() > self._until:
                raise CollectorError(f"{self.where} is too slow: it was not read in time.")
            if attempt:
                await asyncio.sleep(_PAUSE * attempt)
            problem, status, _, rows = await command(
                self._engine,
                self._login,
                self._target,
                hlapi.ContextData(),
                *before,
                *asked,
                lookupMib=False,
            )
            if problem:
                raise self._explain(problem)
            if not status:
                return [(tuple(row[0]), row[1]) for row in rows]
        raise Unanswered(f"the device answered with an error ({int(status)})")

    async def get(self, *names: str) -> list[int | bytes | str | None]:
        """Single values, None for each the device does not have."""
        rows = await self._ask(hlapi.get_cmd, names=[oid(name) for name in names])
        found = {name: _plain(value) for name, value in rows}
        recorder.note("get", {".".join(map(str, name)): value for name, value in found.items()})
        return [found.get(oid(name)) for name in names]

    async def walk(self, base: str) -> dict[Oid, int | bytes | str]:
        """One column of a table: what follows ``base`` in the name, and the value. Empty
        when the device does not have it."""
        found = await self._walk(base)
        if found:
            rows = {".".join(map(str, name)): value for name, value in found.items()}
            recorder.note(f"walk {base}", rows)
        return found

    async def _walk(self, base: str) -> dict[Oid, int | bytes | str]:
        start = oid(base)
        last, found = start, {}
        size = _ROWS_AT_ONCE
        while True:
            try:
                rows = await self._ask(hlapi.bulk_cmd, 0, size, names=[last])
            except Unanswered:
                if size == 1:
                    raise
                size = 1  # some fail on a long answer and not on a short one
                continue
            if not rows:
                return found
            for name, value in rows:
                if name[: len(start)] != start or isinstance(value, rfc1905.EndOfMibView):
                    return found
                if name <= last:
                    raise Unanswered("the device repeats itself")
                last = name
                plain = _plain(value)
                if plain is not None:
                    found[name[len(start) :]] = plain
            if len(found) > _MOST_ROWS:
                raise Unanswered("there is far more than any device should have")
