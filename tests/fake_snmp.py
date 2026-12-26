"""A pretend device that answers SNMP: v2c with a community, and v3 with a user.

It answers with one of the devices in tests/snmp_samples.json, answers of real ones cut
short and with every name, address and serial number replaced. Change ``rows``, or set
``broken`` or ``silent``, to play something out.
"""

from __future__ import annotations

import asyncio
import json
import threading
from bisect import bisect_right
from pathlib import Path

from pysnmp.carrier.asyncio.dgram import udp
from pysnmp.entity import config, engine
from pysnmp.entity.rfc3413 import cmdrsp, context
from pysnmp.proto import rfc1902, rfc1905
from pysnmp.smi import error, instrum

COMMUNITY = "S3cret-community"
USER = {
    "username": "reader",
    "auth_protocol": "SHA-256",
    "auth_password": "S3cret-sign-in",
    "privacy_protocol": "AES-128",
    "privacy_password": "S3cret-privacy",
}
SAMPLES = Path(__file__).parent / "snmp_samples.json"
_AUTH = {
    "MD5": config.USM_AUTH_HMAC96_MD5,
    "SHA-1": config.USM_AUTH_HMAC96_SHA,
    "SHA-256": config.USM_AUTH_HMAC192_SHA256,
    "SHA-512": config.USM_AUTH_HMAC384_SHA512,
}
PRIVACY = {
    "DES": config.USM_PRIV_CBC56_DES,
    "AES-128": config.USM_PRIV_CFB128_AES,
    "AES-256": config.USM_PRIV_CFB256_AES_BLUMENTHAL,
    # The other way to make a key of this length from a password.
    "AES-256 (Cisco)": config.USM_PRIV_CFB256_AES,
}

# Its own ID. Without one, pysnmp makes it from this computer and process, so it can be the
# same as that of the reader, which then takes the answers for its own and drops them.
_ENGINE_ID = rfc1902.OctetString(b"\x80\x00\x4f\xb8\x04pretend device")

Oid = tuple[int, ...]


def oid(text: str) -> Oid:
    return tuple(map(int, text.split(".")))


def sample(name: str) -> dict[Oid, object]:
    """Its answers, as (OID): a number, bytes, or an OID as text."""
    found: dict[Oid, object] = {}
    for key, value in json.loads(SAMPLES.read_text())[name].items():
        if isinstance(value, dict):
            value = bytes.fromhex(value["hex"]) if "hex" in value else value["oid"]
        elif isinstance(value, str):
            value = value.encode()
        found[oid(key)] = value
    return found


class _Answers(instrum.AbstractMibInstrumController):
    def __init__(self, device: FakeSnmp) -> None:
        self.device = device

    def _value(self, name: Oid) -> object:
        value = self.device.rows[name]
        if isinstance(value, bytes):
            return rfc1902.OctetString(value)
        if isinstance(value, str):
            return rfc1902.ObjectIdentifier(value)
        return rfc1902.Gauge32(value) if value > 2**31 - 1 else rfc1902.Integer32(value)

    def read_variables(self, *asked, **_):
        names = [tuple(name) for name, _ in asked]
        self.device.asked += [("get", name) for name in names]
        return [
            (name, self._value(name) if name in self.device.rows else rfc1905.noSuchInstance)
            for name in names
        ]

    def read_next_variables(self, *asked, **_):
        found = []
        order = sorted(self.device.rows)
        for name, _value in asked:
            name = tuple(name)
            self.device.asked.append(("next", name))
            if any(name[: len(start)] == start for start in self.device.broken):
                raise error.SmiError("a table that this device cannot read")
            place = bisect_right(order, name)
            if place == len(order):
                found.append((name, rfc1905.endOfMibView))
            else:
                found.append((order[place], self._value(order[place])))
        return found

    def write_variables(self, *asked, **_):
        self.device.asked.append(("SET", ()))
        raise error.NotWritableError()


class FakeSnmp:
    def __init__(self, name: str, **user: str) -> None:
        self.rows = sample(name)
        self.asked: list[tuple[str, Oid]] = []
        # Tables that fail, by how their OID starts.
        self.broken: set[Oid] = set()
        self.user = USER | user
        self._ready = threading.Event()
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._thread.start()
        assert self._ready.wait(10), "the pretend device did not start"

    def _serve(self) -> None:
        self._loop = asyncio.new_event_loop()
        asyncio.set_event_loop(self._loop)
        device = engine.SnmpEngine()
        # Not given to SnmpEngine: that would leave a file in the home folder at every run.
        (own,) = device.get_mib_builder().import_symbols("__SNMP-FRAMEWORK-MIB", "snmpEngineID")
        own.syntax = device.snmpEngineID = own.syntax.clone(_ENGINE_ID)
        transport = udp.UdpTransport().open_server_mode(("127.0.0.1", 0))
        config.add_transport(device, udp.DOMAIN_NAME, transport)
        config.add_v1_system(device, "everyone", COMMUNITY)
        config.add_vacm_user(device, 2, "everyone", "noAuthNoPriv", (1,))
        user = self.user
        config.add_v3_user(
            device,
            user["username"],
            _AUTH[user["auth_protocol"]],
            user["auth_password"],
            PRIVACY[user["privacy_protocol"]],
            user["privacy_password"],
        )
        config.add_vacm_user(device, 3, user["username"], "authPriv", (1,))
        known = context.SnmpContext(device)
        known.unregister_context_name(b"")
        known.register_context_name(b"", _Answers(self))
        for responder in (
            cmdrsp.GetCommandResponder,
            cmdrsp.NextCommandResponder,
            cmdrsp.BulkCommandResponder,
            cmdrsp.SetCommandResponder,
        ):
            responder(device, known)

        async def port() -> None:
            while transport.transport is None:
                await asyncio.sleep(0.01)
            self.port = transport.transport.get_extra_info("sockname")[1]
            self._ready.set()

        self._loop.create_task(port())
        self._loop.run_forever()
        device.close_dispatcher()
        self._loop.close()

    def close(self) -> None:
        self._loop.call_soon_threadsafe(self._loop.stop)
        self._thread.join(5)

    @property
    def settings(self) -> dict[str, object]:
        return {"host": "127.0.0.1", "port": self.port, "interval_minutes": 240}

    @property
    def login(self) -> dict[str, str]:
        return dict(self.user)
