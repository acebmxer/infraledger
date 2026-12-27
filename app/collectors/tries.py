"""Trying the stored logins that an admin chose on what a network discovery found.

- Only SNMP logins and SSH keys, one after the other, on something that is there now. A password
  is never tried: whoever poses as a device would get it.
- What a device refused is not tried on it again, until someone changes the login or asks for it.
  Silence counts as a refusal, because most devices say nothing to a wrong SNMP login, and may
  raise an alarm. With SNMPv3, a device that does not know that protocol is sent no user.
- A device can have several addresses. It shows the same SSH host key at each, and what it
  refused at one is not tried at the others.
"""

from __future__ import annotations

import asyncio
import ipaddress
import logging
import time
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any

from app.collectors import announced, cli, snmp, ssh
from app.collectors.base import CollectorError, Refused
from app.collectors.snmp_client import Session, Unanswered
from app.collectors.tls import NotTrusted

if TYPE_CHECKING:
    from app.collectors.discovery import Host

log = logging.getLogger("infraledger.tries")

# The kinds of stored login that can be tried, in this order: the safest first.
KINDS = ("snmp_v3", "snmp_v2c", "ssh_key")
# Usual programs lock out who fails five times in ten minutes.
MOST_KEYS = 4
_AT_ONCE = 32
# For all of them. What is left waits for the next search.
_LONGEST = 300
_ONE = 20
# An SSH server can shut out for a while who fails too quickly.
_PAUSE = 6.0
_SSH, _SNMP = 22, 161
# Its name, what it is, and its kind: a login that may read none of these is of no use.
_ABOUT = ("1.3.6.1.2.1.1.5.0", "1.3.6.1.2.1.1.1.0", "1.3.6.1.2.1.1.2.0")


@dataclass(frozen=True)
class Login:
    id: str
    name: str
    kind: str
    given: Mapping[str, str] = field(repr=False)


class Tries:
    """``before``: by address, how earlier tries ended, as in ``ended`` here. ``read``: by address,
    network card and name, the ways in which a device is read already. ``at``: when the logins were
    looked up, since one can be changed during the search."""

    def __init__(
        self,
        logins: Iterable[Login],
        before: Mapping[str, dict[str, Any]],
        read: Mapping[str, list[str]],
        at: str,
        problems: Iterable[str],
    ) -> None:
        self.logins = list(logins)
        self.at = at
        self.problems = list(problems)
        # By address: the network card, what was refused (login: when) and what was accepted.
        self.ended: dict[str, dict[str, Any]] = dict(before)
        self._read = read
        self._by_card: dict[str, list[dict[str, Any]]] = {}
        for one in before.values():
            if one["card"]:
                self._by_card.setdefault(one["card"], []).append(one)
        self._until = 0.0
        self._cut = False

    async def run(self, hosts: list[Host]) -> None:
        self._until = time.monotonic() + _LONGEST
        self._drop_broken_keys()
        self.ended |= {host.address: self._earlier(host) for host in hosts}
        await asyncio.gather(self._over_snmp(hosts), self._over_ssh(hosts))
        if self._cut:
            self.problems.append(
                "There was not enough time to try every stored login. The rest follows at the next "
                "search."
            )

    # -- what is known --

    def _drop_broken_keys(self) -> None:
        for login in [one for one in self.logins if one.kind == "ssh_key"]:
            try:
                ssh.connect({"host": "", "port": _SSH}, login.given)
            except CollectorError as exc:
                self.logins.remove(login)
                self.problems.append(f"{login.name}: {exc}")

    def _earlier(self, host: Host) -> dict[str, Any]:
        """How it ended with this device before. Another one can have its address now."""
        found: dict[str, Any] = {"card": host.card, "refused": {}, "accepted": []}
        told = list(self._by_card.get(host.card, ()))
        here = self.ended.get(host.address)
        if here and not (host.card and here["card"]):
            told.append(here)
        for one in told:
            found["card"] = found["card"] or one["card"]
            found["refused"] |= one["refused"]
            found["accepted"] = sorted({*found["accepted"], *one["accepted"]})
        return found

    def _in_use(self, host: Host) -> set[str]:
        keys = filter(None, (host.address, host.card, host.name.lower()))
        return set().union(*(self._read.get(key, ()) for key in keys))

    def _left(self, host: Host, *kinds: str) -> list[Login]:
        refused = self.ended[host.address]["refused"]
        return [one for one in self.logins if one.kind in kinds and one.id not in refused]

    def _late(self) -> bool:
        self._cut |= time.monotonic() > self._until
        return self._cut

    # -- how one went --

    def _took(self, host: Host, login: Login, way: str, name: str) -> bool:
        host.accepts[way] = login.id
        host.ways.add(way)
        host.name = host.name or name
        ended = self.ended[host.address]
        ended["accepted"] = sorted({*ended["accepted"], login.id})
        return True

    def _said_no(self, host: Host, login: Login) -> bool:
        ended = self.ended[host.address]
        ended["accepted"] = [one for one in ended["accepted"] if one != login.id]
        ended["refused"][login.id] = self.at
        return False

    def _said_nothing(self, host: Host, login: Login) -> bool:
        """One that it accepted before gets another chance: it may only be busy."""
        ended = self.ended[host.address]
        if login.id not in ended["accepted"]:
            return self._said_no(host, login)
        ended["accepted"].remove(login.id)
        return False

    # -- SNMP --

    async def _over_snmp(self, hosts: list[Host]) -> None:
        hosts = [
            host
            for host in hosts
            if "snmp" not in self._in_use(host) and self._left(host, "snmp_v3", "snmp_v2c")
        ]
        asked = [host.address for host in hosts if self._left(host, "snmp_v3")]
        knows = await announced.ask(asked, everyone=False, only=("snmp",)) if asked else {}
        slots = asyncio.Semaphore(_AT_ONCE)

        async def one(host: Host) -> None:
            async with slots:
                for login in self._left(host, "snmp_v3", "snmp_v2c"):
                    if login.kind == "snmp_v3" and host.address not in knows:
                        continue
                    if self._late() or await self._try_snmp(host, login):
                        return

        await asyncio.gather(*(one(host) for host in hosts))

    async def _try_snmp(self, host: Host, login: Login) -> bool:
        how = (host.address, _SNMP, login.kind, login.given)
        try:
            async with Session(*how, timeout=2, retries=1) as session:
                told = await session.get(*_ABOUT)
        except (Refused, Unanswered):
            return self._said_no(host, login)
        except CollectorError:
            return self._said_nothing(host, login)
        except Exception:
            log.exception("trying a login over SNMP failed")
            return self._said_no(host, login)
        if not any(told):
            return self._said_no(host, login)
        return self._took(host, login, "snmp", snmp._meant(told[0]))

    # -- SSH --

    async def _over_ssh(self, hosts: list[Host]) -> None:
        own = {"ssh", "cli"}
        hosts = [
            host
            for host in hosts
            if host.ways & own and not self._in_use(host) & own and self._left(host, "ssh_key")
        ]
        slots = asyncio.Semaphore(_AT_ONCE)
        devices: dict[str, list[Host]] = {}

        async def look(host: Host) -> None:
            async with slots:
                try:
                    host.host_key = (await ssh.host_key(host.address, _SSH)).line
                except CollectorError:
                    return  # nothing was sent to it
            devices.setdefault(host.host_key, []).append(host)

        async def one(group: list[Host]) -> None:
            async with slots:
                await self._one_device(group)

        await asyncio.gather(*(look(host) for host in hosts))
        await asyncio.gather(*(one(group) for group in devices.values()))

    async def _one_device(self, group: list[Host]) -> None:
        """These addresses show the same host key. Copies of a virtual machine can do so too, so
        what is accepted at one address still has to be accepted at each."""

        def order(host: Host) -> tuple[int, int]:
            ended = self.ended[host.address]
            known = len(ended["refused"]) + len(ended["accepted"])
            return -known, int(ipaddress.ip_address(host.address))

        first, *others = sorted(group, key=order)
        await self._try_keys(first)
        for other in others:
            ended = self.ended[other.address]
            for login_id, at in self.ended[first.address]["refused"].items():
                if login_id not in ended["accepted"]:
                    ended["refused"].setdefault(login_id, at)
            await self._try_keys(other)

    async def _try_keys(self, host: Host) -> None:
        for number, login in enumerate(self._left(host, "ssh_key")):
            if number:
                await asyncio.sleep(_PAUSE)
            if self._late() or await self._try_key(host, login):
                return

    async def _try_key(self, host: Host, login: Login) -> bool:
        # A network device is not asked for anything: it has commands of its own.
        module = ssh if "ssh" in host.ways else cli
        settings = {"host": host.address, "port": _SSH, "host_key": host.host_key}
        try:
            async with asyncio.timeout(_ONE):
                system, name = await module.Client(settings, login.given).greet()
        except NotTrusted:
            return False  # another device answered, and got nothing
        except Refused:
            return self._said_no(host, login)
        except (CollectorError, TimeoutError):
            return self._said_nothing(host, login)
        except Exception:
            log.exception("trying a login over SSH failed")
            return self._said_no(host, login)
        if system in ssh.SYSTEMS:
            return self._took(host, login, "ssh", name)
        if "cli" in host.ways:
            return self._took(host, login, "cli", "")
        return self._said_no(host, login)  # it lets in, but nothing here can read it
