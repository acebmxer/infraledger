"""A connection to a domain controller that can only search, always encrypted.

Two ways to connect:

- signed: the usual port 389, encrypted by the sign-in itself. Works on every domain
  controller, also one that insists on signing, and needs no certificate.
- ldaps: TLS first, then the sign-in inside it. Needs a certificate on the domain
  controller, which is checked or trusted by an admin (app/collectors/tls.py).

Either way the sign-in is Kerberos (app/collectors/kerberos.py) where that works. If not, it is
NTLM on the first, and the name and password on the second, unless only Kerberos may be used.

The library only packs and unpacks the messages; the only ones sent are the sign-in and
searches.
"""

from __future__ import annotations

import datetime as dt
import re
import socket
import ssl
import struct
import uuid
from collections.abc import Iterable
from dataclasses import dataclass

import sansldap
import spnego
from sansldap import LDAPResultCode, SearchScope
from spnego.exceptions import SpnegoError

from app.collectors import kerberos, tls
from app.collectors.base import CollectorError

PORTS = {"signed": 389, "ldaps": 636}
_CONNECT = 15
_ANSWER = 120
_PAGE = 500
_LARGEST = 64 * 1024 * 1024
_MOST_ENTRIES = 500_000
# Asks for the list of permissions alone: the rest of a security descriptor is for admins.
_PERMISSIONS_ONLY = sansldap.LDAPControl("1.2.840.113556.1.4.801", True, b"\x30\x03\x02\x01\x04")
# What Active Directory adds to "invalid credentials".
_WHY = {
    "525": "there is no such user",
    "52e": "the username or password is wrong",
    "52f": "the account is not allowed to, as in the group Protected Users",
    "530": "the account may not sign in at this time",
    "531": "the account may not sign in from this computer",
    "532": "the password has expired",
    "533": "the account is disabled",
    "701": "the account has expired",
    "773": "the password must be changed first",
    "775": "the account is locked out",
}
# The code in front of its message when the way of signing in is not offered.
_NO_NTLM = "80090302"
# What a server tells about itself before a sign-in.
_WHO = ("dnsHostName", "defaultNamingContext")
_SEALED = (
    spnego.ContextReq.confidentiality
    | spnego.ContextReq.integrity
    | spnego.ContextReq.sequence_detect
    | spnego.ContextReq.replay_detect
    | spnego.ContextReq.mutual_auth
)
_INSIDE_TLS = spnego.ContextReq.mutual_auth | spnego.ContextReq.no_integrity


class Refused(CollectorError):
    """One search was refused; others may still work."""


class Missing(Refused):
    """There is nothing at that place in the directory, or it may not be seen."""


# ---- one entry ----

_NEVER = 0x7FFFFFFFFFFFFFFF
_EPOCH = dt.datetime(1601, 1, 1, tzinfo=dt.UTC)


def filetime(value: int | None) -> dt.datetime | None:
    """Windows time, in steps of 100 nanoseconds. None for "never"."""
    if not value or value < 0 or value >= _NEVER:
        return None
    try:
        return _EPOCH + dt.timedelta(microseconds=value // 10)
    except OverflowError:
        return None


def sid_text(raw: bytes) -> str:
    """The bytes of a security ID as S-1-5-..., or empty."""
    if len(raw) < 8 or len(raw) < 8 + 4 * raw[1]:
        return ""
    parts = struct.unpack_from(f"<{raw[1]}I", raw, 8)
    return "-".join(map(str, ("S", raw[0], int.from_bytes(raw[2:8], "big"), *parts)))


@dataclass(frozen=True)
class Entry:
    """One object, with its attributes by name in lower case."""

    dn: str
    values: dict[str, list[bytes]]

    def raw(self, name: str) -> bytes:
        found = self.values.get(name.lower())
        return found[0] if found else b""

    def all(self, name: str) -> list[str]:
        return [value.decode("utf-8", "replace") for value in self.values.get(name.lower(), ())]

    def text(self, name: str) -> str:
        return self.raw(name).decode("utf-8", "replace").strip()

    def number(self, name: str) -> int | None:
        try:
            return int(self.raw(name))
        except ValueError:
            return None

    def guid(self, name: str = "objectGUID") -> str:
        raw = self.raw(name)
        return str(uuid.UUID(bytes_le=raw)) if len(raw) == 16 else ""

    def sid(self, name: str = "objectSid") -> str:
        return sid_text(self.raw(name))

    def day(self, name: str = "whenCreated") -> dt.date | None:
        """The date of a time written as 20261223120000.0Z."""
        try:
            return dt.datetime.strptime(self.text(name)[:8], "%Y%m%d").date()
        except ValueError:
            return None


# ---- names of places ----


def split_dn(dn: str) -> list[tuple[str, str]]:
    """CN=Smith\\, Jo,OU=Staff,DC=example as [("CN", "Smith, Jo"), ...]."""
    found = []
    for piece in re.findall(r"(?:[^,\\]|\\.)+", dn, re.DOTALL):
        kind, _, name = piece.partition("=")
        raw = re.sub(
            rb"\\([0-9A-Fa-f]{2}|.)",
            lambda m: bytes.fromhex(m[1].decode()) if len(m[1]) == 2 else m[1],
            name.encode("utf-8", "surrogateescape"),
            flags=re.DOTALL,
        )
        found.append((kind.strip().upper(), raw.decode("utf-8", "replace")))
    return found


def parent(dn: str) -> str:
    """The place something is in."""
    first = re.match(r"(?:[^,\\]|\\.)+,", dn, re.DOTALL)
    return dn[first.end() :] if first else ""


def same(dn: str) -> str:
    """For comparing: capitals mean nothing in these names."""
    return dn.casefold()


# ---- the connection ----


class Connection:
    def __init__(
        self,
        host: str,
        port: int,
        way: str,
        username: str,
        password: str,
        certificate: str | None = None,
        only_kerberos: bool = False,
    ) -> None:
        self.host, self.port, self.way = host, port, way
        self.where = host if port == PORTS[way] else f"{host} port {port}"
        # With Kerberos: what also opens the file share, and the name that the server proved to
        # have. Without: why it did not work.
        self.ticket: kerberos.Ticket | None = None
        self.name = self.no_kerberos = ""
        self._open(certificate)
        try:
            try:
                self._sign_in_with_kerberos(username, password)
            except kerberos.Denied as exc:
                raise CollectorError(f"{self.where} does not accept the login: {exc}.") from exc
            except kerberos.NotPossible as exc:
                self.no_kerberos = str(exc)
                if only_kerberos:
                    raise CollectorError(kerberos.only(self.where, self.no_kerberos)) from exc
                self._sign_in_without(username, password, certificate)
            self._socket.settimeout(_ANSWER)
        except BaseException:
            self.close()
            raise

    def _open(self, certificate: str | None) -> None:
        self._ldap = sansldap.LDAPClient()
        self._sealed: spnego.ContextProxy | None = None
        self._waiting = bytearray()
        try:
            self._socket: socket.socket = socket.create_connection((self.host, self.port), _CONNECT)
        except TimeoutError as exc:
            raise CollectorError(f"{self.where} did not answer in time over LDAP.") from exc
        except OSError as exc:
            words = exc.strerror or "the name is not known"
            raise CollectorError(f"{self.where} cannot be reached over LDAP: {words}.") from exc
        if self.way == "ldaps":
            try:
                self._secure(certificate)
            except BaseException:
                self._socket.close()
                raise

    def close(self) -> None:
        self._socket.close()
        if self.ticket:
            self.ticket.close()
            self.ticket = None

    @property
    def signed_in(self) -> str:
        """How, for the connection test."""
        if not self.no_kerberos:
            return "Kerberos"
        way = "The password, inside TLS" if self.way == "ldaps" else "NTLM"
        return kerberos.instead(way, self.no_kerberos)

    def _secure(self, certificate: str | None) -> None:
        try:
            self._socket = tls.context(certificate).wrap_socket(
                self._socket, server_hostname=self.host
            )
        except ssl.SSLCertVerificationError as exc:
            raise tls.NotTrusted(
                f"The certificate of {self.where} is not trusted: {exc.verify_message}. "
                "An admin can look at it under Test connection."
            ) from exc
        except (OSError, ValueError) as exc:
            raise CollectorError(
                f"{self.where} did not start an encrypted connection. A domain controller "
                "without a certificate cannot do LDAPS."
            ) from exc

    # -- signing in --

    def _sign_in_with_kerberos(self, username: str, password: str) -> None:
        """Asks the server for its name and its domain first, which it tells to anyone. Whoever
        poses as it cannot prove that name to the ticket."""
        try:
            told = self.search("", "(objectClass=*)", _WHO, scope=SearchScope.BASE, paged=False)
        except Refused:
            told = []
        domain = ".".join(
            name for kind, name in split_dn(told[0].text(_WHO[1]) if told else "") if kind == "DC"
        ).lower()
        name = told[0].text(_WHO[0]).lower() if told else ""
        if not domain or not name:
            raise kerberos.NotPossible(f"{self.where} does not tell its name and its domain")
        # The name that an admin entered goes before what the server says about itself.
        name = self.host if self.host.lower().endswith(f".{domain}") else name
        ticket = kerberos.Ticket(username, password, [domain], self.host)
        try:
            self._bind_with(ticket, name)
        except BaseException:
            ticket.close()
            raise
        self.ticket, self.name = ticket, name

    def _bind_with(self, ticket: kerberos.Ticket, name: str) -> None:
        sealed = self.way != "ldaps"
        inside = None
        if not sealed:
            inside = kerberos.bindings(self._socket.getpeercert(True))
        try:
            context = spnego.client(
                ticket.credential,
                hostname=name,
                service="ldap",
                # A domain controller refuses a second encryption inside TLS.
                context_req=_SEALED if sealed else _INSIDE_TLS,
                channel_bindings=inside,
            )
            answer = self._bind_in_steps(context)
        except SpnegoError as exc:
            raise kerberos.NotPossible(kerberos.why(exc, name)) from exc
        if answer.result.result_code != LDAPResultCode.SUCCESS or not context.complete:
            raise kerberos.NotPossible(f"{name} did not accept it")
        if sealed:
            self._seal(context)

    def _sign_in_without(self, username: str, password: str, certificate: str | None) -> None:
        # On a connection of its own: the other one can be halfway a sign-in.
        self._socket.close()
        self._open(certificate)
        try:
            if self.way == "ldaps":
                self._ldap.bind_simple(username, password)
                self._bound(self._bind_answer())
            else:
                self._sign_in_with_ntlm(username, password)
        except CollectorError as exc:
            raise CollectorError(kerberos.tried_before(str(exc), self.no_kerberos)) from exc

    def _sign_in_with_ntlm(self, username: str, password: str) -> None:
        try:
            context = spnego.client(
                kerberos.NtlmOnly(username, password),
                hostname=self.host,
                service="ldap",
                context_req=_SEALED,
            )
            answer = self._bind_in_steps(context)
        except SpnegoError as exc:
            raise CollectorError(
                f"The sign-in at {self.where} failed: the answer to it was not from a domain "
                "controller that knows this password."
            ) from exc
        self._bound(answer)
        self._seal(context)

    def _bind_in_steps(self, context: spnego.ContextProxy) -> sansldap.BindResponse:
        token = context.step()
        for _ in range(5):
            self._ldap.bind_sasl("GSS-SPNEGO", None, token)
            answer = self._bind_answer()
            if answer.server_sasl_creds:
                token = context.step(answer.server_sasl_creds)
            if answer.result.result_code != LDAPResultCode.SASL_BIND_IN_PROGRESS:
                break
        return answer

    def _seal(self, context: spnego.ContextProxy) -> None:
        if not context.complete or not context.context_attr & spnego.ContextReq.confidentiality:
            raise CollectorError(f"{self.where} does not encrypt this, so it is not used.")
        self._sealed = context

    def _bind_answer(self) -> sansldap.BindResponse:
        self._send()
        for message in self._receive():
            if isinstance(message, sansldap.BindResponse):
                return message
        raise CollectorError(f"{self.where} gave no answer to the sign-in.")

    def _bound(self, answer: sansldap.BindResponse) -> None:
        result = answer.result
        if result.result_code == LDAPResultCode.SUCCESS:
            return
        if result.result_code == LDAPResultCode.INVALID_CREDENTIALS:
            told = re.search(r"data ([0-9a-f]+)", result.diagnostics_message or "")
            why = _WHY.get(told[1], "") if told else ""
            if not why and _NO_NTLM in (result.diagnostics_message or ""):
                why = "NTLM is turned off there"
            raise CollectorError(
                f"{self.where} does not accept the login{': ' + why if why else ''}."
            )
        raise CollectorError(f"{self.where} refused the sign-in: {_words(result.result_code)}.")

    # -- messages --

    def _send(self) -> None:
        data = self._ldap.data_to_send()
        try:
            if self._sealed:
                data = self._sealed.wrap(data).data
                data = struct.pack(">I", len(data)) + data
            self._socket.sendall(data)
        except (OSError, SpnegoError) as exc:
            raise CollectorError(f"The connection to {self.where} was lost.") from exc

    def _more(self) -> bytes:
        try:
            data = self._socket.recv(262_144)
        except TimeoutError as exc:
            raise CollectorError(f"{self.where} stopped answering.") from exc
        except OSError as exc:
            raise CollectorError(f"The connection to {self.where} was lost.") from exc
        if not data:
            raise CollectorError(f"{self.where} closed the connection.")
        return data

    def _receive(self) -> list[sansldap.LDAPMessage]:
        """Whatever whole messages come next, at least one."""
        while True:
            if self._sealed:
                while len(self._waiting) < 4:
                    self._waiting += self._more()
                size = int.from_bytes(self._waiting[:4], "big")
                if size > _LARGEST:
                    raise CollectorError(f"{self.where} sent something that is not LDAP.")
                while len(self._waiting) < 4 + size:
                    self._waiting += self._more()
                data = bytes(self._waiting[4 : 4 + size])
                del self._waiting[: 4 + size]
            else:
                data = self._more()
            try:
                if self._sealed:
                    data = self._sealed.unwrap(data).data
                messages = self._ldap.receive(data)
            except (SpnegoError, sansldap.LDAPError, ValueError, struct.error) as exc:
                raise CollectorError(f"{self.where} sent something that is not LDAP.") from exc
            if messages:
                return messages

    # -- searching --

    def search(
        self,
        base: str,
        wanted: str,
        attributes: Iterable[str],
        *,
        scope: SearchScope = SearchScope.SUBTREE,
        permissions: bool = False,
        paged: bool = True,
    ) -> list[Entry]:
        """Everything below ``base`` that fits the filter, a page at a time. Before a sign-in,
        a domain controller answers only without pages."""
        found: list[Entry] = []
        cookie = b""
        look_for = sansldap.LDAPFilter.from_string(wanted)
        while True:
            controls: list[sansldap.LDAPControl] = []
            if paged:
                controls.append(
                    sansldap.PagedResultControl(critical=True, size=_PAGE, cookie=cookie)
                )
            if permissions:
                controls.append(_PERMISSIONS_ONLY)
            asked = self._ldap.search_request(
                base,
                scope,
                filter=look_for,
                attributes=list(attributes),
                controls=controls,
            )
            self._send()
            done = None
            while done is None:
                for message in self._receive():
                    if message.message_id != asked:
                        continue
                    if isinstance(message, sansldap.SearchResultEntry):
                        found.append(
                            Entry(
                                message.object_name,
                                {a.name.lower(): a.values for a in message.attributes if a.values},
                            )
                        )
                    elif isinstance(message, sansldap.SearchResultDone):
                        done = message
            if len(found) > _MOST_ENTRIES:
                raise CollectorError(f"{self.where} lists more than {_MOST_ENTRIES:,} objects.")
            code = done.result.result_code
            if code in (LDAPResultCode.NO_SUCH_OBJECT, LDAPResultCode.REFERRAL):
                raise Missing(f"{self.where} has nothing at {base}.")
            if code != LDAPResultCode.SUCCESS:
                raise Refused(f"{self.where} refused a search: {_words(code)}.")
            cookie = next(
                (
                    control.cookie
                    for control in done.controls
                    if isinstance(control, sansldap.PagedResultControl)
                ),
                b"",
            )
            if not cookie:
                return found

    def whole(self, entry: Entry, name: str) -> list[str]:
        """Every value of an attribute. Of a long list, the server first sends a part, and
        names it "member;range=0-1499"."""
        found: list[str] = []
        while True:
            start = f"{name.lower()};range="
            part = next((key for key in entry.values if key.startswith(start)), None)
            if part is None:
                return found + entry.all(name)
            found += entry.all(part)
            last = part.rpartition("-")[2]
            if not last.isdigit():
                return found
            rest = f"{name};range={int(last) + 1}-*"
            again = self.search(entry.dn, "(objectClass=*)", (rest,), scope=SearchScope.BASE)
            if not again:
                return found
            entry = again[0]


def _words(code: LDAPResultCode) -> str:
    return str(getattr(code, "name", code)).replace("_", " ").lower()
