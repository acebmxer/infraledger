"""Signing in with Kerberos, for domain controllers, their file share and Windows computers.

A domain controller gives a ticket for the user, and with that one for each server. The password
itself is sent to nobody, and the server has to prove who it is, which NTLM never asks for.

It takes more than NTLM does: a domain controller that can be found, the name of the server and
not only its address, and clocks that agree. ``NotPossible`` says which of these is missing, so
that NTLM can be tried instead. ``Denied`` is an answer about the login itself. NTLM would then be
only one more wrong try, and enough of those lock an account.
"""

from __future__ import annotations

import ipaddress
import os
import re
import socket
import tempfile
from collections.abc import Sequence
from typing import Any

import krb5
import spnego
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from spnego.channel_bindings import GssChannelBindings

PORT = 88
_CONNECT = 5
# The numbers of RFC 4120 (7.5.9) and of the library itself, as it gives them.
_BASE = -1765328384
_NO_USER, _NO_SERVER = _BASE + 6, _BASE + 7
_NO_COMMON_WAY = _BASE + 14
_WRONG_PASSWORD = _BASE + 24
_DENIED = {
    _WRONG_PASSWORD: "the username or password is wrong",
    _BASE + 1: "the account has expired",
    _BASE + 12: "the account may not sign in at this time, or not from this computer",
    _BASE + 18: "the account is disabled, locked out or expired",
    _BASE + 23: "the password has expired, or must be changed first",
}
_CLOCK = {_BASE + 32, _BASE + 33, _BASE + 37, _BASE + 147}
_NOT_FOUND = {_BASE + 154, _BASE + 220}
_NO_ANSWER = _BASE + 156
_NAME = re.compile(r"[A-Za-z0-9]([A-Za-z0-9._-]{0,251}[A-Za-z0-9])?")
_CONFIG = """[libdefaults]
default_realm = {realm}
dns_lookup_kdc = {look}
dns_lookup_realm = false
dns_uri_lookup = false
dns_canonicalize_hostname = false
qualify_shortname = ""
rdns = false
forwardable = false
udp_preference_limit = 1
[realms]
"""


class NotPossible(Exception):
    """Why it cannot be used here, in words that go behind a colon."""


class Denied(Exception):
    """Why the domain does not accept the login, in words that go behind a colon."""


class NtlmOnly(spnego.Password):
    """A login for NTLM. A plain one would be tried with Kerberos first, by the library itself."""

    @property
    def supported_protocols(self) -> list[str]:
        return ["ntlm"]


class Ticket:
    """What proves the user to every server of the domain, kept in memory until it is closed.

    ``domains``: where the user may be known, in the order to try. ``controller``: the domain
    controller to ask. Without one, DNS has to name it."""

    def __init__(
        self, username: str, password: str, domains: Sequence[str], controller: str = ""
    ) -> None:
        try:
            self._folder = tempfile.TemporaryDirectory(prefix="kerberos-")
        except OSError as exc:
            raise NotPossible("it needs a folder for temporary files, and there is none") from exc
        try:
            if controller:
                _answers(controller)
            self._get(username, password, domains, controller)
        except BaseException:
            self._folder.cleanup()
            raise

    def _get(self, username: str, password: str, domains: Sequence[str], controller: str) -> None:
        for number, domain in enumerate(domains, 1):
            # EXAMPLE\name: the controller itself knows whether that is its short name. Without
            # one, domains_of() has made sure of it.
            before, slash, name = username.partition("\\")
            short = before if slash and controller else ""
            name = _plain(name if slash else username)
            if short:
                name += f"@{short.upper()}"
            elif slash or "@" not in name:
                name += f"@{domain.lower()}"
            self._configure(domain, short, controller)
            self._context = krb5.init_context()
            try:
                self._cache = _first_ticket(self._context, name, password, enterprise=not short)
            except krb5.Krb5Error as exc:
                if exc.err_code in _DENIED:
                    raise Denied(_DENIED[exc.err_code]) from exc
                # Many write a name as an email address, whose end is no domain.
                if exc.err_code in _NOT_FOUND and number < len(domains):
                    continue
                if exc.err_code in _NOT_FOUND and controller:
                    raise NotPossible(f"the account is of another domain than {domain}") from exc
                tried = " or ".join(domains) if exc.err_code in _NOT_FOUND else domain
                raise NotPossible(_words(exc.err_code, tried, "")) from exc
            where = (self._cache.cache_type or b"MEMORY") + b":" + (self._cache.name or b"")
            self.credential = spnego.KerberosCCache(where.decode())
            return
        raise NotPossible("it is not known which domain the login is of")

    def _configure(self, domain: str, short: str, controller: str) -> None:
        """The library reads its settings from a file, and gets nothing but these."""
        realms = [domain.upper(), *filter(None, [short.upper()])]
        if not all(map(_NAME.fullmatch, realms)):
            raise NotPossible("the name of the domain has characters that it cannot have")
        words = _CONFIG.format(realm=realms[0], look="false" if controller else "true")
        if controller:
            host = f"[{controller}]" if ":" in controller else controller
            words += "".join(
                f"{realm} = {{\n  kdc = {host}:{PORT}\n}}\n" for realm in dict.fromkeys(realms)
            )
        path = os.path.join(self._folder.name, "krb5.conf")
        with open(path, "w", encoding="ascii") as file:
            file.write(words)
        os.environ["KRB5_CONFIG"] = path

    def close(self) -> None:
        krb5.cc_destroy(self._context, self._cache)
        self._folder.cleanup()

    def __enter__(self) -> Ticket:
        return self

    def __exit__(self, *_: object) -> None:
        self.close()


def _first_ticket(context: Any, name: str, password: str, enterprise: bool) -> Any:
    flags = krb5.PrincipalParseFlags
    who = krb5.parse_name_flags(
        context, name.encode(), flags.enterprise if enterprise else flags.none
    )
    options = krb5.get_init_creds_opt_alloc(context)
    # The domain says what the name really is.
    krb5.get_init_creds_opt_set_canonicalize(options, True)
    found = krb5.get_init_creds_password(context, who, options, password=password.encode())
    cache = krb5.cc_new_unique(context, b"MEMORY")
    krb5.cc_initialize(context, cache, found.client)
    krb5.cc_store_cred(context, cache, found)
    return cache


def _plain(name: str) -> str:
    return re.sub(r"([\\/])", r"\\\1", name)


def _answers(controller: str) -> None:
    """The library would try for 18 seconds."""
    try:
        socket.create_connection((controller, PORT), _CONNECT).close()
    except OSError as exc:
        raise NotPossible(f"{controller} does not answer on port {PORT}") from exc


def domains_of(username: str, host: str) -> list[str]:
    """Which domain a login for this computer can be of, the likeliest first."""
    if is_address(host):
        raise NotPossible(
            "the source has the IP address of the computer, and Kerberos needs its name"
        )
    computer, _, place = host.partition(".")
    before, slash, _ = username.partition("\\")
    if slash:
        if before.lower() in (".", computer.lower()):
            raise NotPossible("the login is an account of the computer itself")
        if "." in before:
            return [before]
        # The wrong domain can have someone of the same name, whose account this would lock.
        if place.partition(".")[0].lower() == before.lower():
            return [place]
        raise NotPossible(
            "the login does not say enough about its domain. Write it as name@example.com"
        )
    _, at, end = username.rpartition("@")
    if not at:
        raise NotPossible("the login names no domain, so it is an account of the computer itself")
    found = [one for one in dict.fromkeys((end.lower(), place.lower())) if "." in one]
    if not found:
        raise NotPossible(
            "the login does not say enough about its domain. Write it as name@example.com"
        )
    return found


def is_address(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
    except ValueError:
        return False
    return True


def bindings(certificate: bytes) -> GssChannelBindings:
    """Ties a sign-in to the certificate of the connection it is in, which Windows can insist
    on (RFC 5929, section 4.1)."""
    shown = x509.load_der_x509_certificate(certificate)
    kind = shown.signature_hash_algorithm
    weak = kind is None or isinstance(kind, hashes.MD5 | hashes.SHA1)
    mark = shown.fingerprint(hashes.SHA256() if weak else kind)
    return GssChannelBindings(application_data=b"tls-server-end-point:" + mark)


def why(exc: BaseException, server: str) -> str:
    """What went wrong at a server, for ``NotPossible``."""
    inner: BaseException | None = exc
    while inner is not None:
        if code := getattr(inner, "min_code", 0):
            return _words(code - 2**32 if code >= 2**31 else code, "", server)
        inner = getattr(inner, "base_error", None) or inner.__cause__
    return f"{server} did not accept it"


def _words(code: int, domain: str, server: str) -> str:
    if code in _NOT_FOUND:
        return (
            f"DNS names no domain controller for {domain}. The server that InfraLedger runs on "
            "has to use the DNS server of the domain"
            if domain
            else f"no domain controller can be found that knows {server}"
        )
    if code == _NO_ANSWER:
        return f"no domain controller of {domain or 'the domain'} answers on port {PORT}"
    if code in _CLOCK:
        return (
            "the clocks do not agree. Check the date and time of the server that InfraLedger runs "
            "on, of the domain controller and of the computer that is read"
        )
    if code == _NO_USER:
        return f"{domain} knows no such user"
    if code == _NO_SERVER:
        return f"the domain knows no computer with the name {server}"
    if code == _NO_COMMON_WAY:
        return "the account or the domain allows no encryption that is still safe"
    return f"it ended with error {code - _BASE}"


def instead(way: str, reason: str) -> str:
    """For the connection test."""
    return f"{way}, because Kerberos did not work: {reason}."


def tried_before(error: str, reason: str) -> str:
    return f"{error} Kerberos did not work either: {reason}."


def only(where: str, reason: str) -> str:
    return f"Kerberos did not work at {where}, and this source may use nothing else: {reason}."
