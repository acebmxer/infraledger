"""Windows' own management service (WinRM), of which only its questions are used.

A question is a query about one kind of thing, such as disks. For those, no command, script or
method is run on the computer. Only ``run`` starts a program there, for windows_docker.py, which
is a way of its own that needs an administrator. The sign-in is Kerberos where that works, and
NTLM where it does not, unless only Kerberos may be used. What is said after it is encrypted with
it. On the port for HTTPS, TLS is around that as well.
"""

from __future__ import annotations

import base64
import re
import time
import uuid
from collections.abc import Iterable, Mapping
from typing import Any
from xml.etree import ElementTree
from xml.etree.ElementTree import Element
from xml.sax.saxutils import escape

import httpx
import spnego
from spnego.channel_bindings import GssChannelBindings
from spnego.exceptions import SpnegoError

from app.collectors import kerberos, recorder, tls
from app.collectors.base import CollectorError, Refused
from app.collectors.web import Unavailable, not_trusted

PLAIN = 5985  # the port without TLS around it
CIMV2 = "root/cimv2"
_LONGEST = 300  # seconds, for everything
_LARGEST = 64 * 1024 * 1024
_MOST_ROWS = 20_000
_SOAP = "application/soap+xml;charset=UTF-8"
_SEALED = "application/HTTP-SPNEGO-session-encrypted"
_ENUMERATION = "http://schemas.xmlsoap.org/ws/2004/09/enumeration"
_WMI = "http://schemas.microsoft.com/wbem/wsman/1/wmi"
_SHELL = "http://schemas.microsoft.com/wbem/wsman/1/windows/shell"
_TRANSFER = "http://schemas.xmlsoap.org/ws/2004/09/transfer"
# What it answers when a program has said nothing for a while.
_STILL_BUSY = "2150858793"
_NIL = "{http://www.w3.org/2001/XMLSchema-instance}nil"
_TYPE = "{http://www.w3.org/2001/XMLSchema-instance}type"
# The start and the end of a message that is encrypted.
_PART = re.compile(
    rb"--Encrypted Boundary\r\n\s*Content-Type: *application/HTTP-(?:SPNEGO|Kerberos)"
    rb"-session-encrypted\r\n"
    rb"\s*OriginalContent: *type=[^\r\n]*?;Length=(\d+)\r\n"
    rb"--Encrypted Boundary\r\n\s*Content-Type: *application/octet-stream\r\n",
    re.IGNORECASE,
)

_WANTED = (
    spnego.ContextReq.confidentiality
    | spnego.ContextReq.integrity
    | spnego.ContextReq.sequence_detect
    | spnego.ContextReq.replay_detect
)

Row = dict[str, str | list[str]]


class NotAllowed(Unavailable):
    """This user may not ask it."""


class _Busy(Unavailable):
    """There is nothing to tell yet."""


def _local(name: str) -> str:
    return name.rpartition("}")[2]


class Session:
    def __init__(
        self,
        host: str,
        port: int,
        username: str,
        password: str,
        certificate: str | None,
        only_kerberos: bool = False,
    ) -> None:
        self.where = host if port == PLAIN else f"{host} port {port}"
        self._tls = port != PLAIN
        self._host, self._port, self._certificate = host, port, certificate
        self._login = (username, password)
        self._until = time.monotonic() + _LONGEST
        inside = f"[{host}]" if ":" in host else host
        self._url = f"{'https' if self._tls else 'http'}://{inside}:{port}/wsman"
        # The sign-in belongs to the connection, so there is only one.
        self._http = httpx.Client(
            verify=tls.context(certificate) if self._tls else False,
            timeout=httpx.Timeout(70, connect=10),
            limits=httpx.Limits(max_connections=1, keepalive_expiry=120),
            follow_redirects=False,
            trust_env=False,
        )
        # The certificate of the computer.
        self._shown: bytes | None = None
        self._context: Any = None
        self._sealed = _SEALED
        self._only_kerberos = only_kerberos
        # Why it signed in without it.
        self.no_kerberos = ""

    def __enter__(self) -> Session:
        try:
            self._sign_in()
        except BaseException:
            self._http.close()
            raise
        return self

    def __exit__(self, *_: object) -> None:
        self._http.close()

    # -- messages --

    def _post(self, headers: Mapping[str, str], body: bytes) -> httpx.Response:
        if time.monotonic() > self._until:
            raise CollectorError(f"{self.where} takes too long to answer over WinRM.")
        try:
            with self._http.stream("POST", self._url, headers=dict(headers), content=body) as got:
                # Now, because Windows closes the first connection with its answer.
                stream = got.extensions.get("network_stream")
                inside = stream.get_extra_info("ssl_object") if self._tls and stream else None
                self._shown = inside.getpeercert(True) if inside else None
                found = bytearray()
                for piece in got.iter_bytes():
                    found += piece
                    if len(found) > _LARGEST:
                        raise Unavailable("the answer is too large")
                return httpx.Response(
                    got.status_code, headers=self._kept(got), content=bytes(found)
                )
        except httpx.HTTPError as exc:
            if problem := not_trusted(self.where, exc):
                raise problem from exc
            if isinstance(exc, httpx.TimeoutException):
                raise CollectorError(f"{self.where} did not answer in time over WinRM.") from exc
            raise CollectorError(
                f"{self.where} cannot be reached over WinRM: {exc}. Check that WinRM is turned on "
                "there and that its firewall lets it in."
            ) from exc

    @staticmethod
    def _kept(got: httpx.Response) -> dict[str, str]:
        wanted = ("www-authenticate", "content-type")
        return {key: ", ".join(got.headers.get_list(key)) for key in wanted if key in got.headers}

    # -- the sign-in --

    def _bindings(self) -> GssChannelBindings | None:
        """Ties the sign-in to the certificate, which Windows can insist on."""
        return kerberos.bindings(self._shown) if self._shown else None

    def _sign_in(self) -> None:
        # Asked without a sign-in first: it shows how to, and its certificate.
        first = self._post({"Content-Type": _SOAP}, b"")
        offered = first.headers.get("www-authenticate", "").lower()
        if first.status_code != 401 or not re.search(r"negotiate|kerberos|ntlm", offered):
            raise CollectorError(
                f"{self.where} does not offer the sign-in that is needed over WinRM (Negotiate)."
            )
        bindings = self._bindings()
        try:
            self._sign_in_with_kerberos(offered, bindings)
        except kerberos.Denied as exc:
            raise Refused(f"{self.where} does not accept the login over WinRM: {exc}.") from exc
        except kerberos.NotPossible as exc:
            self.no_kerberos = str(exc)
            if self._only_kerberos:
                raise CollectorError(kerberos.only(self.where, self.no_kerberos)) from exc
            try:
                self._sign_in_with_ntlm(offered, bindings)
            except CollectorError as failed:
                words = kerberos.tried_before(str(failed), self.no_kerberos)
                raise type(failed)(words) from failed

    @property
    def signed_in(self) -> str:
        """How, for the connection test."""
        return kerberos.instead("NTLM", self.no_kerberos) if self.no_kerberos else "Kerberos"

    def _sign_in_with_kerberos(self, offered: str, bindings: GssChannelBindings | None) -> None:
        scheme = next((one for one in ("Negotiate", "Kerberos") if one.lower() in offered), "")
        if not scheme:
            raise kerberos.NotPossible("the computer offers only NTLM")
        username, password = self._login
        domains = kerberos.domains_of(username, self._host)
        with kerberos.Ticket(username, password, domains) as ticket:
            try:
                context = spnego.client(
                    ticket.credential,
                    hostname=self._host,
                    service="http",
                    protocol=scheme.lower(),
                    context_req=_WANTED | spnego.ContextReq.mutual_auth,
                    channel_bindings=bindings,
                )
                answer = self._in_steps(context, scheme)
            except (SpnegoError, ValueError) as exc:
                raise kerberos.NotPossible(kerberos.why(exc, self._host)) from exc
        if answer.status_code == 401:
            raise kerberos.NotPossible(
                f"{self._host} did not accept it. The user may not be allowed to use WinRM"
            )
        self._encrypt(context, scheme)

    def _sign_in_with_ntlm(self, offered: str, bindings: GssChannelBindings | None) -> None:
        scheme = "Negotiate" if "negotiate" in offered else "NTLM"
        try:
            context = spnego.client(
                *self._login,
                hostname=self._host,
                service="http",
                protocol="ntlm",
                context_req=_WANTED,
                channel_bindings=bindings,
            )
            answer = self._in_steps(context, scheme)
        except (SpnegoError, ValueError) as exc:
            raise CollectorError(
                f"The sign-in at {self.where} failed: its answer was not one of Windows."
            ) from exc
        if answer.status_code == 401:
            raise Refused(
                f"{self.where} does not accept the login over WinRM. It may be wrong or locked, "
                "the user may not be allowed to use WinRM, or NTLM may be turned off there."
            )
        self._encrypt(context, scheme)

    def _in_steps(self, context: spnego.ContextProxy, scheme: str) -> httpx.Response:
        token = context.step()
        for _ in range(4):
            header = {"Authorization": f"{scheme} {base64.b64encode(token or b'').decode()}"}
            answer = self._post(header | {"Content-Type": _SOAP}, b"")
            told = re.search(
                rf"{scheme} ([A-Za-z0-9+/=]+)", answer.headers.get("www-authenticate", "")
            )
            if told is None or context.complete:
                break
            # With Kerberos, this is where the computer proves who it is.
            token = context.step(base64.b64decode(told[1]))
            if answer.status_code != 401:
                break
        return answer

    def _encrypt(self, context: spnego.ContextProxy, scheme: str) -> None:
        if not context.complete or not context.context_attr & spnego.ContextReq.confidentiality:
            raise CollectorError(f"{self.where} does not encrypt this, so it is not used.")
        self._context = context
        if scheme == "Kerberos":
            self._sealed = _SEALED.replace("SPNEGO", "Kerberos")

    # -- questions --

    def _ask(self, message: str) -> Element:
        raw = message.encode()
        sealed = self._context.wrap_winrm(raw)
        length = len(raw) + sealed.padding_length
        body = (
            f"--Encrypted Boundary\r\n\tContent-Type: {self._sealed}\r\n"
            f"\tOriginalContent: type={_SOAP};Length={length}\r\n"
            "--Encrypted Boundary\r\n\tContent-Type: application/octet-stream\r\n"
        ).encode()
        body += len(sealed.header).to_bytes(4, "little") + sealed.header + sealed.data
        body += b"--Encrypted Boundary--\r\n"
        kind = f'multipart/encrypted;protocol="{self._sealed}";boundary="Encrypted Boundary"'
        answer = self._post({"Content-Type": kind}, body)
        if answer.status_code == 401:
            # Also how it says that this user has no rights for WinRM at all.
            raise NotAllowed("the user may not use WinRM")
        start = _PART.match(answer.content)
        if not start:
            raise Unavailable(f"it answered with error {answer.status_code}")
        packed = answer.content[start.end() :].removesuffix(b"\r\n")
        packed = packed.removesuffix(b"--Encrypted Boundary--")
        size = int.from_bytes(packed[:4], "little")
        try:
            text = self._context.unwrap_winrm(packed[4 : 4 + size], packed[4 + size :])
        except (SpnegoError, ValueError) as exc:
            raise CollectorError(f"{self.where} gave an answer that was changed.") from exc
        if b"<!DOCTYPE" in text:
            raise Unavailable("the answer is not what WinRM gives")
        try:
            found = ElementTree.fromstring(text)
        except ElementTree.ParseError as exc:
            raise Unavailable("the answer is not what WinRM gives") from exc
        fault = next((one for one in found.iter() if _local(one.tag) == "Fault"), None)
        if fault is not None:
            _explain(fault)
        return found

    def query(self, words: str, place: str = CIMV2, private: bool = False) -> list[Any]:
        """The rows of a query, each with its values by name (Row).

        ``private``: nothing of the answer may be in a sample. What is made of several values
        is then a dictionary of its own, so that what may not be kept can be left out."""
        kind = f"{_WMI}/{place}/*"
        body = (
            "<n:Enumerate><w:OptimizeEnumeration/><w:MaxElements>200</w:MaxElements>"
            '<w:Filter Dialect="http://schemas.microsoft.com/wbem/wsman/1/WQL">'
            f"{escape(words)}</w:Filter>"
            "</n:Enumerate>"
        )
        rows: list[Any] = []
        answer = self._ask(self._envelope("Enumerate", kind, body))
        while True:
            context, done = "", False
            for one in answer.iter():
                name = _local(one.tag)
                if name == "Items":
                    rows += map(_nested if private else _row, one)
                elif name == "EnumerationContext":
                    context = (one.text or "").strip()
                elif name == "EndOfSequence":
                    done = True
            if done or not context:
                recorder.note(words, [] if private else rows)
                return rows
            if len(rows) > _MOST_ROWS:
                raise Unavailable("there are too many")
            body = (
                f"<n:Pull><n:EnumerationContext>{escape(context)}</n:EnumerationContext>"
                "<n:MaxElements>200</n:MaxElements></n:Pull>"
            )
            answer = self._ask(self._envelope("Pull", kind, body))

    # -- a program --

    def run(self, line: str) -> tuple[str, int]:
        """What a program prints and how it ends. Windows closes what is left of it when the
        connection ends, should this not get to it."""
        opened = self._ask(
            self._envelope(
                f"{_TRANSFER}/Create",
                f"{_SHELL}/cmd",
                f'<r:Shell xmlns:r="{_SHELL}"><r:InputStreams>stdin</r:InputStreams>'
                "<r:OutputStreams>stdout stderr</r:OutputStreams></r:Shell>",
                options={"WINRS_NOPROFILE": "TRUE", "WINRS_CODEPAGE": "65001"},
            )
        )
        shell = _first(opened, "ShellId") or next(
            (
                (one.text or "").strip()
                for one in opened.iter()
                if _local(one.tag) == "Selector" and one.get("Name") == "ShellId"
            ),
            "",
        )
        if not shell:
            raise Unavailable("Windows did not open a shell")
        try:
            return self._run_in(shell, line)
        finally:
            try:
                self._ask(self._envelope(f"{_TRANSFER}/Delete", f"{_SHELL}/cmd", "", shell=shell))
            except Unavailable:
                pass

    def _run_in(self, shell: str, line: str) -> tuple[str, int]:
        def ask(action: str, body: str, options: Mapping[str, str] | None = None) -> Element:
            words = self._envelope(
                f"{_SHELL}/{action}", f"{_SHELL}/cmd", body, shell=shell, options=options
            )
            return self._ask(words)

        body = (
            f'<r:CommandLine xmlns:r="{_SHELL}"><r:Command>{escape(line)}</r:Command>'
            "</r:CommandLine>"
        )
        command = _first(ask("Command", body, {"WINRS_SKIP_CMD_SHELL": "FALSE"}), "CommandId")
        if not command:
            raise Unavailable("Windows did not start the program")
        chosen = f'CommandId="{escape(command)}"'
        printed, status = bytearray(), None
        while status is None:
            try:
                answer = ask(
                    "Receive",
                    f'<r:Receive xmlns:r="{_SHELL}"><r:DesiredStream {chosen}>stdout stderr'
                    "</r:DesiredStream></r:Receive>",
                )
            except _Busy:
                continue  # _post() ends this when it takes too long
            for one in answer.iter():
                name = _local(one.tag)
                if name == "Stream" and one.get("Name") == "stdout" and one.text:
                    printed += base64.b64decode(one.text)
                elif name == "CommandState" and one.get("State", "").endswith("/Done"):
                    code = _first(one, "ExitCode")
                    status = int(code) if code.lstrip("-").isdigit() else 1
            if len(printed) > _LARGEST:
                raise Unavailable("the answer is too large")
        recorder.note(line, "")
        return printed.decode("utf-8", "replace"), status

    def _envelope(
        self,
        action: str,
        kind: str,
        body: str,
        *,
        shell: str = "",
        options: Mapping[str, str] | None = None,
    ) -> str:
        action = action if ":" in action else f"{_ENUMERATION}/{action}"
        more = ""
        if shell:
            more += (
                f'<w:SelectorSet><w:Selector Name="ShellId">{escape(shell)}</w:Selector>'
                "</w:SelectorSet>"
            )
        if options:
            rows = "".join(
                f'<w:Option Name="{name}">{value}</w:Option>' for name, value in options.items()
            )
            more += f"<w:OptionSet>{rows}</w:OptionSet>"
        return (
            '<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" '
            'xmlns:a="http://schemas.xmlsoap.org/ws/2004/08/addressing" '
            f'xmlns:n="{_ENUMERATION}" '
            'xmlns:w="http://schemas.dmtf.org/wbem/wsman/1/wsman.xsd"><s:Header>'
            f"<a:To>{escape(self._url)}</a:To>"
            f'<w:ResourceURI s:mustUnderstand="true">{escape(kind)}</w:ResourceURI>'
            '<a:ReplyTo><a:Address s:mustUnderstand="true">'
            "http://schemas.xmlsoap.org/ws/2004/08/addressing/role/anonymous</a:Address></a:ReplyTo>"
            f'<a:Action s:mustUnderstand="true">{action}</a:Action>'
            '<w:MaxEnvelopeSize s:mustUnderstand="true">512000</w:MaxEnvelopeSize>'
            f"<a:MessageID>uuid:{uuid.uuid4()}</a:MessageID>"
            f"<w:OperationTimeout>PT60S</w:OperationTimeout>{more}"
            f"</s:Header><s:Body>{body}</s:Body></s:Envelope>"
        )


def _first(answer: Element, name: str) -> str:
    """The text of the first element of this name."""
    found = next((one for one in answer.iter() if _local(one.tag) == name), None)
    return (found.text or "").strip() if found is not None else ""


def _row(item: Element) -> Row:
    found: Row = {}
    for one in item:
        if one.get(_NIL) == "true":
            continue
        # A date is one level deeper.
        value = "".join(one.itertext()).strip()
        name = _local(one.tag)
        if name in found:
            before = found[name]
            found[name] = [*(before if isinstance(before, list) else [before]), value]
        else:
            found[name] = value
    return found


def _nested(item: Element) -> Any:
    """Text, or for what has values of its own a dictionary, with what kind of thing it is
    under "type"."""
    if not len(item):
        return (item.text or "").strip()
    kind = item.get(_TYPE, "").rpartition(":")[2].removesuffix("_Type")
    found: dict[str, Any] = {"type": kind} if kind else {}
    for one in item:
        if one.get(_NIL) == "true":
            continue
        # What a reference leads to is told by names of its own.
        name, value = one.get("Name") or _local(one.tag), _nested(one)
        if name in found:
            before = found[name]
            found[name] = [*(before if isinstance(before, list) else [before]), value]
        else:
            found[name] = value
    return found


def _explain(fault: Element) -> None:
    codes = {one.get("Code") for one in fault.iter() if one.get("Code")}
    codes |= {(one.text or "").strip() for one in fault.iter() if _local(one.tag) == "error_Code"}
    words = " ".join(" ".join(fault.itertext()).split())
    # Access denied: of Windows, of a remote call, and of what is asked.
    if codes & {"5", "2147942405", "2147749891", "2150859012"} or "AccessDenied" in words:
        raise NotAllowed("the user may not read it")
    if _STILL_BUSY in codes:
        raise _Busy("it is still busy")
    raise Unavailable(
        f"Windows answered with error {next(iter(sorted(codes)), 'without a number')}"
    )


def values(value: str | list[str] | None) -> Iterable[str]:
    """What can be one or more, as a list."""
    return [value] if isinstance(value, str) else value or []
