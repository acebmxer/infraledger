"""Windows' own management service (WinRM), of which only its questions are used.

A question is a query about one kind of thing, such as disks. No command, script or method is
ever run on the computer. The sign-in is NTLM, and what is said after it is encrypted with it.
On the port for HTTPS, TLS is around that as well.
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
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from spnego.channel_bindings import GssChannelBindings
from spnego.exceptions import SpnegoError

from app.collectors import recorder, tls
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
_NIL = "{http://www.w3.org/2001/XMLSchema-instance}nil"
_TYPE = "{http://www.w3.org/2001/XMLSchema-instance}type"
# The start and the end of a message that is encrypted.
_PART = re.compile(
    rb"--Encrypted Boundary\r\n\s*Content-Type: *" + _SEALED.encode() + rb"\r\n"
    rb"\s*OriginalContent: *type=[^\r\n]*?;Length=(\d+)\r\n"
    rb"--Encrypted Boundary\r\n\s*Content-Type: *application/octet-stream\r\n",
    re.IGNORECASE,
)

Row = dict[str, str | list[str]]


class NotAllowed(Unavailable):
    """This user may not ask it."""


def _local(name: str) -> str:
    return name.rpartition("}")[2]


class Session:
    def __init__(self, host: str, port: int, username: str, password: str, certificate: str | None):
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
        self._context: Any = None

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
                found = bytearray()
                for piece in got.iter_bytes():
                    found += piece
                    if len(found) > _LARGEST:
                        raise Unavailable("the answer is too large")
                self._stream = got.extensions.get("network_stream")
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
        shown = self._stream.get_extra_info("ssl_object") if self._tls and self._stream else None
        if shown is None:
            return None
        certificate = x509.load_der_x509_certificate(shown.getpeercert(True))
        kind = certificate.signature_hash_algorithm
        weak = kind is None or isinstance(kind, hashes.MD5 | hashes.SHA1)
        mark = certificate.fingerprint(hashes.SHA256() if weak else kind)
        return GssChannelBindings(application_data=b"tls-server-end-point:" + mark)

    def _sign_in(self) -> None:
        # Asked without a sign-in first: it shows how to, and its certificate.
        first = self._post({"Content-Type": _SOAP}, b"")
        offered = first.headers.get("www-authenticate", "")
        if first.status_code != 401 or not re.search(r"negotiate|ntlm", offered, re.IGNORECASE):
            raise CollectorError(
                f"{self.where} does not offer the sign-in that is needed over WinRM (Negotiate)."
            )
        scheme = "Negotiate" if "negotiate" in offered.lower() else "NTLM"
        wanted = (
            spnego.ContextReq.confidentiality
            | spnego.ContextReq.integrity
            | spnego.ContextReq.sequence_detect
            | spnego.ContextReq.replay_detect
        )
        try:
            context = spnego.client(
                *self._login,
                hostname=self._host,
                service="http",
                protocol="ntlm",
                context_req=wanted,
                channel_bindings=self._bindings(),
            )
            token = context.step()
            for _ in range(3):
                header = {"Authorization": f"{scheme} {base64.b64encode(token or b'').decode()}"}
                answer = self._post(header | {"Content-Type": _SOAP}, b"")
                told = re.search(
                    rf"{scheme} ([A-Za-z0-9+/=]+)", answer.headers.get("www-authenticate", "")
                )
                if answer.status_code != 401 or told is None or context.complete:
                    break
                token = context.step(base64.b64decode(told[1]))
        except (SpnegoError, ValueError) as exc:
            raise CollectorError(
                f"The sign-in at {self.where} failed: its answer was not one of Windows."
            ) from exc
        if answer.status_code == 401:
            raise Refused(
                f"{self.where} does not accept the login over WinRM. It may be wrong or locked, "
                "the user may not be allowed to use WinRM, or NTLM may be turned off there."
            )
        if not context.complete or not context.context_attr & spnego.ContextReq.confidentiality:
            raise CollectorError(f"{self.where} does not encrypt this, so it is not used.")
        self._context = context

    # -- questions --

    def _ask(self, message: str) -> Element:
        raw = message.encode()
        sealed = self._context.wrap_winrm(raw)
        length = len(raw) + sealed.padding_length
        body = (
            f"--Encrypted Boundary\r\n\tContent-Type: {_SEALED}\r\n"
            f"\tOriginalContent: type={_SOAP};Length={length}\r\n"
            "--Encrypted Boundary\r\n\tContent-Type: application/octet-stream\r\n"
        ).encode()
        body += len(sealed.header).to_bytes(4, "little") + sealed.header + sealed.data
        body += b"--Encrypted Boundary--\r\n"
        kind = f'multipart/encrypted;protocol="{_SEALED}";boundary="Encrypted Boundary"'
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

    def _envelope(self, action: str, kind: str, body: str) -> str:
        return (
            '<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" '
            'xmlns:a="http://schemas.xmlsoap.org/ws/2004/08/addressing" '
            f'xmlns:n="{_ENUMERATION}" '
            'xmlns:w="http://schemas.dmtf.org/wbem/wsman/1/wsman.xsd"><s:Header>'
            f"<a:To>{escape(self._url)}</a:To>"
            f'<w:ResourceURI s:mustUnderstand="true">{escape(kind)}</w:ResourceURI>'
            '<a:ReplyTo><a:Address s:mustUnderstand="true">'
            "http://schemas.xmlsoap.org/ws/2004/08/addressing/role/anonymous</a:Address></a:ReplyTo>"
            f'<a:Action s:mustUnderstand="true">{_ENUMERATION}/{action}</a:Action>'
            '<w:MaxEnvelopeSize s:mustUnderstand="true">512000</w:MaxEnvelopeSize>'
            f"<a:MessageID>uuid:{uuid.uuid4()}</a:MessageID>"
            "<w:OperationTimeout>PT60S</w:OperationTimeout>"
            f"</s:Header><s:Body>{body}</s:Body></s:Envelope>"
        )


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
    raise Unavailable(
        f"Windows answered with error {next(iter(sorted(codes)), 'without a number')}"
    )


def values(value: str | list[str] | None) -> Iterable[str]:
    """What can be one or more, as a list."""
    return [value] if isinstance(value, str) else value or []
