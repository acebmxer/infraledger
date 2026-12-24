"""Cameras and video recorders over ONVIF, which most makers follow.

Only the questions below are asked: nothing is set, moved or recorded, and no picture is
looked at. The password itself is never sent, only a value made from it. On the port for HTTPS,
TLS is around that as well.
"""

from __future__ import annotations

import base64
import datetime as dt
import hashlib
import os
import re
from collections.abc import Mapping
from typing import Any
from urllib.parse import unquote, urlsplit
from xml.etree import ElementTree
from xml.etree.ElementTree import Element
from xml.sax.saxutils import escape

import httpx

from app.collectors import equipment
from app.collectors.base import CollectorError, Listing, Refused, Table
from app.collectors.values import mac, real
from app.collectors.web import Unavailable, Web
from app.collectors.xml import every, first, local, words

SELF = "self"
# Any other port is without TLS: cameras use many.
SECURE = (443, 8443)
_DEVICE = "http://www.onvif.org/ver10/device/wsdl"
_MEDIA = "http://www.onvif.org/ver10/media/wsdl"
_PLACE = "/onvif/device_service"
_SECURITY = "http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss"
_RECORDER = re.compile(r"[NDXH]VR|recorder", re.IGNORECASE)


class _NotAllowed(Unavailable):
    """The login is not accepted, or may not read this."""


class Client:
    def __init__(self, settings: Mapping[str, Any], login: Mapping[str, str]) -> None:
        host, port = settings["host"], settings["port"]
        self.where = host if port == 80 else f"{host} port {port}"
        scheme = "https" if port in SECURE else "http"
        self._url = f"{scheme}://{f'[{host}]' if ':' in host else host}:{port}"
        self._certificate = settings.get("certificate")
        self._login = login["username"], login["password"]
        # Its clock against the one here, which the sign-in depends on.
        self._ahead = dt.timedelta()
        # How it wants the login: "", "message" or "http".
        self._signs = ""
        # In which way it asked for it.
        self._asks = ""
        self._answers: dict[str, Element] | None = None
        self.failed: dict[str, str] = {}

    def __enter__(self) -> Client:
        return self

    def __exit__(self, *_: object) -> None:
        pass

    # -- asking --

    def _security(self) -> str:
        if self._signs != "message":
            return ""
        name, password = self._login
        nonce = os.urandom(16)
        now = (dt.datetime.now(dt.UTC) + self._ahead).strftime("%Y-%m-%dT%H:%M:%SZ")
        # Made with SHA-1 because the standard says so.
        proof = hashlib.sha1(nonce + now.encode() + password.encode(), usedforsecurity=False)
        return (
            f'<s:Header><w:Security s:mustUnderstand="1" xmlns:w="{_SECURITY}-wssecurity-secext'
            f'-1.0.xsd"><w:UsernameToken><w:Username>{escape(name)}</w:Username>'
            f'<w:Password Type="{_SECURITY}-username-token-profile-1.0#PasswordDigest">'
            f"{base64.b64encode(proof.digest()).decode()}</w:Password>"
            f'<w:Nonce EncodingType="{_SECURITY}-soap-message-security-1.0#Base64Binary">'
            f"{base64.b64encode(nonce).decode()}</w:Nonce>"
            f'<u:Created xmlns:u="{_SECURITY}-wssecurity-utility-1.0.xsd">{now}</u:Created>'
            "</w:UsernameToken></w:Security></s:Header>"
        )

    def _ask(self, web: Web, name: str, inside: str = "", *, of: str = _DEVICE, at: str = _PLACE):
        """The answer to one question, as XML."""
        body = (
            '<?xml version="1.0" encoding="UTF-8"?>'
            f'<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope">{self._security()}'
            f'<s:Body><{name} xmlns="{of}">{inside}</{name}></s:Body></s:Envelope>'
        )
        kind = f'application/soap+xml; charset=utf-8; action="{of}/{name}"'
        got = web.ask("POST", at, content=body.encode(), headers={"Content-Type": kind})
        if got.is_redirect:
            raise web.elsewhere(got)
        if got.status_code in (401, 403):
            self._asks = got.headers.get("www-authenticate", "").lower()
            raise _NotAllowed("the login may not read it")
        try:
            found = ElementTree.fromstring(got.content)
        except ElementTree.ParseError as exc:
            raise Unavailable("the answer is not ONVIF") from exc
        fault = first(found, "Fault")
        if fault is not None:
            if "auth" in "".join(fault.itertext()).lower():
                raise _NotAllowed("the login may not read it")
            raise Unavailable("it does not offer that")
        answer = first(found, f"{name}Response")
        if answer is None:
            raise Unavailable("the answer is not ONVIF")
        return answer

    def _sign_in(self, web: Web) -> Element:
        """The first real question. It shows how the login is wanted, and whether it is good."""
        what = "GetDeviceInformation"
        try:
            return self._ask(web, what)
        except _NotAllowed:
            pass
        if self._asks.startswith("digest"):
            self._signs = "http"
            web.http.auth = httpx.DigestAuth(*self._login)
        else:
            self._signs = "message"
        try:
            return self._ask(web, what)
        except _NotAllowed as exc:
            raise Refused(
                f"{self.where} does not accept the login over ONVIF. Many cameras have users of "
                "their own for it, which are made on their web page."
            ) from exc

    def fetch(self) -> dict[str, Element]:
        """Every answer. Asked only once, however often this is called."""
        if self._answers is None:
            web = Web(self._url, {}, self._certificate)
            try:
                self._answers = self._fetch(web)
            except Unavailable as exc:
                raise CollectorError(
                    f"{self.where} does not answer over ONVIF: {exc}. Check that it is turned on "
                    "there, and the port."
                ) from exc
            finally:
                web.close()
        return self._answers

    def _fetch(self, web: Web) -> dict[str, Element]:
        try:
            now = _moment(self._ask(web, "GetSystemDateAndTime"))
            self._ahead = now - dt.datetime.now(dt.UTC) if now else self._ahead
        except Unavailable:
            pass  # then the clocks have to agree
        found = {"about": self._sign_in(web)}
        media = ""
        for key, what, name, inside in (
            ("name", "Name", "GetHostname", ""),
            ("scopes", "", "GetScopes", ""),
            ("cards", "Network ports", "GetNetworkInterfaces", ""),
            ("places", "", "GetCapabilities", "<Category>Media</Category>"),
        ):
            try:
                found[key] = self._ask(web, name, inside)
            except Unavailable as exc:
                if what:
                    self.failed[what] = str(exc)
        if "places" in found:
            # Only the path: the login goes nowhere else than to the address an admin chose.
            media = urlsplit(words(found["places"], "Media", "XAddr")).path
        for key, what, name in (
            ("profiles", "Video", "GetProfiles"),
            ("sources", "", "GetVideoSources"),
        ):
            try:
                if media:
                    found[key] = self._ask(web, name, of=_MEDIA, at=media)
            except Unavailable as exc:
                if what:
                    self.failed[what] = str(exc)
        return found


def _moment(answer: Element) -> dt.datetime | None:
    now = first(answer, "UTCDateTime")
    try:
        day = [int(words(now, "Date", key)) for key in ("Year", "Month", "Day")]
        time = [int(words(now, "Time", key)) for key in ("Hour", "Minute", "Second")]
        return dt.datetime(*day, *time, tzinfo=dt.UTC)
    except ValueError:
        return None


def connect(settings: dict, login: dict[str, str]) -> Client:
    return Client(settings, login)


def check(client: Client) -> tuple[list[tuple[str, int | None, str]], None]:
    answers = client.fetch()
    told = _told(answers)
    found: list[tuple[str, int | None, str]] = [
        ("Maker and model", int(bool(told.model)), ""),
        ("Serial number", int(bool(told.serial)), ""),
    ]
    if "Network ports" not in client.failed:
        found.append(("Network ports", len(told.cards), ""))
    if "Video" not in client.failed:
        found.append(("Video", len(_video(answers)), ""))
    return found + [(what, None, why) for what, why in client.failed.items()], None


def read(client: Client) -> Listing:
    answers = client.fetch()
    told = _told(answers)
    problems = [f"{what}: {why}." for what, why in client.failed.items()]
    listing = equipment.listing(client.where, told, problems, nets="cards" in answers)
    one = listing.objects[0]
    seen = len(list(every(answers.get("sources"), "VideoSources")))
    if _RECORDER.search(told.model) and seen > 1:
        one.fields["device_type"] = "Other"
    one.facts = [
        ("Location set there", ", ".join(_scopes(answers, "location"))),
        ("Hardware", words(answers["about"], "HardwareId")),
        ("Video inputs", str(seen) if seen else ""),
        *one.facts,
    ]
    video = Table("Video", ("Stream", "Coding", "Size", "Pictures a second"), _video(answers))
    one.tables += [video] if video.rows else []
    return listing


# ---- what the answers mean ----


def _scopes(answers: Mapping[str, Element], kind: str) -> list[str]:
    """What an admin of the camera wrote there, such as its location."""
    start = f"/{kind}/"
    paths = (urlsplit(words(one)).path for one in every(answers.get("scopes"), "ScopeItem"))
    found = [unquote(path[len(start) :]).strip("/ ") for path in paths if path.startswith(start)]
    return [one for one in found if one and one.lower() not in ("unknown", "country/china")]


def _told(answers: Mapping[str, Element]) -> equipment.Told:
    about = answers["about"]
    name = words(answers.get("name"), "HostnameInformation", "Name")
    told = equipment.Told(
        name=name or next(iter(_scopes(answers, "name")), ""),
        maker=real(words(about, "Manufacturer")),
        model=real(words(about, "Model")),
        serial=real(words(about, "SerialNumber")),
        firmware=words(about, "FirmwareVersion"),
        device_type="Camera",
    )
    for row in every(answers.get("cards"), "NetworkInterfaces"):
        if words(row, "Enabled") == "false":
            continue
        address = mac(words(row, "Info", "HwAddress"))
        called = words(row, "Info", "Name") or row.get("token", "") or address
        speed = words(row, "Link", "OperSettings", "Speed")
        card = equipment.Card(called, address, up=True)
        card.speed = int(speed) if speed.isdigit() else 0
        for version in ("IPv4", "IPv6"):
            where = first(row, version)
            card.addresses += _addresses(where) if where is not None else []
        if called:
            told.cards.append(card)
    return told


def _addresses(config: Element) -> list[str]:
    """Each with its mask, without those that only work on one cable."""
    found = []
    for one in config.iter():
        if local(one.tag) != "LinkLocal":
            values = {local(value.tag): (value.text or "").strip() for value in one}
            if values.get("Address") and values.get("PrefixLength"):
                found.append(f"{values['Address']}/{values['PrefixLength']}")
    return found


def _video(answers: Mapping[str, Element]) -> list[tuple[str, ...]]:
    rows = []
    for one in every(answers.get("profiles"), "Profiles"):
        coder = first(one, "VideoEncoderConfiguration")
        wide, high = (words(coder, "Resolution", key) for key in ("Width", "Height"))
        size = f"{wide} × {high}" if wide and high else ""
        name = words(one, "Name") or one.get("token", "")
        rate = words(coder, "RateControl", "FrameRateLimit")
        rows.append((name, words(coder, "Encoding"), size, rate))
    return rows
