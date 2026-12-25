"""Reading cameras and video recorders over ONVIF."""

from __future__ import annotations

import base64
import datetime as dt
import hashlib
import re
from http.server import BaseHTTPRequestHandler

import pytest

from app.collectors import device, onvif, tls
from app.collectors.base import CollectorError, Listing, Observed, Refused
from app.collectors.tls import NotTrusted
from app.collectors.ways import WAYS
from tests.fake_web import FakeWeb

LOGIN = {"username": "viewer", "password": "Kiezel-1"}
# It never had its clock set.
AHEAD = dt.timedelta(days=-400)

ANSWERS = {
    "GetDeviceInformation": "<Manufacturer>AXIS</Manufacturer><Model>P3245-V</Model>"
    "<FirmwareVersion>11.11.73</FirmwareVersion><SerialNumber>B8A44F000001</SerialNumber>"
    "<HardwareId>77A</HardwareId>",
    "GetHostname": "<HostnameInformation><Name>gate</Name></HostnameInformation>",
    "GetScopes": "<Scopes><ScopeItem>onvif://www.onvif.org/location/North%20gate</ScopeItem>"
    "</Scopes><Scopes><ScopeItem>onvif://www.onvif.org/name/Axis</ScopeItem></Scopes>",
    "GetNetworkInterfaces": '<NetworkInterfaces token="eth0"><Enabled>true</Enabled>'
    "<Info><Name>eth0</Name><HwAddress>b8:a4:4f:00:00:01</HwAddress></Info>"
    "<Link><OperSettings><Speed>100</Speed></OperSettings></Link>"
    "<IPv4><Config><LinkLocal><Address>169.254.1.1</Address><PrefixLength>16</PrefixLength>"
    "</LinkLocal><FromDHCP><Address>192.0.2.70</Address><PrefixLength>24</PrefixLength>"
    "</FromDHCP></Config></IPv4></NetworkInterfaces>",
    # Another computer: the login must not go there.
    "GetCapabilities": "<Capabilities><Media><XAddr>http://198.51.100.9/onvif/media</XAddr>"
    "</Media></Capabilities>",
    "GetProfiles": '<Profiles token="p1"><Name>Main</Name><VideoEncoderConfiguration>'
    "<Encoding>H264</Encoding><Resolution><Width>1920</Width><Height>1080</Height></Resolution>"
    "<RateControl><FrameRateLimit>25</FrameRateLimit></RateControl></VideoEncoderConfiguration>"
    "</Profiles>",
    "GetVideoSources": '<VideoSources token="v1"/>',
}
_NAME = re.compile(r"<s:Body><(\w+) ")


class FakeCamera(FakeWeb):
    """``signs``: how it wants the login, "message", "http" or not at all."""

    def __init__(self, tls_dir=None, signs: str = "message") -> None:
        super().__init__(tls_dir)
        self.answers, self.signs, self.bodies = dict(ANSWERS), signs, []
        self.heads: list[str] = []

    def _post(self, handler: BaseHTTPRequestHandler) -> None:
        body = handler.rfile.read(int(handler.headers["Content-Length"])).decode()
        name = _NAME.search(body)[1]
        self.asked.append((name, handler.path))
        self.bodies.append(body)
        given = handler.headers.get("Authorization", "")
        self.heads.append(given)
        if name == "GetSystemDateAndTime":
            now = dt.datetime.now(dt.UTC) + AHEAD
            time = f"<Hour>{now.hour}</Hour><Minute>{now.minute}</Minute><Second>{now.second}"
            day = f"<Year>{now.year}</Year><Month>{now.month}</Month><Day>{now.day}</Day>"
            answer = f"<UTCDateTime><Time>{time}</Second></Time><Date>{day}</Date></UTCDateTime>"
            return self._answer(handler, name, answer)
        if self.signs == "http" and not self._digest(given, handler.path):
            told = 'Digest realm="camera", nonce="abc", qop="auth", algorithm=MD5'
            return self._send(handler, 401, "", **{"WWW-Authenticate": told})
        if self.signs == "message" and not self._proof(body):
            fault = "<s:Fault><s:Code><s:Value>ter:NotAuthorized</s:Value></s:Code></s:Fault>"
            return self._send(handler, 400, _envelope(fault))
        if name not in self.answers:
            fault = "<s:Fault><s:Code><s:Value>ter:ActionNotSupported</s:Value></s:Code></s:Fault>"
            return self._send(handler, 500, _envelope(fault))
        self._answer(handler, name, self.answers[name])

    def _answer(self, handler: BaseHTTPRequestHandler, name: str, inside: str) -> None:
        self._send(
            handler, 200, _envelope(f'<t:{name}Response xmlns:t="t">{inside}</t:{name}Response>')
        )

    @staticmethod
    def _proof(body: str) -> bool:
        found = [re.search(rf"<(?:w|u):{key}[ >][^<]*<", body) for key in ("Password", "Nonce")]
        made = re.search(r"<u:Created[^>]*>([^<]+)<", body)
        if not all(found) or not made:
            return False
        proof, nonce = (base64.b64decode(one[0].rpartition(">")[2][:-1]) for one in found)
        now = dt.datetime.fromisoformat(made[1])
        if abs(now - dt.datetime.now(dt.UTC) - AHEAD) > dt.timedelta(seconds=30):
            return False
        whole = nonce + made[1].encode() + LOGIN["password"].encode()
        return proof == hashlib.sha1(whole).digest() and LOGIN["username"] in body

    @staticmethod
    def _digest(given: str, path: str) -> bool:
        told = dict(re.findall(r'(\w+)="?([^",]+)"?', given))
        if "response" not in told:
            return False

        def md5(words: str) -> str:
            return hashlib.md5(words.encode()).hexdigest()

        one = md5(f"{LOGIN['username']}:camera:{LOGIN['password']}")
        middle = ":".join(told[key] for key in ("nonce", "nc", "cnonce", "qop"))
        return told["response"] == md5(f"{one}:{middle}:{md5(f'POST:{path}')}")


def _envelope(inside: str) -> str:
    return f'<s:Envelope xmlns:s="s" xmlns:ter="ter"><s:Body>{inside}</s:Body></s:Envelope>'


@pytest.fixture
def start(tmp_path, monkeypatch):
    made = []

    def make(signs: str = "message", with_tls: bool = False) -> FakeCamera:
        fake = FakeCamera(tmp_path / "camera" if with_tls else None, signs)
        if with_tls:
            monkeypatch.setattr(onvif, "SECURE", (fake.server.server_port,))
        made.append(fake)
        return fake

    yield make
    for one in made:
        one.close()


def at(fake: FakeCamera, **more: str) -> dict:
    return {"host": "127.0.0.1", "port": fake.server.server_port} | more


def read(fake: FakeCamera, **login: str) -> Listing:
    return onvif.read(onvif.connect(at(fake), LOGIN | login))


@pytest.mark.parametrize("signs", ["message", "http", ""])
def test_everything(start, signs):
    fake = start(signs)
    listing = read(fake)
    assert listing.complete, listing.problems
    one = listing.objects[0]
    assert {key: value for key, value in one.fields.items() if value} == {
        "name": "gate",
        "device_type": "Camera",
        "manufacturer": "AXIS",
        "model": "P3245-V",
        "serial_number": "B8A44F000001",
        "firmware": "11.11.73",
        "ip_address": "192.0.2.70",
        "mac_address": "b8:a4:4f:00:00:01",
    }
    facts = dict(one.facts)
    assert (facts["Location set there"], facts["Hardware"]) == ("North gate", "77A")
    tables = {table.title: table.rows for table in one.tables}
    assert tables["Video"] == [("Main", "H264", "1920 × 1080", "25")]
    assert device.unpack(device.pack(listing.objects)) == listing.objects

    # It only asks, the password stays here, and the login goes only to this camera.
    assert all(name.startswith("Get") for name, _ in fake.asked)
    sent = "".join(fake.bodies + fake.heads)
    assert LOGIN["password"] not in sent
    assert ("GetProfiles", "/onvif/media") in fake.asked
    if not signs:
        assert LOGIN["username"] not in sent


@pytest.mark.parametrize("signs", ["message", "http"])
def test_a_wrong_password_is_sent_once(start, signs):
    fake = start(signs)
    with pytest.raises(Refused, match="users of their own"):
        read(fake, password="wrong")
    tries = [one for one in fake.heads if one] + [one for one in fake.bodies if "Nonce" in one]
    assert len(tries) == 1


def test_a_recorder_is_no_camera(start):
    fake = start()
    fake.answers["GetDeviceInformation"] = ANSWERS["GetDeviceInformation"].replace(
        "P3245-V", "DS-7608NVR"
    )
    fake.answers["GetVideoSources"] = "".join(f'<VideoSources token="{n}"/>' for n in range(8))
    one = read(fake).objects[0]
    assert one.fields["device_type"] == "Other" and dict(one.facts)["Video inputs"] == "8"


def test_what_it_does_not_offer(start):
    fake = start()
    del fake.answers["GetProfiles"]
    client = onvif.connect(at(fake), LOGIN)
    rows = {row[0]: row[1:] for row in onvif.check(client)[0]}
    assert rows["Video"] == (None, "it does not offer that") and rows["Serial number"] == (1, "")
    del fake.answers["GetDeviceInformation"]
    with pytest.raises(CollectorError, match="does not answer over ONVIF"):
        read(fake)


def test_over_https(start):
    fake = start(with_tls=True)
    with pytest.raises(NotTrusted):
        read(fake)
    assert not fake.asked
    known = at(fake, certificate=tls.fetch(fake.url).pem)
    assert onvif.read(onvif.connect(known, LOGIN)).complete


def test_which_devices_it_is_offered_for():
    def fits(way: str, **fields: str) -> bool:
        return device.fits(WAYS[way], Observed("self", "device", "x", fields=fields))

    assert fits("onvif", device_type="Camera") and fits("onvif")
    assert not fits("onvif", device_type="Printer") and not fits("winrm", device_type="Camera")
