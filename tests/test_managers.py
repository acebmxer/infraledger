"""Containers from the programs that manage them: Portainer, Komodo, Dockhand and Arcane. The
answers have the form that these gave in December 2026. Also Unraid, and Docker on Windows."""

from __future__ import annotations

import json
from http.server import BaseHTTPRequestHandler
from urllib.parse import parse_qsl, urlsplit

import pytest

from app import sources
from app.collectors import (
    arcane,
    dockhand,
    komodo,
    portainer,
    tls,
    unraid,
    windows_docker,
    winrm,
    winrm_client,
)
from app.collectors.base import CollectorError, Listing, Refused
from app.collectors.tls import NotTrusted
from app.collectors.ways import WAYS
from tests.fake_web import FakeWeb
from tests.fake_winrm import LOGIN, SERVER, FakeWinrm

ONE, TWO = "11" * 32, "22" * 32
IMAGE = "sha256:" + "aa" * 32
KEY = "key-Kiezel-1"
SECRET = "secret-Kiezel-2"

PORTS = [
    {"IP": "0.0.0.0", "PrivatePort": 80, "PublicPort": 8080, "Type": "tcp"},
    {"IP": "::", "PrivatePort": 80, "PublicPort": 8080, "Type": "tcp"},
]
SMALL = [{"ip": "0.0.0.0", "privatePort": 80, "publicPort": 8080, "type": "tcp"}]
LABELS = {"com.docker.compose.project": "shop", "password": "Pudding"}
DOCKER = [
    {
        "Id": ONE,
        "Names": ["/web"],
        "Image": "nginx:alpine",
        "ImageID": IMAGE,
        "Command": "nginx --secret=Pudding",
        "Created": 1798340000,
        "Ports": PORTS,
        "Labels": LABELS,
        "State": "running",
    }
]
WEB = {
    "name": "web",
    "container_type": "Container",
    "project": "shop",
    "image": "nginx:alpine",
    "image_id": "aa" * 6,
    "version": "",
    "open_ports": "8080 to 80/tcp",
}


class FakeManager(FakeWeb):
    """``answers``: by path, or by path and question. A number is an error."""

    def __init__(self, headers: dict[str, str], answers: dict, tls_dir=None) -> None:
        super().__init__(tls_dir)
        self.headers, self.answers = headers, answers
        self.extra: dict[str, dict[str, str]] = {}
        self.given: list[object] = []

    def _get(self, handler: BaseHTTPRequestHandler) -> None:
        self._any(handler, "GET")

    def _post(self, handler: BaseHTTPRequestHandler) -> None:
        size = int(handler.headers.get("Content-Length") or 0)
        self.given.append(json.loads(handler.rfile.read(size)))
        self._any(handler, "POST")

    def _any(self, handler: BaseHTTPRequestHandler, method: str) -> None:
        self.asked.append((method, handler.path))
        if any(handler.headers.get(name) != value for name, value in self.headers.items()):
            return self._send(handler, 401, {"message": "no"})
        parts = urlsplit(handler.path)
        answer = self.answers.get(handler.path, self.answers.get(parts.path, 404))
        if callable(answer):
            answer = answer(dict(parse_qsl(parts.query)))
        if isinstance(answer, int):
            return self._send(handler, answer, {"message": "Pudding"})
        self._send(handler, 200, answer, **self.extra.get(handler.path, {}))


@pytest.fixture
def start(tmp_path):
    made = []

    def make(headers: dict[str, str], answers: dict, with_tls: bool = False) -> FakeManager:
        made.append(FakeManager(headers, answers, tmp_path / "tls" if with_tls else None))
        return made[-1]

    yield make
    for one in made:
        one.close()


def only(listing: Listing) -> dict[str, str]:
    """The fields of the one container, without where it runs."""
    (one,) = listing.objects
    assert one.kind == "container" and one.identifiers == {("container", ONE)}
    assert one.facts == [("State", "Running")] and str(one.installed) == "2026-12-27"
    assert "Pudding" not in repr(listing)
    return {key: value for key, value in one.fields.items() if key != "computer"}


# ---- Portainer ----


def environments(*more: dict) -> list[dict]:
    return [{"Id": 1, "Name": "apps01", "Type": 1, "Status": 1}, *more]


def test_portainer(start):
    fake = start(
        {"X-API-Key": KEY},
        {
            "/api/endpoints": environments(
                {"Id": 2, "Name": "away", "Type": 4, "Status": 2},
                {"Id": 3, "Name": "broken", "Type": 2, "Status": 1},
                {"Id": 4, "Name": "a cluster", "Type": 6, "Status": 1},
            ),
            "/api/endpoints/1/docker/containers/json": DOCKER,
            "/api/endpoints/3/docker/containers/json": 502,
            "/api/system/status": {"Version": "2.45.6", "InstanceID": "x"},
        },
    )
    client = portainer.connect({"url": fake.url}, {"token": f" {KEY}\n"})
    assert portainer.check(client)[0] == [
        ("Computers", 3, ""),
        ("Containers on apps01", 1, ""),
        ("Containers on away", None, "it does not answer now"),
        ("Containers on broken", None, "the device answered with error 502"),
    ]
    listing = portainer.read(client)
    assert only(listing) == WEB
    (one,) = listing.objects
    assert (one.external_id, one.scope) == ("container:1:web", "1")
    assert one.fields["computer"] == "apps01"
    # What does not answer says nothing, and one that is only away is no problem.
    assert listing.scopes == {"1"} and listing.silent == {"2", "3"} and listing.complete
    assert listing.problems == ["broken: the device answered with error 502."]
    assert listing.status == {"version": "2.45.6", "computers": "3", "offline": "away, broken"}
    # Asked once, only lists, and nothing of a computer that is away.
    assert {method for method, _ in fake.asked} == {"GET"} and len(fake.asked) == 4
    assert not [path for _, path in fake.asked if "/2/" in path or "/4/" in path]


def test_portainer_with_a_swarm(start):
    """An agent lists those of every computer in the swarm, where a name can be there twice."""
    rows = [
        DOCKER[0] | {"Id": number, "Portainer": {"Agent": {"NodeName": node}}}
        for number, node in ((ONE, "node1"), (TWO, "node2"))
    ]
    answers = {"/api/endpoints": environments(), "/api/endpoints/1/docker/containers/json": rows}
    fake = start({"X-API-Key": KEY}, answers)
    listing = portainer.read(portainer.connect({"url": fake.url}, {"token": KEY}))
    assert [(one.external_id, one.fields["computer"]) for one in listing.objects] == [
        ("container:1:node1/web", "node1"),
        ("container:1:node2/web", "node2"),
    ]
    assert listing.status["version"] == ""


# ---- Komodo ----


def test_komodo(start):
    row = {
        "server_id": "6b30",
        "server_name": "apps01",
        "name": "web",
        "id": ONE,
        "image": "nginx:alpine",
        "image_id": IMAGE,
        "created": 1798340000,
        "state": "running",
        "ports": PORTS,
        "compose_project": "shop",
    }
    fake = start(
        {"X-API-KEY": KEY, "X-API-SECRET": SECRET},
        {
            "/read/ListServers": [
                {"id": "6b30", "name": "apps01", "info": {"state": "Ok", "public_ip": "x"}},
                {"id": "6b31", "name": "away", "info": {"state": "NotOk"}},
                {"id": "6b32", "name": "off", "info": {"state": "Disabled"}},
                {"id": "6b33", "name": "stopped", "info": {"state": "Ok"}},
                {"id": "6b34", "name": "empty", "info": {"state": "Ok"}},
            ],
            # It remembers what it last knew of one that is away.
            "/read/ListAllContainers": [row, row | {"server_id": "6b31", "id": TWO}],
            "/read/ListDockerNetworks": lambda _: (
                [{"name": "bridge"}] if fake.given[-1] == {"server": "6b34"} else []
            ),
            "/read/GetVersion": {"version": "2.4.0"},
        },
    )
    client = komodo.connect({"url": fake.url}, {"username": KEY, "password": SECRET})
    listing = komodo.read(client)
    assert only(listing) == WEB
    # Only a Docker that is stopped has no network either, and says nothing about its containers.
    assert listing.scopes == {"6b30", "6b34"} and listing.silent == {"6b31", "6b32", "6b33"}
    assert listing.problems == ["stopped: Docker does not answer there."]
    assert listing.status["offline"] == "away, off, stopped"
    # Its questions are a POST, and only those that read.
    assert {path.split("/")[1] for _, path in fake.asked} == {"read"}
    assert fake.given == [{"limit": 0}, {"limit": 0}, {"server": "6b33"}, {"server": "6b34"}, {}]


# ---- Dockhand ----


def test_dockhand(start):
    row = {
        "id": ONE,
        "name": "web",
        "image": "nginx:alpine",
        "imageId": IMAGE,
        "state": "running",
        "created": 1798340000,
        "ports": PORTS,
        "labels": LABELS,
        "command": "nginx --secret=Pudding",
    }
    fake = start(
        {"Authorization": f"Bearer {KEY}"},
        {
            "/api/environments": [{"id": 1, "name": "apps01"}, {"id": 2, "name": "away"}],
            "/api/containers?env=1&all=true": [row],
            "/api/containers?env=2&all=true": [],
        },
    )
    # That is how it says that an empty list is not a computer without containers.
    fake.extra["/api/containers?env=2&all=true"] = {"X-Dockhand-Env-Error": "offline"}
    listing = dockhand.read(dockhand.connect({"url": fake.url}, {"token": KEY}))
    assert only(listing) == WEB
    assert listing.scopes == {"1"} and listing.silent == {"2"} and not listing.problems
    assert {method for method, _ in fake.asked} == {"GET"}


# ---- Arcane ----


def paged(rows: list[dict]):
    """At most two at a time, whatever is asked for."""

    def answer(given: dict[str, str]) -> dict:
        start = int(given["start"])
        return {"data": rows[start : start + 2], "pagination": {"totalItems": len(rows)}}

    return answer


@pytest.mark.parametrize("base", ["/api/agents", "/api/environments"])
def test_arcane(start, base):
    """Since version 3 and before it."""
    row = {
        "id": ONE,
        "names": ["/web"],
        "image": "nginx:alpine",
        "imageId": IMAGE,
        "created": 1798340000,
        "state": "running",
        "ports": SMALL,
        "labels": LABELS,
    }
    many = [row | {"id": f"{n:064x}", "names": [f"/web{n}"]} for n in range(5)]
    places = [
        {"id": "0", "name": "apps01", "status": "online", "enabled": True},
        {"id": "a", "name": "many", "status": "online", "enabled": True},
        {"id": "b", "name": "away", "status": "offline", "enabled": True},
        {"id": "c", "name": "itself", "status": "online", "localDockerEnabled": False},
    ]
    fake = start(
        {"X-API-Key": KEY},
        {
            base: paged(places),
            f"{base}/0/containers": paged([row]),
            f"{base}/a/containers": paged(many),
            "/api/version": {"currentVersion": "v3.5.0", "newestVersion": "v3.6.0"},
        },
    )
    listing = arcane.read(arcane.connect({"url": fake.url}, {"token": KEY}))
    assert listing.scopes == {"0", "a"} and listing.silent == {"b"}
    assert listing.status == {"version": "v3.5.0", "computers": "3", "offline": "away"}
    assert sum(one.scope == "a" for one in listing.objects) == 5
    listing.objects = [one for one in listing.objects if one.scope == "0"]
    assert only(listing) == WEB
    # Also what it hides from its own pages.
    assert all("includeHidden=true" in path for _, path in fake.asked if "containers" in path)
    assert {method for method, _ in fake.asked} == {"GET"}


# ---- what goes wrong with any of them ----

_KINDS = {
    "portainer": (portainer, {"token": KEY}),
    "komodo": (komodo, {"username": KEY, "password": SECRET}),
    "dockhand": (dockhand, {"token": KEY}),
    "arcane": (arcane, {"token": KEY}),
}


@pytest.mark.parametrize("kind", list(_KINDS))
def test_a_wrong_key_and_another_program(start, kind):
    module, login = _KINDS[kind]
    fake = start({"X-Never": "x"}, {})
    with pytest.raises(Refused, match="does not accept the login"):
        module.read(module.connect({"url": fake.url}, login))
    assert len(fake.asked) == 1
    fake = start({}, {})
    with pytest.raises(CollectorError, match=f"does not answer as {sources.KINDS[kind].label}"):
        module.read(module.connect({"url": fake.url}, login))
    fake.answers = {path: {"what": "else"} for path in ("/api/endpoints", "/api/environments")}
    fake.answers |= {"/api/agents": {"data": 1}, "/read/ListServers": {"what": "else"}}
    with pytest.raises(CollectorError, match="not a list"):
        module.read(module.connect({"url": fake.url}, login))


def test_the_key_goes_nowhere_before_the_certificate_is_trusted(start):
    fake = start({"X-API-Key": KEY}, {"/api/endpoints": []}, with_tls=True)
    with pytest.raises(NotTrusted):
        portainer.read(portainer.connect({"url": fake.url}, {"token": KEY}))
    assert not fake.asked
    known = {"url": fake.url, "certificate": tls.fetch(fake.url).pem}
    assert portainer.read(portainer.connect(known, {"token": KEY})).objects == []


@pytest.mark.parametrize("kind", list(_KINDS))
def test_the_page_to_add_one(admin, kind):
    """It says so where a key cannot be kept from changing things."""
    page = admin.get(f"/sources/new?kind={kind}").text
    assert "docs/container-managers.md" in page
    assert ("whoever steals this token" in page) == (kind in ("portainer", "dockhand"))


# ---- Unraid ----

INFO = {
    "info": {
        "os": {"hostname": "Tower", "kernel": "6.12.54-Unraid"},
        "system": {
            "manufacturer": "Supermicro",
            "model": "X12STH-F",
            "serial": "S400000X1234567",
            "uuid": "0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0",
            "virtual": False,
        },
        "baseboard": {"manufacturer": "Supermicro", "model": "X12STH-F", "serial": "Z1"},
        "cpu": {"manufacturer": "Intel", "brand": "Xeon E-2334", "cores": 4, "threads": 8},
        "memory": {"layout": [{"size": 17179869184}, {"size": 17179869184}]},
        "versions": {"core": {"unraid": "7.2.3"}},
        "networkInterfaces": [
            {"name": "eth0", "macAddress": "3c:ec:ef:00:00:09", "ipAddress": "192.0.2.50"},
            {"name": "docker0", "macAddress": "02:42:00:00:00:01", "virtual": True},
        ],
    }
}
UNRAID_BOX = {
    "id": f"{'ff' * 32}:{ONE}",
    "names": ["/web"],
    "image": "nginx:alpine",
    "imageId": f"{'ff' * 32}:{IMAGE}",
    "created": 1798340000,
    "state": "RUNNING",
    "labels": LABELS,
    "ports": [{"ip": "0.0.0.0", "privatePort": 80, "publicPort": 8080, "type": "TCP"}],
}


def unraid_client(fake: FakeManager, **login: str) -> unraid.Client:
    settings = {"host": "127.0.0.1", "port": fake.server.server_port}
    settings["certificate"] = tls.fetch(fake.url).pem
    return unraid.connect(settings, {"token": KEY} | login)


def graphql(boxes: object, info: dict = INFO):
    """Answers the two questions in turn."""
    answers = iter([{"data": info}, boxes])
    return lambda _: next(answers)


def test_unraid(start):
    boxes = {"data": {"docker": {"containers": [UNRAID_BOX]}}}
    fake = start({"x-api-key": KEY}, {"/graphql": graphql(boxes)}, with_tls=True)
    client = unraid_client(fake)
    assert unraid.check(client)[0] == [("System", 1, ""), ("Containers", 1, "")]
    listing = unraid.read(client)
    one = listing.objects.pop(0)
    assert {key: value for key, value in one.fields.items() if value} == {
        "name": "Tower",
        "os": "Unraid 7.2.3",
        "memory": "32 GiB",
        "ip_address": "192.0.2.50",
        "mac_address": "3c:ec:ef:00:00:09",
        "device_type": "NAS",
        "manufacturer": "Supermicro",
        "model": "X12STH-F",
        "serial_number": "S400000X1234567",
    }
    assert ("mac", "3c:ec:ef:00:00:09") in one.identifiers
    # The same as from Docker itself.
    assert only(listing) == WEB and listing.objects[0].external_id == "container:docker:web"
    assert listing.whole == {"container:docker:"}
    # A GraphQL question can also change things. These two do not.
    assert len(fake.given) == 2
    assert all(asked["query"].startswith("query {") for asked in fake.given)


def test_unraid_without_the_right_or_without_docker(start):
    no = {"errors": [{"message": "x", "extensions": {"code": "FORBIDDEN"}}], "data": None}
    fake = start({"x-api-key": KEY}, {"/graphql": graphql(no)}, with_tls=True)
    client = unraid_client(fake)
    assert unraid.check(client)[0][1] == ("Containers", None, "the key may not read it")
    assert unraid.read(client).unread == {"container:docker:"}

    wrong = {"errors": [{"extensions": {"code": "UNAUTHENTICATED"}}], "data": None}
    fake.answers["/graphql"] = lambda _: wrong
    with pytest.raises(Refused):
        unraid.read(unraid_client(fake))
    fake.answers["/graphql"] = 404
    with pytest.raises(CollectorError, match="its API is turned on"):
        unraid.read(unraid_client(fake))


# ---- Docker on Windows ----


@pytest.fixture
def windows(tmp_path, monkeypatch):
    fake = FakeWinrm(tmp_path, monkeypatch, SERVER)
    for module in (windows_docker, winrm_client):
        monkeypatch.setattr(module, "PLAIN", fake.server.server_port)
    yield fake
    fake.close()


def test_docker_on_windows(windows):
    row = f"{ONE}|web|nginx:alpine|running|0.0.0.0:8080->80/tcp|2026-12-27 01:00:00 +0100 CET"
    windows.programs = {
        windows_docker._LIST: (f"{row}|shop|||\n", 0),
        windows_docker._IMAGES: (f"{IMAGE}|nginx:alpine|<none>\n", 0),
    }
    client = windows_docker.connect(windows.settings, LOGIN)
    listing = windows_docker.read(client)
    one = listing.objects.pop(0)
    assert only(listing) == WEB and listing.whole == {"container:docker:"}
    # What the computer is, another way knows better.
    assert one.unsure and one.fields["name"] == "FILES01"
    rows, _ = windows_docker.check(client)
    assert rows[0] == ("Containers", 1, "") and rows[1][1].startswith("NTLM, because Kerberos")
    # Two programs and no more, each shell closed again.
    assert windows.lines == [windows_docker._LIST, windows_docker._IMAGES]
    assert windows.steps.count("Create") == windows.steps.count("Delete") == 2
    assert windows.signed_in == 1
    # A quote ends what the program is given, so there is none inside.
    assert all(line.count('"') == 2 for line in windows.lines)


def test_docker_on_windows_without_an_administrator_or_docker(windows):
    with pytest.raises(CollectorError, match="only an administrator"):
        windows_docker.read(windows_docker.connect(windows.settings, LOGIN))
    windows.programs = {}
    with pytest.raises(CollectorError, match="Docker is not there"):
        windows_docker.read(windows_docker.connect(windows.settings, LOGIN))


def test_the_other_way_to_windows_runs_nothing(windows, monkeypatch):
    monkeypatch.setattr(winrm, "PLAIN", windows.server.server_port)
    windows.programs = {}
    assert winrm.read(winrm.connect(windows.settings, LOGIN)).complete
    assert windows.lines == [] and windows.steps == []


def test_the_ways_that_need_much_say_so(admin):
    page = admin.get("/sources/new?kind=device").text
    assert WAYS["windows_docker"].warning and WAYS["windows_docker"].warning[:40] in page
