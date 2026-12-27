"""Reading the containers of a computer over Docker's API."""

from __future__ import annotations

import base64
from http.server import BaseHTTPRequestHandler
from urllib.parse import urlsplit

import pytest
from sqlalchemy import select

from app.collectors import device, docker, tls
from app.collectors.base import CollectorError, Observed, Refused
from app.collectors.tls import NotTrusted
from app.collectors.ways import WAYS
from app.models import Asset, Source
from tests.fake_web import FakeWeb
from tests.test_devices import add_login, work  # noqa: F401

LOGIN = {"username": "reader", "password": "Kiezel-1"}
ANSWERS: dict[str, object] = {
    "/info": {
        "Containers": 2,
        "Name": "apps01",
        "ServerVersion": "28.1.1",
        "OperatingSystem": "Debian GNU/Linux 13 (trixie)",
        "KernelVersion": "6.12.0",
        "MemTotal": 8589934592,
        "Driver": "overlay2",
        "Swarm": {"LocalNodeState": "inactive"},
    },
    "/containers/json": [
        {
            "Id": "aaaa1111bbbb2222",
            "Names": ["/shop-web-1"],
            "Image": "nginx:1.29@sha256:abcdef",
            "State": "running",
            "Created": 1770000000,
            "Command": "nginx --secret=Pudding",
            "Ports": [
                {"PrivatePort": 443, "PublicPort": 8443, "Type": "tcp", "IP": "0.0.0.0"},
                {"PrivatePort": 443, "PublicPort": 8443, "Type": "tcp", "IP": "::"},
                {"PrivatePort": 80, "Type": "tcp"},
            ],
            "Labels": {"com.docker.compose.project": "shop", "password": "Pudding"},
        },
        {
            "Id": "cccc",
            "Names": None,
            "Image": "sha256:" + "0123456789ab" * 5 + "0123",
            "State": "exited",
            "Labels": None,
        },
    ],
    "/images/json": [
        {"RepoTags": ["nginx:1.29"], "Size": 209715200, "Created": 1769000000},
        {"RepoTags": None, "Size": 1048576, "Created": 1769000000},
    ],
    "/networks": [
        {"Name": "bridge", "Driver": "bridge", "IPAM": {"Config": [{"Subnet": "172.17.0.0/16"}]}},
        {"Name": "none", "Driver": "null", "IPAM": {"Config": None}},
    ],
    "/volumes": {"Volumes": [{"Name": "shop_data", "Driver": "local"}]},
}


class FakeDocker(FakeWeb):
    def __init__(self, tls_dir=None) -> None:
        super().__init__(tls_dir)
        self.answers, self.login, self.logins = dict(ANSWERS), None, []

    def _get(self, handler: BaseHTTPRequestHandler) -> None:
        self.asked.append(("GET", handler.path))
        given = handler.headers.get("Authorization", "")
        self.logins.append(given)
        if self.login:
            raw = "{username}:{password}".format(**self.login)
            if given != f"Basic {base64.b64encode(raw.encode()).decode()}":
                return self._send(handler, 401, "")
        answer = self.answers.get(urlsplit(handler.path).path, 403)
        if isinstance(answer, int):
            return self._send(handler, answer, "<html>Forbidden</html>")
        self._send(handler, 200, answer)


@pytest.fixture
def start(tmp_path, monkeypatch):
    made = []

    def make(with_tls: bool = False) -> FakeDocker:
        fake = FakeDocker(tmp_path / f"docker{len(made)}" if with_tls else None)
        if not with_tls:
            monkeypatch.setattr(docker, "PLAIN", fake.server.server_port)
        made.append(fake)
        return fake

    yield make
    for one in made:
        one.close()


def at(fake: FakeDocker, **more: str) -> dict:
    return {"host": "127.0.0.1", "port": fake.server.server_port} | more


def test_everything(start):
    fake = start()
    found = docker.read(docker.connect(at(fake), {}))
    assert found.complete, found.problems
    one, web, old = found.objects
    assert one.fields == {
        "name": "apps01",
        "device_type": "Computer",
        "os": "Debian GNU/Linux 13 (trixie)",
        "memory": "8 GiB",
    }
    assert dict(one.facts)["Runs containers with"] == "Docker"
    assert {table.title: table.rows for table in one.tables} == {
        "Images": [
            ("Without a name", "1 MiB", "2026-01-21"),
            ("nginx:1.29", "200 MiB", "2026-01-21"),
        ],
        "Networks of containers": [("bridge", "bridge", "172.17.0.0/16"), ("none", "null", "")],
        "Volumes of containers": [("shop_data", "local")],
    }
    assert web.kind == "container" and web.external_id == "container:docker:shop-web-1"
    assert {key: value for key, value in web.fields.items() if value} == {
        "name": "shop-web-1",
        "container_type": "Container",
        "project": "shop",
        "image": "nginx:1.29",
        "open_ports": "8443 to 443/tcp",
    }
    assert (web.facts, str(web.installed)) == ([("State", "Running")], "2026-02-02")
    assert (old.name, old.fields["image"], old.facts) == (
        "cccc",
        "0123456789ab",
        [("State", "Stopped")],
    )
    # Only one that runs says which ports are open.
    assert "open_ports" in old.keep_fields and "open_ports" not in old.fields
    assert found.whole == {"container:docker:"}
    # Passwords are often in how a container is started.
    assert "Pudding" not in str(device.pack(found.objects))
    assert {method for method, _ in fake.asked} == {"GET"} and set(fake.logins) == {""}
    assert device.unpack(device.pack(found.objects)) == found.objects


def test_podman(start):
    fake = start()
    fake.answers["/info"] = ANSWERS["/info"] | {"BuildahVersion": "1.41"}
    one, web, _ = docker.read(docker.connect(at(fake), {})).objects
    assert dict(one.facts)["Runs containers with"] == "Podman"
    assert web.external_id == "container:podman:shop-web-1"


def test_what_the_proxy_does_not_allow(start):
    fake = start()
    del fake.answers["/volumes"], fake.answers["/images/json"]
    client = docker.connect(at(fake), {})
    rows = {row[0]: row[1:] for row in docker.check(client)[0]}
    assert rows["Containers"] == (2, "")
    assert rows["Volumes"] == rows["Images"] == (None, "the proxy does not allow it")
    assert docker.read(client).complete

    fake.answers["/containers/json"] = 500
    found = docker.read(docker.connect(at(fake), {}))
    assert not found.complete and "Containers" in found.problems[0]
    assert found.unread == {"container:docker:"} and not found.whole

    fake.answers["/info"] = 403
    with pytest.raises(CollectorError, match="the proxy allows INFO"):
        docker.read(docker.connect(at(fake), {}))


def test_a_login_only_goes_out_encrypted(start):
    fake = start()
    with pytest.raises(CollectorError, match="unencrypted"):
        docker.read(docker.connect(at(fake), LOGIN))
    assert not fake.asked

    fake = start(with_tls=True)
    fake.login = LOGIN
    with pytest.raises(NotTrusted):
        docker.read(docker.connect(at(fake), LOGIN))
    assert not fake.asked
    known = at(fake, certificate=tls.fetch(fake.url).pem)
    assert docker.read(docker.connect(known, LOGIN)).complete
    asked = len(fake.asked)
    with pytest.raises(Refused):
        docker.read(docker.connect(known, LOGIN | {"password": "wrong"}))
    assert len(fake.asked) == asked + 1


def test_which_devices_it_is_offered_for():
    def fits(kind: str = "device", **fields: str) -> bool:
        return device.fits(WAYS["docker"], Observed("self", kind, "x", fields=fields))

    assert fits("vm") and fits(device_type="Server", os="Debian GNU/Linux 13")
    assert not fits(device_type="Printer") and not fits(device_type="Switch")


def test_without_a_login_on_the_pages(admin, db, work, start):  # noqa: F811
    fake = start()
    page = admin.get("/sources/new?kind=device").text
    assert "Without a login" in page and "docs/docker.md" in page
    given = {"kind": "device", "name": "apps01", "address": "127.0.0.1"}
    given |= {"interval_minutes": "1440", "docker_port": str(fake.server.server_port)}
    # Only where a way can do without.
    refused = admin.submit("/sources/new", **given, ssh_credential_id="none")
    assert refused.status_code == 400
    nothing = admin.submit("/sources/new", **given)
    assert nothing.status_code == 400 and "Choose at least one way" in nothing.text
    assert admin.submit("/sources/new", **given, docker_credential_id="none").status_code == 303

    page = admin.get("/sources/1/test").text
    assert "Volumes" in page and 'role="alert"' not in page
    admin.submit("/sources/1/sync")
    work()
    assert db.scalar(select(Asset).where(Asset.kind == "device")).name == "apps01"
    page = admin.get("/sources/1").text
    assert "None needed" in page and "Works" in page and "Docker API" in page
    form = admin.get("/sources/1/edit").text
    assert '<option value="none" selected>Without a login</option>' in form

    # Turned off again, what it told stays. The same way with a login is no longer open.
    login = add_login(admin, db, "password", **LOGIN)
    given["docker_credential_id"] = login
    assert admin.submit("/sources/1/edit", **given).status_code == 303
    db.expire_all()
    (way,) = db.scalar(select(Source)).ways
    assert way.used and way.credential_id and "open" not in way.settings
