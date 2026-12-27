"""Reading a Kubernetes cluster."""

from __future__ import annotations

import copy
from http.server import BaseHTTPRequestHandler
from urllib.parse import parse_qs, urlsplit

import pytest
from sqlalchemy import select

from app.collectors import kubernetes
from app.collectors.base import CollectorError, Listing, Observed, Refused
from app.models import Asset, SourceRecord
from tests.fake_web import FakeWeb

TOKEN = "eyJhbGciOi.example.token"
UUID = "0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0"
UID = "99990000-1111-4222-8333-444455556666"


def _meta(name: str, space: str = "", **more: object) -> dict:
    return {"name": name} | ({"namespace": space} if space else {}) | more


def _template(app: str, image: str) -> dict:
    container = {"image": image, "env": [{"name": "PASSWORD", "value": "Pudding"}]}
    return {"metadata": {"labels": {"app": app}}, "spec": {"containers": [container]}}


ANSWERS: dict[str, object] = {
    "/version": {"gitVersion": "v1.34.1+k3s1"},
    "/api/v1/nodes": [
        {
            "metadata": _meta(
                "node1",
                labels={"node-role.kubernetes.io/control-plane": "true"},
                creationTimestamp="2026-02-03T10:00:00Z",
            ),
            "status": {
                "addresses": [
                    {"type": "InternalIP", "address": "192.0.2.61"},
                    {"type": "InternalIP", "address": "2001:db8::61"},
                    {"type": "Hostname", "address": "node1"},
                ],
                "capacity": {"cpu": "4", "memory": "8388608Ki"},
                "conditions": [{"type": "Ready", "status": "True"}],
                "nodeInfo": {
                    "osImage": "Debian GNU/Linux 13 (trixie)",
                    "systemUUID": UUID,
                    "machineID": "aaaabbbbccccddddeeeeffff00001111",
                    "kubeletVersion": "v1.34.1+k3s1",
                    "containerRuntimeVersion": "containerd://2.1.4",
                },
            },
        },
        {
            "metadata": _meta("node2"),
            "spec": {"unschedulable": True},
            "status": {
                "nodeInfo": {
                    # The same twice: made from the installation, so clones share it.
                    "systemUUID": "aaaabbbb-cccc-dddd-eeee-ffff00001111",
                    "machineID": "aaaabbbbccccddddeeeeffff00001111",
                }
            },
        },
    ],
    "/api/v1/pods": [
        {
            "metadata": _meta("web-1", "shop", labels={"app": "web", "pod-template-hash": "ab"}),
            "spec": {"nodeName": "node1", **_template("web", "nginx:1.29@sha256:ab")["spec"]},
            "status": {
                "phase": "Running",
                "containerStatuses": [
                    {"name": "web", "imageID": "docker.io/library/nginx@sha256:" + "0123" * 16}
                ],
            },
        },
        {"metadata": _meta("web-2", "shop"), "spec": {}, "status": {"phase": "Pending"}},
    ],
    "/apis/apps/v1/deployments": [
        {
            "metadata": _meta("web", "shop", uid=UID, creationTimestamp="2026-03-04T05:06:07Z"),
            "spec": {
                "replicas": 2,
                "selector": {"matchLabels": {"app": "web"}},
                "template": _template("web", "docker.io/library/nginx:1.29"),
            },
            "status": {"readyReplicas": 1},
        },
        {
            "metadata": _meta("web", "test"),
            "spec": {"replicas": 0, "template": _template("web", "nginx:1.30")},
        },
    ],
    "/apis/apps/v1/statefulsets": [],
    "/apis/apps/v1/daemonsets": [
        {
            "metadata": _meta("agent", "watch"),
            "spec": {"template": _template("agent", "agent:3")},
            "status": {"numberReady": 2, "desiredNumberScheduled": 2},
        }
    ],
    "/apis/batch/v1/cronjobs": [
        {
            "metadata": _meta("tidy", "shop"),
            "spec": {
                "schedule": "0 3 * * *",
                "suspend": True,
                "jobTemplate": {"spec": {"template": _template("tidy", "tidy:1")}},
            },
        }
    ],
    "/api/v1/services": [
        {
            "metadata": _meta("web", "shop"),
            "spec": {
                "type": "LoadBalancer",
                "selector": {"app": "web"},
                "ports": [{"port": 443, "nodePort": 31000}],
            },
            "status": {"loadBalancer": {"ingress": [{"ip": "192.0.2.90"}]}},
        },
        {
            "metadata": _meta("agent", "watch"),
            "spec": {
                "type": "NodePort",
                "selector": {"app": "agent"},
                "ports": [{"port": 9100, "nodePort": 30100}],
            },
        },
    ],
    "/apis/networking.k8s.io/v1/ingresses": [
        {
            "metadata": _meta("web", "shop"),
            "spec": {
                "rules": [
                    {
                        "host": "shop.example.com",
                        "http": {"paths": [{"backend": {"service": {"name": "web"}}}]},
                    }
                ]
            },
        }
    ],
    "/api/v1/persistentvolumes": [{"metadata": _meta("pv1")}],
}


class FakeKubernetes(FakeWeb):
    def __init__(self) -> None:
        super().__init__()
        self.answers, self.page = copy.deepcopy(ANSWERS), 1

    def _get(self, handler: BaseHTTPRequestHandler) -> None:
        self.asked.append(("GET", handler.path))
        if handler.headers.get("Authorization") != f"Bearer {TOKEN}":
            return self._send(handler, 401, {"kind": "Status"})
        parts = urlsplit(handler.path)
        answer = self.answers.get(parts.path, 404)
        if isinstance(answer, int):
            return self._send(handler, answer, {"kind": "Status"})
        if isinstance(answer, dict):
            return self._send(handler, 200, answer)
        start = int(parse_qs(parts.query).get("continue", ["0"])[0])
        after = start + self.page
        more = {"continue": str(after)} if after < len(answer) else {}
        self._send(
            handler, 200, {"kind": "List", "metadata": more, "items": answer[start:after] or None}
        )


@pytest.fixture
def fake():
    one = FakeKubernetes()
    yield one
    one.close()


def read(fake: FakeKubernetes, token: str = TOKEN) -> Listing:
    with kubernetes.connect({"url": fake.url}, {"token": token}) as client:
        return kubernetes.read(client)


def test_nodes(fake):
    listing = read(fake)
    assert listing.complete and listing.problems == []
    assert listing.status == {
        "version": "v1.34.1+k3s1",
        "pods": "1 running, 2 in all",
        "volumes": "1",
    }
    one, two = [found for found in listing.objects if found.kind == "device"]
    assert one.unsure and one.fields == {
        "name": "node1",
        "device_type": "Server",
        "os": "Debian GNU/Linux 13 (trixie)",
        "memory": "8 GiB",
        "ip_address": "192.0.2.61",
        "cpus": "4",
    }
    assert one.identifiers == {
        ("smbios", UUID),
        ("smbios", "3c2d1e0f-5a4b-7869-8796-a5b4c3d2e1f0"),
    }
    assert one.tables[0].rows == [("web-1", "shop", "Running", "nginx:1.29")]
    facts = dict(one.facts)
    assert (facts["Role in the cluster"], facts["State"]) == ("control-plane", "Ready")
    assert two.identifiers == set()
    facts = dict(two.facts)
    assert (facts["Role in the cluster"], facts["State"]) == ("Worker", "Not ready")
    assert facts["Takes new work"] == "No"


def test_what_runs_on_it(fake):
    found = {one.external_id: one for one in read(fake).objects}
    web = found["Deployment:shop/web"]
    assert web.kind == "container" and web.fields == {
        "name": "web",
        "container_type": "Deployment",
        "project": "shop",
        "image": "nginx:1.29",
        "image_id": "012301230123",
        "open_ports": "192.0.2.90:443, shop.example.com",
    }
    assert web.identifiers == {("container", UID)} and str(web.installed) == "2026-03-04"
    assert web.facts == [("Ready", "1 of 2")]
    # A service reaches only what is in its own namespace.
    other = found["Deployment:test/web"]
    assert (other.fields["open_ports"], other.facts) == ("", [("Ready", "0 of 0")])
    assert "image_id" in other.keep_fields
    agent = found["Daemon set:watch/agent"].fields
    assert agent["open_ports"] == "port 30100 of every node"
    tidy = found["Cron job:shop/tidy"]
    assert tidy.facts == [("Schedule", "0 3 * * * (off)")] and tidy.fields["image"] == "tidy:1"


def test_it_asks_for_no_secrets(fake):
    listing = read(fake)
    asked = " ".join(path for _, path in fake.asked)
    assert "secret" not in asked and "configmap" not in asked
    assert "Pudding" not in str(listing.objects)


def test_what_it_may_not_read(fake):
    fake.answers["/api/v1/services"] = 403
    listing = read(fake)
    assert listing.problems == ["Services: this token may not list it."]
    # How something is reached is not told now, and stays as it was.
    assert "open_ports" in listing.objects[-1].keep_fields and listing.silent == {"services"}
    with kubernetes.connect({"url": fake.url}, {"token": TOKEN}) as client:
        rows = {row[0]: row[1:] for row in kubernetes.check(client)[0]}
    assert rows["Services"] == (None, "this token may not list it") and rows["Nodes"] == (2, "")
    fake.answers["/api/v1/nodes"] = 403
    with pytest.raises(CollectorError, match="nodes cannot be read"):
        read(fake)
    with pytest.raises(Refused):
        read(fake, "other")


def test_a_node_that_is_known_as_a_virtual_machine(admin, db, make, say, fake):
    """It cannot say which of both it is, so what another source knows decides."""
    hypervisor, cluster = make("Hypervisor", "xo"), make("Cluster", "kubernetes", url=fake.url)
    known = Observed("vm1", "vm", "node1", fields={"name": "node1"})
    known.identifiers = {("uuid", UUID)}
    say(hypervisor, known)
    say(cluster, *read(fake).objects)
    there = select(Asset).where(Asset.status != "joined", Asset.kind != "container")
    there = there.order_by(Asset.name)
    one, two = db.scalars(there).all()
    assert (one.name, one.kind, two.name, two.kind) == ("node1", "vm", "node2", "device")
    assert one.shown["os"] == "Debian GNU/Linux 13 (trixie)"
    # And it stays one, also when the other source no longer lists it.
    say(cluster, *read(fake).objects)
    assert len(db.scalars(there).all()) == 2
    page = admin.get("/assets?kind=container").text
    assert "On Cluster" in page and "shop.example.com" in page and "Ready: 1 of 2" in page
    kinds = db.scalars(select(SourceRecord.raw["kind"].astext)).all()
    assert kinds.count("container") == 4 and "workload" not in kinds
