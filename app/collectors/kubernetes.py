"""Kubernetes: the nodes of a cluster, and what runs on it.

Uses its API with the token of a service account that may only view. Everything is a GET of a
list named here. Secrets, settings and the environment of what runs are never asked for or
kept.
"""

from __future__ import annotations

import ipaddress
import re
from collections import defaultdict
from typing import Any

from app.collectors import containers, web
from app.collectors.base import CollectorError, Listing, Observed, Refused, Table
from app.collectors.values import id_orders, size_text, text
from app.collectors.web import Unavailable

_PAGE = "500"
_MOST = 50_000
_NEEDED = {"nodes": ("Nodes", "/api/v1/nodes")}
_EXTRA = {
    "pods": ("Pods", "/api/v1/pods"),
    "deployments": ("Deployments", "/apis/apps/v1/deployments"),
    "statefulsets": ("Stateful sets", "/apis/apps/v1/statefulsets"),
    "daemonsets": ("Daemon sets", "/apis/apps/v1/daemonsets"),
    "cronjobs": ("Cron jobs", "/apis/batch/v1/cronjobs"),
    "services": ("Services", "/api/v1/services"),
    "ingresses": ("Ingresses", "/apis/networking.k8s.io/v1/ingresses"),
    "volumes": ("Persistent volumes", "/api/v1/persistentvolumes"),
}
_KINDS = {
    "deployments": "Deployment",
    "statefulsets": "Stateful set",
    "daemonsets": "Daemon set",
    "cronjobs": "Cron job",
}
_UNITS = {"": 1, "Ki": 1024, "Mi": 1024**2, "Gi": 1024**3, "Ti": 1024**4, "k": 1000, "M": 1000**2}
_UNITS |= {"G": 1000**3, "T": 1000**4}
_ROLE = "node-role.kubernetes.io/"

Row = dict[str, Any]


class Client:
    def __init__(self, url: str, token: str, certificate: str | None = None) -> None:
        self.url = url
        headers = {"Authorization": f"Bearer {web.checked_token(token.strip())}"}
        self._web = web.Web(url, headers, certificate)

    def __enter__(self) -> Client:
        return self

    def __exit__(self, *_: object) -> None:
        self._web.close()

    def get(self, path: str, params: dict[str, str] | None = None) -> Row:
        answer = self._web.get(path, params)
        if answer.status_code == 401:
            raise Refused(
                "Kubernetes does not accept the token. It may be wrong, expired or deleted."
            )
        if answer.status_code == 403:
            raise Unavailable("this token may not list it")
        if answer.is_redirect:
            raise self._web.elsewhere(answer)
        if answer.status_code != 200:
            raise Unavailable(f"Kubernetes answered with error {answer.status_code}")
        try:
            found = answer.json()
        except ValueError as exc:
            raise Unavailable("the answer is not from Kubernetes") from exc
        if not isinstance(found, dict):
            raise Unavailable("the answer is not from Kubernetes")
        return found

    def all(self, path: str) -> list[Row]:
        """Every page of a list."""
        found: list[Row] = []
        params = {"limit": _PAGE}
        while True:
            page = self.get(path, params)
            rows = page.get("items")
            if not isinstance(rows, list):
                if str(page.get("kind", "")).endswith("List"):
                    return found
                raise Unavailable("the answer is not from Kubernetes")
            found += [row for row in rows if isinstance(row, dict)]
            more = text(_dict(page.get("metadata")).get("continue"))
            if not more:
                return found
            if len(found) > _MOST:
                raise Unavailable("there are too many")
            params = {"limit": _PAGE, "continue": more}

    def nodes(self) -> list[Row]:
        try:
            return self.all(_NEEDED["nodes"][1])
        except Unavailable as exc:
            raise CollectorError(f"The nodes cannot be read: {exc}.") from exc


def connect(settings: dict, login: dict[str, str]) -> Client:
    return Client(settings["url"], login["token"], settings.get("certificate"))


def check(client: Client) -> tuple[list[tuple[str, int | None, str]], None]:
    found: list[tuple[str, int | None, str]] = [("Nodes", len(client.nodes()), "")]
    for what, path in _EXTRA.values():
        try:
            found.append((what, len(client.all(path)), ""))
        except Unavailable as exc:
            found.append((what, None, str(exc)))
    return found, None


def read(client: Client) -> Listing:
    listing = Listing(scopes={""})
    nodes = client.nodes()
    rows: dict[str, list[Row]] = {}
    for key, (what, path) in _EXTRA.items():
        try:
            rows[key] = client.all(path)
            listing.scopes.add(key)
        except Unavailable as exc:
            rows[key] = []
            # What it listed of these before is not gone.
            listing.silent.add(key)
            listing.problems.append(f"{what}: {exc}.")
    try:
        version = text(client.get("/version").get("gitVersion"))
    except Unavailable:
        version = ""
    pods: dict[str, list[Row]] = defaultdict(list)
    for pod in rows["pods"]:
        pods[text(_dict(pod.get("spec")).get("nodeName"))].append(pod)
    for node in nodes:
        name = _name(node)
        if name:
            listing.objects.append(_node(name, node, pods[name]))
    reached = _reached(rows["services"], rows["ingresses"])
    hidden = {"open_ports"} if listing.silent & {"services", "ingresses"} else set()
    for key in _KINDS:
        found = [_workload(key, row, reached, rows["pods"]) for row in rows[key]]
        for one in found:
            one.keep_fields |= hidden
        listing.objects += found
    running = sum(_dict(pod.get("status")).get("phase") == "Running" for pod in rows["pods"])
    listing.status = {
        "version": version,
        "pods": f"{running} running, {len(rows['pods'])} in all" if rows["pods"] else "",
        "volumes": str(len(rows["volumes"]) or ""),
    }
    return listing


# ---- what the answers mean ----


def _dict(value: object) -> Row:
    return value if isinstance(value, dict) else {}


def _list(value: object) -> list[Row]:
    return [one for one in value if isinstance(one, dict)] if isinstance(value, list) else []


def _name(row: Row) -> str:
    return text(_dict(row.get("metadata")).get("name"))


def _space(row: Row) -> str:
    return text(_dict(row.get("metadata")).get("namespace"))


def _bytes(raw: object) -> int:
    found = re.fullmatch(r"(\d+)([KMGT]i|[kMGT]?)", str(raw))
    return int(found[1]) * _UNITS[found[2]] if found else 0


def _node(name: str, row: Row, pods: list[Row]) -> Observed:
    about, status = _dict(row.get("metadata")), _dict(row.get("status"))
    info, most = _dict(status.get("nodeInfo")), _dict(status.get("capacity"))
    found = Observed(f"node:{name}", "device", name)
    # It does not say whether it is a computer or a virtual machine.
    found.unsure = True
    inside: dict[int, list[str]] = {4: [], 6: []}
    for one in _list(status.get("addresses")):
        if one.get("type") == "InternalIP":
            try:
                address = ipaddress.ip_address(text(one.get("address")))
            except ValueError:
                continue
            inside[address.version].append(str(address))
    memory = _bytes(most.get("memory"))
    found.fields = {
        "name": name,
        "device_type": "Server",
        "os": text(info.get("osImage")),
        "memory": size_text(memory),
        "ip_address": ", ".join(inside[4] or inside[6]),
        "cpus": str(most.get("cpu", "")),
    }
    if memory:
        found.sizes["memory"] = memory
    # Without one in the mainboard this is the ID of the installation, which clones share.
    ident = text(info.get("systemUUID"))
    if ident.replace("-", "").lower() != text(info.get("machineID")):
        found.identifiers = {("smbios", one) for one in id_orders(ident)}
    labels = _dict(about.get("labels"))
    roles = sorted(key[len(_ROLE) :] for key in labels if key.startswith(_ROLE))
    states = {one.get("type"): one.get("status") for one in _list(status.get("conditions"))}
    found.facts = [
        ("Role in the cluster", ", ".join(filter(None, roles)) or "Worker"),
        ("State", {"True": "Ready"}.get(states.get("Ready"), "Not ready")),
        ("Takes new work", "No" if _dict(row.get("spec")).get("unschedulable") else "Yes"),
        ("Version of Kubernetes", text(info.get("kubeletVersion"))),
        ("Runs containers with", text(info.get("containerRuntimeVersion")).replace("://", " ")),
        ("Kernel", text(info.get("kernelVersion"))),
        ("In the cluster since", text(about.get("creationTimestamp"))[:10]),
    ]
    rows = [
        (_name(pod), _space(pod), text(_dict(pod.get("status")).get("phase")), _images(pod))
        for pod in pods
    ]
    if rows:
        found.tables = [Table("Pods", ("Name", "Namespace", "State", "Images"), sorted(rows))]
    return found


def _images(pod: Row) -> str:
    boxes = _list(_dict(pod.get("spec")).get("containers"))
    return ", ".join(dict.fromkeys(containers.image_name(text(one.get("image"))) for one in boxes))


def _reached(services: list[Row], ingresses: list[Row]) -> list[tuple[str, Row, list[str]]]:
    """(namespace, the labels it goes to, where it is reached from outside)."""
    names: dict[tuple[str, str], set[str]] = defaultdict(set)
    for one in ingresses:
        for rule in _list(_dict(one.get("spec")).get("rules")):
            for path in _list(_dict(rule.get("http")).get("paths")):
                service = _dict(_dict(path.get("backend")).get("service"))
                names[_space(one), text(service.get("name"))].add(text(rule.get("host")))
    found = []
    for one in services:
        spec, places = _dict(one.get("spec")), names[_space(one), _name(one)] - {""}
        outside = _list(_dict(_dict(one.get("status")).get("loadBalancer")).get("ingress"))
        at = [text(place.get("ip")) or text(place.get("hostname")) for place in outside]
        for port in _list(spec.get("ports")):
            places |= {f"{place}:{port.get('port')}" for place in at if place}
            if port.get("nodePort") and spec.get("type") == "NodePort":
                places.add(f"port {port['nodePort']} of every node")
        if places and _dict(spec.get("selector")):
            found.append((_space(one), spec["selector"], sorted(places)))
    return found


def _digests(space: str, wanted: Row, pods: list[Row]) -> str:
    """The images that really run, by the newest of these pods that has started: a name such as
    "latest" stays the same while what it stands for does not."""
    own = [
        pod
        for pod in pods
        if _space(pod) == space
        and wanted.items() <= _dict(_dict(pod.get("metadata")).get("labels")).items()
    ]
    own.sort(key=lambda pod: text(_dict(pod.get("metadata")).get("creationTimestamp")))
    for pod in reversed(own):
        boxes = _list(_dict(pod.get("status")).get("containerStatuses"))
        boxes.sort(key=lambda box: text(box.get("name")))
        ids = [
            containers.image_id(text(box.get("imageID")).rpartition("@")[2].rpartition("//")[2])
            for box in boxes
        ]
        if ids and all(ids):
            return ", ".join(dict.fromkeys(ids))
    return ""


def _workload(
    key: str, row: Row, reached: list[tuple[str, Row, list[str]]], pods: list[Row]
) -> Observed:
    kind = _KINDS[key]
    spec, status = _dict(row.get("spec")), _dict(row.get("status"))
    name, space = _name(row), _space(row)
    template = _dict(spec.get("template"))
    if kind == "Cron job":
        template = _dict(_dict(_dict(spec.get("jobTemplate")).get("spec")).get("template"))
        ready = text(spec.get("schedule")) + (" (off)" if spec.get("suspend") else "")
    elif kind == "Daemon set":
        ready = f"{status.get('numberReady', 0)} of {status.get('desiredNumberScheduled', 0)}"
    else:
        ready = f"{status.get('readyReplicas', 0)} of {spec.get('replicas', 1)}"
    labels = _dict(_dict(template.get("metadata")).get("labels"))
    places = [
        place
        for where, wanted, at in reached
        if where == space and wanted.items() <= labels.items()
        for place in at
    ]
    found = Observed(f"{kind}:{space}/{name}", containers.KIND, name, scope=key)
    wanted = _dict(_dict(spec.get("selector")).get("matchLabels"))
    digests = _digests(space, wanted, pods) if wanted else ""
    found.fields = {
        "name": name,
        "container_type": kind,
        "project": space,
        "image": _images(template),
        "image_id": digests,
        "open_ports": ", ".join(dict.fromkeys(places)),
    }
    if not digests:
        found.keep_fields.add("image_id")
    about = _dict(row.get("metadata"))
    if ident := text(about.get("uid")):
        found.identifiers.add(("container", ident))
    found.installed = containers.day_in(text(about.get("creationTimestamp")))
    found.facts = [("Schedule" if kind == "Cron job" else "Ready", ready)]
    return found
