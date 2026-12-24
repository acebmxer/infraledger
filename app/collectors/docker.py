"""The containers of a computer with Docker or Podman, over Docker's API.

Whoever reaches that API can do anything to the computer, and it knows no users that may only
read. So it is read through a proxy that lets only questions through (docs/docker.md). Only
the questions below are asked. How a container was set up is left out, because passwords are
often in that.
"""

from __future__ import annotations

import datetime as dt
from collections.abc import Mapping
from typing import Any

from app.collectors.api import NotThere, Talk
from app.collectors.base import CollectorError, Listing, Observed, Table
from app.collectors.values import size_text, text
from app.collectors.web import Unavailable, Web

SELF = "self"
PLAIN = 2375  # the port without TLS around it
_QUESTIONS = {
    "containers": ("Containers", "/containers/json", {"all": "true"}),
    "images": ("Images", "/images/json", {}),
    "networks": ("Networks", "/networks", {}),
    "volumes": ("Volumes", "/volumes", {}),
}


class Client:
    def __init__(self, settings: Mapping[str, Any], login: Mapping[str, str]) -> None:
        host, port = settings["host"], settings["port"]
        self.host = host
        self.where = host if port == PLAIN else f"{host} port {port}"
        scheme = "http" if port == PLAIN else "https"
        self._url = f"{scheme}://{f'[{host}]' if ':' in host else host}:{port}"
        self._certificate, self._login = settings.get("certificate"), login
        self._found: dict[str, Any] | None = None
        self.failed: dict[str, str] = {}

    def __enter__(self) -> Client:
        return self

    def __exit__(self, *_: object) -> None:
        pass

    def fetch(self) -> dict[str, Any]:
        """Every answer. Asked only once, however often this is called."""
        if self._found is None:
            if self._login and self._url.startswith("http:"):
                raise CollectorError(
                    f"The login would go to {self.where} unencrypted. Use a port with HTTPS, or "
                    "read it without a login."
                )
            web = Web(self._url, {}, self._certificate)
            try:
                self._found = self._fetch(web)
            except Unavailable as exc:
                raise CollectorError(
                    f"{self.where} does not answer as Docker does: {exc}. Check the port, and "
                    "that the proxy allows INFO."
                ) from exc
            finally:
                web.close()
        return self._found

    def _fetch(self, web: Web) -> dict[str, Any]:
        talk = Talk(self.where, web, "the API of Docker")
        if self._login:
            talk.basic(self._login)
        info = talk.json("/info")
        if not isinstance(info, dict) or "Containers" not in info:
            raise Unavailable("the answer is not what its API gives")
        found = {"info": info}
        for key, (what, path, params) in _QUESTIONS.items():
            try:
                answer = talk.json(path, params)
                answer = answer.get("Volumes") if isinstance(answer, dict) else answer
                found[key] = [row for row in answer or [] if isinstance(row, dict)]
            except NotThere:
                self.failed[what] = "the proxy does not allow it"
            except Unavailable as exc:
                denied = "may not read" in str(exc)
                self.failed[what] = "the proxy does not allow it" if denied else str(exc)
        return found


def connect(settings: dict, login: dict[str, str]) -> Client:
    return Client(settings, login)


def check(client: Client) -> tuple[list[tuple[str, int | None, str]], None]:
    found = client.fetch()
    return [
        ("System", 1, ""),
        *(
            (what, None, client.failed[what])
            if what in client.failed
            else (what, len(found[key]), "")
            for key, (what, _, _) in _QUESTIONS.items()
        ),
    ], None


def read(client: Client) -> Listing:
    found = client.fetch()
    listing = Listing([_observe(client.host, found)], scopes={""})
    # Without its containers it is not worth much, while the rest only adds to them.
    listing.problems = [
        f"{what}: {why}." for what, why in client.failed.items() if what == "Containers"
    ]
    listing.complete = not listing.problems
    return listing


# ---- what the answers mean ----


def _day(value: object) -> str:
    try:
        return dt.datetime.fromtimestamp(value, dt.UTC).date().isoformat()
    except (TypeError, ValueError, OverflowError, OSError):
        return ""


def _image(row: dict[str, Any]) -> str:
    name = text(row.get("Image"))
    # Of an image that has another name by now, only the ID is left.
    return name.removeprefix("sha256:")[:12] if name.startswith("sha256:") else name.split("@")[0]


def _ports(row: dict[str, Any]) -> str:
    """Those that can be reached from outside."""
    found = set()
    for port in row.get("Ports") or []:
        if port.get("PublicPort"):
            inside = f"{port.get('PrivatePort')}/{port.get('Type', 'tcp')}"
            found.add((port["PublicPort"], f"{port['PublicPort']} to {inside}"))
    return ", ".join(words for _, words in sorted(found))


def _observe(host: str, found: dict[str, Any]) -> Observed:
    info = found["info"]
    name = text(info.get("Name")) or host
    one = Observed(SELF, "device", name)
    podman = "podman" in str(info.get("ServerVersion", "")).lower() or "BuildahVersion" in info
    memory = info.get("MemTotal")
    one.fields = {
        "name": name,
        # As little as this says: any other way knows better.
        "device_type": "Computer",
        "os": text(info.get("OperatingSystem")),
        "memory": size_text(memory),
    }
    if isinstance(memory, int) and memory > 0:
        one.sizes["memory"] = memory
    swarm = info.get("Swarm") if isinstance(info.get("Swarm"), dict) else {}
    one.facts = [
        ("Runs containers with", "Podman" if podman else "Docker"),
        ("Version of it", text(info.get("ServerVersion"))),
        ("Kernel", text(info.get("KernelVersion"))),
        ("Storage driver", text(info.get("Driver"))),
        ("Docker Swarm", "Yes" if swarm.get("LocalNodeState") == "active" else ""),
    ]
    containers = []
    for row in found.get("containers", []):
        labels = row.get("Labels") if isinstance(row.get("Labels"), dict) else {}
        names = [text(each).lstrip("/") for each in row.get("Names") or []]
        containers.append(
            (
                names[0] if names else text(row.get("Id"))[:12],
                _image(row),
                text(row.get("State")).capitalize(),
                _ports(row),
                text(labels.get("com.docker.compose.project")),
                _day(row.get("Created")),
            )
        )
    images = [
        (tag, size_text(row.get("Size")), _day(row.get("Created")))
        for row in found.get("images", [])
        for tag in row.get("RepoTags") or ["Without a name"]
    ]
    networks = []
    for row in found.get("networks", []):
        ranges = (row.get("IPAM") or {}).get("Config") or []
        subnets = [text(each.get("Subnet")) for each in ranges if isinstance(each, dict)]
        networks.append((text(row.get("Name")), text(row.get("Driver")), ", ".join(subnets)))
    volumes = [(text(row.get("Name")), text(row.get("Driver"))) for row in found.get("volumes", [])]
    columns = ("Name", "Image", "State", "Ports", "Project", "Made")
    tables = [
        Table("Containers", columns, sorted(containers)),
        Table("Images", ("Image", "Size", "Made"), sorted(images)),
        Table("Networks of containers", ("Name", "Driver", "Subnet"), sorted(networks)),
        Table("Volumes of containers", ("Name", "Driver"), sorted(volumes)),
    ]
    one.tables = [table for table in tables if table.rows]
    return one
