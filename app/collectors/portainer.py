"""Portainer: the containers on every computer that it manages with Docker or Podman.

Its free edition has no key that may only look: one that sees every container can also change
them. Only the questions below are asked, each a GET.
"""

from __future__ import annotations

from typing import Any

from app.collectors import containers, managers
from app.collectors.api import NotThere, Talk
from app.collectors.managers import Place, Told, check, read
from app.collectors.values import text
from app.collectors.web import Unavailable, checked_token

__all__ = ["check", "connect", "read"]

# The kinds of environment that are a computer with containers: reached over Docker's API, by an
# agent, and by an agent that calls in itself. The others are Azure and Kubernetes.
_DOCKER = (1, 2, 4)
_DOWN = 2


def connect(settings: dict, login: dict[str, str]) -> managers.Client:
    key = checked_token(login["token"].strip())
    return managers.Client("Portainer", settings, {"X-API-Key": key}, _ask)


def _rows(found: object) -> list[dict[str, Any]]:
    if not isinstance(found, list):
        raise Unavailable("the answer is not a list")
    return [row for row in found if isinstance(row, dict)]


def _ask(talk: Talk) -> Told:
    environments = _rows(talk.json("/api/endpoints", {"excludeSnapshots": "true"}))
    told = Told()
    for row in environments:
        if row.get("Type") not in _DOCKER:
            continue
        place = Place(str(row.get("Id")), text(row.get("Name")) or f"Environment {row.get('Id')}")
        told.places.append(place)
        if row.get("Status") == _DOWN:
            continue
        path = f"/api/endpoints/{place.id}/docker/containers/json"
        managers.listed(place, lambda path=path: _boxes(_rows(talk.json(path, {"all": "true"}))))
    try:
        about = talk.json("/api/system/status")
        told.version = text(about.get("Version")) if isinstance(about, dict) else ""
    except (NotThere, Unavailable):
        pass
    return told


def _boxes(rows: list[dict[str, Any]]) -> list[containers.Box]:
    found = []
    for row in rows:
        box = containers.of_docker(row)
        # Of a Docker Swarm, an agent lists the containers of every computer in it.
        extra = row.get("Portainer")
        agent = extra.get("Agent") if isinstance(extra, dict) else None
        box.computer = text(agent.get("NodeName")) if isinstance(agent, dict) else ""
        found.append(box)
    return found
