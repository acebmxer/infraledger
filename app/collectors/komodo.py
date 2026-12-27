"""Komodo: the containers on every server that it manages.

Its API takes questions as a POST. Only the reading part of it is used, and a user with the right
to read is enough.
"""

from __future__ import annotations

from typing import Any

from app.collectors import containers, managers
from app.collectors.api import Talk
from app.collectors.managers import Place, Told, check, read
from app.collectors.values import text
from app.collectors.web import Unavailable, checked_token

__all__ = ["check", "connect", "read"]


def connect(settings: dict, login: dict[str, str]) -> managers.Client:
    headers = {
        "X-API-KEY": checked_token(login["username"].strip()),
        "X-API-SECRET": checked_token(login["password"].strip()),
    }
    return managers.Client("Komodo", settings, headers, _ask)


def _list(talk: Talk, question: str, **more: Any) -> list[dict[str, Any]]:
    found = talk.json(f"/read/{question}", method="POST", json=more)
    if not isinstance(found, list):
        raise Unavailable("the answer is not a list")
    return [row for row in found if isinstance(row, dict)]


def _ask(talk: Talk) -> Told:
    told = Told()
    up: dict[str, Place] = {}
    # Without the limit it gives only the first page.
    for row in _list(talk, "ListServers", limit=0):
        info = row.get("info") if isinstance(row.get("info"), dict) else {}
        place = Place(text(row.get("id")), text(row.get("name")))
        if not place.id:
            continue
        told.places.append(place)
        if info.get("state") == "Ok":
            up[place.id] = place
            place.boxes = []
    for row in _list(talk, "ListAllContainers", limit=0):
        place = up.get(text(row.get("server_id")))
        if place is None or place.boxes is None:
            continue
        place.boxes.append(
            containers.Box(
                name=text(row.get("name")),
                id=text(row.get("id")),
                image=text(row.get("image")),
                image_id=text(row.get("image_id")),
                state=text(row.get("state")),
                ports=containers.ports_of(
                    row.get("ports"), "IP", "PublicPort", "PrivatePort", "Type"
                ),
                project=text(row.get("compose_project")),
                made=containers.day(row.get("created")),
            )
        )
    for place in up.values():
        # A server whose Docker is stopped has an empty list too. A Docker that runs always has
        # networks, also without any container.
        if not place.boxes and not _list(talk, "ListDockerNetworks", server=place.id):
            place.boxes, place.why = None, "Docker does not answer there"
    try:
        about = talk.json("/read/GetVersion", method="POST", json={})
        told.version = text(about.get("version")) if isinstance(about, dict) else ""
    except Unavailable:
        pass
    return told
