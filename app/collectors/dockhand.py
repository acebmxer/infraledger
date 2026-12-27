"""Dockhand: the containers in every environment that it manages.

Its free edition has no user that may only look: whoever has a key can also change containers.
Only the questions below are asked, each a GET.
"""

from __future__ import annotations

from typing import Any

from app.collectors import containers, managers
from app.collectors.api import Talk
from app.collectors.managers import Place, Told, check, read
from app.collectors.values import text
from app.collectors.web import Unavailable, checked_token

__all__ = ["check", "connect", "read"]

# How it says that an empty list is not a computer without containers.
_AWAY = "x-dockhand-env-error"


def connect(settings: dict, login: dict[str, str]) -> managers.Client:
    key = checked_token(login["token"].strip())
    return managers.Client("Dockhand", settings, {"Authorization": f"Bearer {key}"}, _ask)


def _rows(found: object) -> list[dict[str, Any]]:
    if not isinstance(found, list):
        raise Unavailable("the answer is not a list")
    return [row for row in found if isinstance(row, dict)]


def _ask(talk: Talk) -> Told:
    told = Told()
    for row in _rows(talk.json("/api/environments")):
        place = Place(str(row.get("id")), text(row.get("name")) or f"Environment {row.get('id')}")
        told.places.append(place)
        try:
            answer = talk.ask("/api/containers", {"env": place.id, "all": "true"})
            if not answer.headers.get(_AWAY):
                place.boxes = _boxes(_rows(talk.json_of(answer)))
        except Unavailable as exc:
            place.why = str(exc)
    return told


def _boxes(rows: list[dict[str, Any]]) -> list[containers.Box]:
    # The answer of Docker, with other names for some of it.
    return [
        containers.of_docker(
            {
                "Id": row.get("id"),
                "Names": [row.get("name")],
                "Image": row.get("image"),
                "ImageID": row.get("imageId"),
                "State": row.get("state"),
                "Ports": row.get("ports"),
                "Labels": row.get("labels"),
                "Created": row.get("created"),
            }
        )
        for row in rows
    ]
