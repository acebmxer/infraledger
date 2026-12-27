"""Arcane: the containers in every environment that it manages.

A key with a role that may only list environments and containers is enough. Only the questions
below are asked, each a GET.
"""

from __future__ import annotations

from collections.abc import Mapping
from types import MappingProxyType
from typing import Any

from app.collectors import containers, managers
from app.collectors.api import NotThere, Talk
from app.collectors.managers import Place, Told, check, read
from app.collectors.values import text
from app.collectors.web import Unavailable, checked_token

__all__ = ["check", "connect", "read"]

Row = dict[str, Any]
# What a computer is called there: since version 3, and before that.
_PLACES = ("/api/agents", "/api/environments")
# Without these it leaves out Arcane itself, and what a label tells it to hide.
_EVERY = {"includeInternal": "true", "includeHidden": "true"}
_PAGE = 100
_MOST = 20_000


def connect(settings: dict, login: dict[str, str]) -> managers.Client:
    key = checked_token(login["token"].strip())
    return managers.Client("Arcane", settings, {"X-API-Key": key}, _ask)


def _all(talk: Talk, path: str, more: Mapping[str, str] = MappingProxyType({})) -> list[Row]:
    """Every page of a list."""
    found: list[Row] = []
    while len(found) < _MOST:
        page = talk.json(path, {**more, "start": str(len(found)), "limit": str(_PAGE)})
        rows = page.get("data") if isinstance(page, dict) else None
        if not isinstance(rows, list):
            raise Unavailable("the answer is not a list")
        found += [row for row in rows if isinstance(row, dict)]
        about = page.get("pagination")
        total = about.get("totalItems") if isinstance(about, dict) else 0
        if not rows or not isinstance(total, int) or len(found) >= total:
            return found
    raise Unavailable("there are too many")


def _places(talk: Talk) -> tuple[str, list[Row]]:
    new, old = _PLACES
    try:
        return new, _all(talk, new)
    except NotThere:
        return old, _all(talk, old)


def _ask(talk: Talk) -> Told:
    told = Told()
    base, rows = _places(talk)
    for row in rows:
        if row.get("localDockerEnabled") is False:
            continue  # it was told to leave the computer that it runs on alone
        place = Place(text(row.get("id")), text(row.get("name")) or f"Environment {row.get('id')}")
        told.places.append(place)
        if row.get("status") != "online" or row.get("enabled") is False:
            continue
        path = f"{base}/{place.id}/containers"
        managers.listed(place, lambda path=path: _boxes(_all(talk, path, _EVERY)))
    try:
        about = talk.json("/api/version")
        told.version = text(about.get("currentVersion")) if isinstance(about, dict) else ""
    except Unavailable:
        pass
    return told


def _boxes(rows: list[Row]) -> list[containers.Box]:
    found = []
    for row in rows:
        box = containers.of_docker(
            {
                "Id": row.get("id"),
                "Names": row.get("names"),
                "Image": row.get("image"),
                "ImageID": row.get("imageId"),
                "State": row.get("state"),
                "Labels": row.get("labels"),
                "Created": row.get("created"),
            }
        )
        box.ports = containers.ports_of(row.get("ports"), "ip", "publicPort", "privatePort", "type")
        found.append(box)
    return found
