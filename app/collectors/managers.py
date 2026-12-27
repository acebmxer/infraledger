"""What the programs that manage containers on several computers have in common.

One source reads all the computers that such a program looks after, with one key for its API.
Only lists are asked for. Each container belongs to a place, as every one of them has its own
word for it: an environment, or a server. A place that does not answer says nothing about its
containers, so those stay as they were.
"""

from __future__ import annotations

from collections.abc import Callable, Mapping
from dataclasses import dataclass, field

from app.collectors import containers
from app.collectors.api import Talk
from app.collectors.base import CollectorError, Listing, Refused
from app.collectors.containers import Box
from app.collectors.tls import NotTrusted
from app.collectors.web import Unavailable, Web


@dataclass
class Place:
    """One computer, as the program that manages it knows it."""

    id: str
    name: str
    # None: it could not be listed.
    boxes: list[Box] | None = None
    # Why, or empty when it is only switched off or out of reach.
    why: str = ""


@dataclass
class Told:
    places: list[Place] = field(default_factory=list)
    version: str = ""


class Client:
    def __init__(
        self,
        name: str,
        settings: Mapping[str, str],
        headers: dict[str, str],
        ask: Callable[[Talk], Told],
    ) -> None:
        """``ask`` puts the questions of this program."""
        self.name, self._ask = name, ask
        self._url = settings["url"]
        self._web = Web(self._url, headers, settings.get("certificate"))
        self._told: Told | None = None

    def __enter__(self) -> Client:
        return self

    def __exit__(self, *_: object) -> None:
        self._web.close()

    def fetch(self) -> Told:
        """Every answer. Asked only once, however often this is called."""
        if self._told is None:
            try:
                self._told = self._ask(Talk(self._url, self._web, f"the API of {self.name}"))
            except Unavailable as exc:
                raise CollectorError(
                    f"{self._url} does not answer as {self.name} does: {exc}. Check the address, "
                    "and what the key may read."
                ) from exc
        return self._told


def listed(place: Place, ask: Callable[[], list[Box]]) -> Place:
    """The place with its containers, or with why these could not be listed."""
    try:
        place.boxes = ask()
    except (Refused, NotTrusted):
        raise
    except (Unavailable, CollectorError) as exc:
        place.why = str(exc).rstrip(".")
    return place


def check(client: Client) -> tuple[list[tuple[str, int | None, str]], None]:
    told = client.fetch()
    found: list[tuple[str, int | None, str]] = [("Computers", len(told.places), "")]
    for one in told.places:
        if one.boxes is None:
            found.append((f"Containers on {one.name}", None, one.why or "it does not answer now"))
        else:
            found.append((f"Containers on {one.name}", len(one.boxes), ""))
    return found, None


def read(client: Client) -> Listing:
    told = client.fetch()
    listing = Listing()
    for one in told.places:
        if one.boxes is None:
            listing.silent.add(one.id)
            if one.why:
                listing.problems.append(f"{one.name}: {one.why}.")
            continue
        listing.scopes.add(one.id)
        listing.objects += containers.observe(
            one.boxes, f"container:{one.id}:", scope=one.id, computer=one.name
        )
    away = [one.name for one in told.places if one.boxes is None]
    listing.status = {
        "version": told.version,
        "computers": str(len(told.places)),
        "offline": ", ".join(away),
    }
    return listing
