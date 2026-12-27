"""What every way of reading containers has in common: one container as a record of its own.

Each way names the same things in its own words. Here they become the same text whichever way
they were read, so that a container does not seem to change when it is read in another way. How
one was set up, such as its command and its environment, is never kept: passwords are in that.
"""

from __future__ import annotations

import datetime as dt
import ipaddress
import re
from collections.abc import Iterable
from dataclasses import dataclass, field
from typing import Any

from app.collectors.base import Observed
from app.collectors.values import text

KIND = "container"
# How the ID of each starts, by what runs it. What follows is its name: an update makes it anew
# with another ID of its own, but under the same name.
DOCKER = "container:docker:"
PODMAN = "container:podman:"
INCUS = "container:incus:"
APP = "container:app:"

_STATES = {
    "running": "Running",
    "paused": "Paused",
    "restarting": "Restarting",
    "exited": "Stopped",
    "stopped": "Stopped",
    "created": "Not started yet",
    "configured": "Not started yet",
    "initialized": "Not started yet",
    "frozen": "Paused",
    "dead": "Failed",
    "crashed": "Failed",
    "error": "Failed",
}
# Only then does it say which ports are open.
_UP = ("running", "paused")
_PROJECT = "com.docker.compose.project"
_ONE_OFF = "com.docker.compose.oneoff"
_TASK = "com.docker.swarm.task.name"
_KUBERNETES = "io.kubernetes.pod.name"
# The labels that anything here looks at. The others can hold anything.
LABELS = (_PROJECT, _ONE_OFF, _TASK, _KUBERNETES)
_FULL_ID = re.compile(r"[0-9a-f]{64}")
_SHORT_ID = re.compile(r"(sha256:)?([0-9a-f]{12})[0-9a-f]{0,52}")

# What Docker and Podman call a container that nobody gave a name, such as "boring_wozniak":
# one of these, and someone's surname. From the same list in both.
_ADJECTIVES = frozenset(
    """admiring adoring affectionate agitated amazing angry awesome beautiful blissful bold boring
    brave busy charming clever compassionate competent condescending confident cool cranky crazy
    dazzling determined distracted dreamy eager ecstatic elastic elated elegant eloquent epic
    exciting fervent festive flamboyant focused friendly frosty funny gallant gifted goofy gracious
    great happy hardcore heuristic hopeful hungry infallible inspiring intelligent interesting
    jolly jovial keen kind laughing loving lucid magical modest musing mystifying naughty nervous
    nice nifty nostalgic objective optimistic peaceful pedantic pensive practical priceless quirky
    quizzical recursing relaxed reverent romantic sad serene sharp silly sleepy stoic strange
    stupefied suspicious sweet tender thirsty trusting unruffled upbeat vibrant vigilant vigorous
    wizardly wonderful xenodochial youthful zealous zen""".split()
)
_MADE_UP = re.compile(r"([a-z]+)_[a-z]+\d?")
# And what "docker compose run" calls one, where its labels are not told.
_RUN = re.compile(r".+-run-[0-9a-f]{12}")


@dataclass
class Port:
    outside: int
    inside: int
    protocol: str = "tcp"
    address: str = ""


@dataclass
class Box:
    """One container, as the way that read it says it."""

    name: str
    id: str = ""
    image: str = ""
    image_id: str = ""
    # In the words of what runs it.
    state: str = ""
    ports: list[Port] = field(default_factory=list)
    project: str = ""
    made: dt.date | None = None
    labels: dict[str, str] = field(default_factory=dict)
    kind: str = "Container"
    version: str = ""
    # Where it runs, when that is one of several computers read as one.
    computer: str = ""


def _number(raw: object) -> int:
    try:
        return int(raw)  # type: ignore[call-overload]
    except (TypeError, ValueError):
        return 0


def day(seconds: object) -> dt.date | None:
    try:
        return dt.datetime.fromtimestamp(seconds, dt.UTC).date()  # type: ignore[arg-type]
    except (TypeError, ValueError, OverflowError, OSError):
        return None


def day_in(words: str) -> dt.date | None:
    """The day at the start of a text such as "2026-12-01 10:00:00 +0000 UTC"."""
    try:
        return dt.date.fromisoformat(words.strip()[:10].replace("/", "-"))
    except ValueError:
        return None


def state_words(state: str) -> str:
    return _STATES.get(state.lower(), state.capitalize())


def image_id(raw: str) -> str:
    found = _SHORT_ID.fullmatch(raw.strip().lower())
    return found[2] if found else ""


def image_name(raw: str) -> str:
    """Without what goes without saying. Empty when only the ID of the image is left, as of one
    that has given its name to a newer one."""
    name = raw.strip()
    if name.startswith("sha256:") or re.fullmatch(r"[0-9a-f]{12}|[0-9a-f]{64}", name):
        return ""
    name = name.split("@")[0]
    for usual in ("docker.io/library/", "docker.io/"):
        name = name.removeprefix(usual)
    return name


def _address(raw: str) -> str:
    """Empty for every address of the computer."""
    raw = raw.strip("[]")
    try:
        found = ipaddress.ip_address(raw)
    except ValueError:
        return ""
    if found.is_unspecified:
        return ""
    return f"[{found}]" if found.version == 6 else str(found)


def ports_words(ports: Iterable[Port]) -> str:
    """Those that can be reached from outside the container, such as "8080 to 80/tcp". Ports in a
    row are one."""
    lines = sorted(
        {
            (_address(one.address), one.protocol.lower() or "tcp", one.outside, one.inside)
            for one in ports
            if one.outside
        }
    )
    rows: list[list[Any]] = []
    for address, protocol, outside, inside in lines:
        last = rows[-1] if rows else None
        before = (last[3] + 1, last[5] + 1) if last else ()
        if last and last[:2] == [address, protocol] and before == (outside, inside):
            last[3], last[5] = outside, inside
        else:
            rows.append([address, protocol, outside, outside, inside, inside])

    def reach(first: int, last: int) -> str:
        return str(first) if first == last else f"{first}-{last}"

    rows.sort(key=lambda row: (row[2], row[0], row[1]))
    return ", ".join(
        f"{f'{address}:' if address else ''}{reach(a, b)} to {reach(c, d)}/{protocol}"
        for address, protocol, a, b, c, d in rows
    )


_PORT = re.compile(
    r"(?:(?P<address>.*):)?(?P<first>\d+)(?:-(?P<last>\d+))?->"
    r"(?P<inside>\d+)(?:-\d+)?/(?P<protocol>\w+)"
)
_MOST_PORTS = 2000


def ports_in(words: str) -> list[Port]:
    """The same from the text of a command: "0.0.0.0:9000-9002->9000-9002/tcp, :::53->53/udp"."""
    found = []
    for piece in words.split(","):
        one = _PORT.fullmatch(piece.strip())
        if one is None:
            continue
        first, inside = int(one["first"]), int(one["inside"])
        last = min(int(one["last"] or first), first + _MOST_PORTS)
        found += [
            Port(outside, inside + outside - first, one["protocol"], one["address"] or "")
            for outside in range(first, last + 1)
        ]
    return found


def ports_of(rows: object, *names: str) -> list[Port]:
    """The same from a list. ``names``: what it calls the address, the port outside, the one
    inside and the protocol."""
    address, outside, inside, protocol = names
    return [
        Port(
            _number(row.get(outside)),
            _number(row.get(inside)),
            text(row.get(protocol)) or "tcp",
            text(row.get(address)),
        )
        for row in (rows if isinstance(rows, list) else [])
        if isinstance(row, dict)
    ]


def of_docker(row: dict[str, Any]) -> Box:
    """One of the list that Docker's API gives, itself or through a program that passes it on."""
    given = row.get("Labels")
    labels = {
        key: text(value)
        for key, value in (given if isinstance(given, dict) else {}).items()
        if key in LABELS
    }
    names = [text(each).lstrip("/") for each in row.get("Names") or []]
    # A link gives it a second name with that of the other container in front.
    own = [name for name in names if "/" not in name]
    ident = text(row.get("Id"))
    return Box(
        name=next(iter(own or names), ident[:12]),
        id=ident,
        image=text(row.get("Image")),
        image_id=text(row.get("ImageID")),
        state=text(row.get("State")),
        ports=ports_of(row.get("Ports"), "IP", "PublicPort", "PrivatePort", "Type"),
        project=labels.get(_PROJECT, ""),
        made=day(row.get("Created")),
        labels=labels,
    )


def _made_up(box: Box) -> bool:
    if box.labels.get(_ONE_OFF, "").lower() == "true":
        return True  # "docker compose run" gives it a name of its own each time
    found = _MADE_UP.fullmatch(box.name)
    return bool(found and found[1] in _ADJECTIVES or _RUN.fullmatch(box.name))


def _newest_tasks(boxes: Iterable[Box]) -> list[Box]:
    """A Docker Swarm makes a container anew under another name for each task, and leaves the
    old ones. Of each task the one that runs is kept, under the name of the task."""
    kept: list[Box] = []
    tasks: dict[str, Box] = {}
    for box in boxes:
        name = box.labels.get(_TASK, "")
        if not name:
            kept.append(box)
            continue
        # "web.1.x7k…", or "agent.<node>.x7k…" for one on every node
        box.name = name.rpartition(".")[0] or name
        before = tasks.get(box.name)

        def order(one: Box) -> tuple[bool, dt.date]:
            return one.state.lower() in _UP, one.made or dt.date.min

        if before is None or order(box) > order(before):
            tasks[box.name] = box
    return kept + list(tasks.values())


def observe(
    boxes: Iterable[Box], prefix: str, *, scope: str = "", computer: str = ""
) -> list[Observed]:
    """The containers as records of their own. ``prefix``: how their IDs start."""
    found: dict[str, Observed] = {}
    for box in _newest_tasks(boxes):
        # Those of Kubernetes are listed by the cluster, and come and go with each pod.
        if not box.name or box.name.startswith("k8s_") or box.labels.get(_KUBERNETES):
            continue
        # This one only holds a pod of Podman together.
        if box.name.endswith("-infra") and (not box.image or "pause" in box.image):
            continue
        place = f"{box.computer}/" if box.computer else ""
        one = Observed(f"{prefix}{place}{box.name}", KIND, box.name, scope=scope)
        name = image_name(box.image)
        number = image_id(box.image_id) or image_id(box.image)
        one.fields = {
            "name": box.name,
            "container_type": box.kind,
            "computer": box.computer or computer,
            "project": box.project,
            "image": name or number,
            "image_id": number,
            "version": box.version,
            "open_ports": ports_words(box.ports),
        }
        if not name:
            # The name that it had is still what it was made from.
            one.fill_fields.add("image")
        if not number:
            one.keep_fields.add("image_id")
        if box.state.lower() not in _UP:
            one.keep_fields.add("open_ports")
            del one.fields["open_ports"]
        if _FULL_ID.fullmatch(box.id):
            one.identifiers.add(("container", box.id))
        one.facts = [("State", state_words(box.state))]
        one.installed = box.made
        one.passing = _made_up(box)
        found.setdefault(one.external_id, one)
    return list(found.values())
