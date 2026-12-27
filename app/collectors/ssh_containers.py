"""The containers of a computer that is read over SSH: of Docker, Podman and Incus.

Whoever may use Docker, or Incus, can do anything to the computer, so the user that signs in is
given no such right. A rule for sudo allows exactly the commands below, each of which only lists
(docs/ssh.md). They print named details and nothing else: no environment, no command and no
settings, since passwords are often in those.

Podman has containers for each user apart. Those of root are read like those of Docker, and those
of another user as that user.
"""

from __future__ import annotations

import re
import shlex
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field

from app.collectors import containers
from app.collectors.base import Listing, Observed

DOCKER, PODMAN, INCUS = "docker", "podman", "incus"
_NAMES = {DOCKER: "Docker", PODMAN: "Podman", INCUS: "Incus"}
_PREFIXES = {DOCKER: containers.DOCKER, PODMAN: containers.PODMAN, INCUS: containers.INCUS}

_DOCKER_PARTS = (
    "ID",
    "Names",
    "Image",
    "State",
    "Ports",
    "CreatedAt",
    'Label "com.docker.compose.project"',
    'Label "com.docker.compose.oneoff"',
    'Label "com.docker.swarm.task.name"',
    'Label "io.kubernetes.pod.name"',
)
_PODMAN_PARTS = (
    "ID",
    "Names",
    "Image",
    "ImageID",
    "State",
    "Ports",
    "CreatedAt",
    "PodName",
    "IsInfra",
    'Label "com.docker.compose.project"',
    'Label "io.podman.compose.project"',
    'Label "com.docker.compose.oneoff"',
)


def docker_parts() -> tuple[str, ...]:
    """What docker_list() reads, in its order."""
    return _DOCKER_PARTS


def _format(parts: tuple[str, ...]) -> str:
    return "'" + "|".join(f"{{{{.{part}}}}}" for part in parts) + "'"


# What follows the name of the program. Must stay word for word what docs/ssh.md allows for sudo.
DOCKER_LIST = f"ps --all --no-trunc --format {_format(_DOCKER_PARTS)}"
DOCKER_IMAGES = (
    "image ls --all --digests --no-trunc --format '{{.ID}}|{{.Repository}}:{{.Tag}}|{{.Digest}}'"
)
PODMAN_LIST = f"ps --all --no-trunc --format {_format(_PODMAN_PARTS)}"
INCUS_LIST = (
    "--force-local list --all-projects --format csv "
    "--columns nstec,volatile.uuid,image.os,image.release,volatile.base_image"
)

# Which of the programs are there and where, who asks, what may be read without sudo, and where
# Podman was ever used. Podman makes its own folders when it is asked before that. Where "docker"
# is only another name for Podman, that is a small script. A Synology and a QNAP keep Docker in a
# folder that this shell may not look in by itself.
LOOK = (
    "for p in docker podman incus; do x=$(command -v $p || ls /usr/local/bin/$p "
    '/share/*/.qpkg/container-station/bin/$p 2>/dev/null | head -n 1); [ -n "$x" ] || continue; '
    '[ $p = docker ] && [ "$(wc -c < "$x")" -lt 5000 ] && grep -q podman "$x" && continue; '
    'echo "program $p $x"; done; echo "user $(id -u) $(id -un)"; '
    '[ -w /var/run/docker.sock ] && echo "open docker"; '
    '[ -w /var/lib/incus/unix.socket ] && echo "open incus"; '
    "[ -d /var/lib/containers/storage ] && echo 'podman root'; "
    '[ -d "$HOME/.local/share/containers/storage" ] && echo "podman $(id -un)"; '
    '[ "$(id -u)" = 0 ] && getent passwd | while IFS=: read -r n _ _ _ _ h _; do '
    '[ -d "$h/.local/share/containers/storage" ] && echo "podman $n"; done; true'
)
# Whose Podman the rule for sudo lets it ask, besides that of root.
_RULES = "sudo -n -l"
_RULE = re.compile(r"^\s*\((?P<user>[A-Za-z_][\w.-]*)\) NOPASSWD: .*/podman ps --all ")
_USER = re.compile(r"[A-Za-z_][\w.-]*\$?")
_PATH = re.compile(r"/[\w./+-]+")
_AWAY = 9

# (what it printed, how it ended)
Said = tuple[str, int]
Run = Callable[[str], Awaitable[Said]]


@dataclass
class Told:
    """What one of the programs listed, for one user."""

    program: str
    user: str = ""
    # None: it could not be listed.
    found: list[Observed] | None = None

    @property
    def what(self) -> str:
        return f"Containers of {_NAMES[self.program]}" + (f", {self.user}" if self.user else "")


@dataclass
class Containers:
    """All that a computer told of its containers."""

    told: list[Told] = field(default_factory=list)
    # Whether it could be found out which programs there are.
    known: bool = True

    def objects(self) -> list[Observed]:
        found: dict[str, Observed] = {}
        for one in self.told:
            for box in one.found or ():
                # Two users can each have one of this name.
                if box.external_id in found:
                    box.external_id += f"@{one.user}"
                found[box.external_id] = box
        return list(found.values())

    def put_in(self, listing: Listing) -> None:
        listing.objects += self.objects()
        if not self.known:
            listing.unread |= set(_PREFIXES.values())
            return
        listing.unread |= {_PREFIXES[one.program] for one in self.told if one.found is None}
        listing.whole |= set(_PREFIXES.values()) - listing.unread

    def hidden(self) -> str:
        """What it has and did not show, in words."""
        names = [one.what.removeprefix("Containers of ") for one in self.told if one.found is None]
        return ", ".join(dict.fromkeys(names))


async def read(run: Run) -> Containers:
    """``run`` runs one command in a shell."""
    words, status = await run(LOOK)
    if status:
        return Containers(known=False)
    lines = [line.split(" ") for line in words.splitlines()]
    paths = {line[1]: line[2] for line in lines if line[0] == "program" and len(line) == 3}
    paths = {name: path for name, path in paths.items() if _PATH.fullmatch(path)}
    me, name = next(((one[1], one[2]) for one in lines if one[0] == "user" and one[2:]), ("", ""))
    opened = {line[1] for line in lines if line[0] == "open" and line[1:]}
    stores = [line[1] for line in lines if line[0] == "podman" and line[1:]]
    root = me == "0"

    def line(program: str, rest: str, *, free: bool = False) -> str:
        # In the folder / because another user may not go into that of this one.
        sudo = "" if root or free else "sudo -n "
        return f"cd /; {sudo}{paths[program]} {rest}"

    found = Containers()
    if DOCKER in paths:
        free = DOCKER in opened
        told = Told(DOCKER)
        found.told.append(told)
        words, status = await run(line(DOCKER, DOCKER_LIST, free=free))
        if status == 0:
            images, _ = await run(line(DOCKER, DOCKER_IMAGES, free=free))
            told.found = docker_list(words, images)
    if PODMAN in paths:
        if "root" in stores:
            words, status = await run(line(PODMAN, PODMAN_LIST))
            found.told.append(Told(PODMAN, "", None if status else _podman(words, "")))
        others = [user for user in stores if user != "root"]
        if not root:
            rules, _ = await run(_RULES)
            others += [one["user"] for one in map(_RULE.match, rules.splitlines()) if one]
        for user in dict.fromkeys(others):
            if user == "root" or not _USER.fullmatch(user):
                continue
            words, status = await run(_as(user, name, root, f"{paths[PODMAN]} {PODMAN_LIST}"))
            found.told.append(Told(PODMAN, user, None if status else _podman(words, user)))
    if INCUS in paths:
        words, status = await run(line(INCUS, INCUS_LIST, free=INCUS in opened))
        found.told.append(Told(INCUS, "", None if status else _incus(words)))
    return found


def _as(user: str, me: str, root: bool, command: str) -> str:
    """As another user, and only while something of that user runs: without the folder that is
    there then, Podman would start over in another one."""
    who = shlex.quote(user)
    place = f'd=/run/user/$(id -u {who}); [ -d "$d" ] || exit {_AWAY}; cd /; '
    if user == me:
        return f'{place}XDG_RUNTIME_DIR="$d" {command}'
    if root:
        return f'{place}runuser -u {who} -- env XDG_RUNTIME_DIR="$d" {command}'
    return f"{place}sudo -n -u {who} {command}"


# ---- what they print ----


def _rows(words: str, number: int) -> list[list[str]]:
    rows = [line.strip().split("|") for line in words.splitlines()]
    return [row for row in rows if len(row) == number]


def docker_list(words: str, images: str) -> list[Observed]:
    """What Docker's own program prints. ``images`` has the ID behind each name, which the list of
    containers does not."""
    ids: dict[str, str] = {}
    for number, name, digest in _rows(images, 3):
        ids[name] = number
        if digest != "<none>":
            ids[digest] = number
    boxes = []
    for number, names, image, state, ports, made, *labels in _rows(words, len(_DOCKER_PARTS)):
        own = [name for name in names.split(",") if "/" not in name]
        name, _, digest = image.partition("@")
        boxes.append(
            containers.Box(
                name=(own or [names])[0],
                id=number,
                image=image,
                image_id=ids.get(digest) or ids.get(name) or ids.get(f"{name}:latest", ""),
                state=state,
                ports=containers.ports_in(ports),
                project=labels[0],
                made=containers.day_in(made),
                labels=dict(zip(containers.LABELS, labels, strict=True)),
            )
        )
    return containers.observe(boxes, containers.DOCKER)


def _podman(words: str, user: str) -> list[Observed]:
    boxes = []
    for row in _rows(words, len(_PODMAN_PARTS)):
        number, name, image, image_id, state, ports, made, pod, infra, *labels = row
        if infra == "true":
            continue  # it only holds a pod together
        boxes.append(
            containers.Box(
                name=name.split(",")[0],
                id=number,
                image=image,
                image_id=image_id,
                state=state,
                ports=containers.ports_in(ports),
                project=labels[0] or labels[1] or pod,
                made=containers.day_in(made),
                labels={containers.LABELS[1]: labels[2]},
            )
        )
    found = containers.observe(boxes, containers.PODMAN)
    for one in found:
        one.facts.append(("Of the user", user))
    return found


def _incus(words: str) -> list[Observed]:
    """Its containers. A virtual machine is none, though Incus runs those too."""
    found: list[Observed] = []
    for line in words.splitlines():
        row = line.strip().split(",")
        if len(row) != 9 or row[2] not in ("CONTAINER", "CONTAINER (APP)"):
            continue
        name, state, _, project, made, number, system, release, image = row
        box = containers.Box(
            name=name,
            image=f"{system} {release}".strip(),
            image_id=image,
            state=state,
            project=project,
            made=containers.day_in(made),
            kind="Incus container",
        )
        for one in containers.observe([box], f"{containers.INCUS}{project}/"):
            one.passing = False  # its made-up names are of another kind
            # It lists no ports: its containers have an address of their own.
            one.keep_fields.discard("open_ports")
            if not box.image:
                one.fields.pop("image")
            if number:
                one.identifiers.add(("container", number))
            found.append(one)
    return found
