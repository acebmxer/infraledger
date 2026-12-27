"""The containers of a Windows computer with Docker, over WinRM.

Windows keeps no list of them that can be asked for, so this runs the program docker there, with
the two commands below and no others. Only an administrator may run a program over WinRM, so this
is a way of its own with a login of its own: the other questions to Windows (winrm.py) run
nothing and need no such login.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from app.collectors import containers
from app.collectors.base import CollectorError, Listing, Observed
from app.collectors.ssh_containers import docker_list, docker_parts
from app.collectors.values import id_orders
from app.collectors.web import Unavailable
from app.collectors.winrm_client import PLAIN, NotAllowed, Session

SELF = "self"
# In what this passes on, " ends the text and ` is a quote inside it. Nothing of it is typed by
# anyone.
_PARTS = "|".join(f"{{{{.{part}}}}}" for part in docker_parts()).replace('"', "`")
_LIST = f'docker ps --all --no-trunc --format "{_PARTS}"'
_IMAGES = (
    "docker image ls --all --digests --no-trunc "
    '--format "{{.ID}}|{{.Repository}}:{{.Tag}}|{{.Digest}}"'
)
_NAME = "SELECT Name,DNSHostName FROM Win32_ComputerSystem"
_IDENT = "SELECT UUID FROM Win32_ComputerSystemProduct"


class Client:
    def __init__(self, settings: Mapping[str, Any], login: Mapping[str, str]) -> None:
        host, port = settings["host"], settings["port"]
        self.where = host if port == PLAIN else f"{host} port {port}"
        self._how = (
            *(host, port, login["username"], login["password"], settings.get("certificate")),
            settings.get("only_kerberos", False),
        )
        self.signed_in = ""
        self._found: tuple[Observed, list[Observed]] | None = None

    def __enter__(self) -> Client:
        return self

    def __exit__(self, *_: object) -> None:
        pass

    def fetch(self) -> tuple[Observed, list[Observed]]:
        """The computer and its containers. Asked only once, however often this is called."""
        if self._found is None:
            with Session(*self._how) as session:
                self.signed_in = session.signed_in
                try:
                    self._found = _ask(session)
                except NotAllowed as exc:
                    raise CollectorError(
                        f"{self.where} lets only an administrator list its containers over WinRM, "
                        "and this login is none."
                    ) from exc
                except Unavailable as exc:
                    raise CollectorError(
                        f"The containers of {self.where} could not be listed: {exc}."
                    ) from exc
        return self._found


def _ask(session: Session) -> tuple[Observed, list[Observed]]:
    rows = session.query(_NAME)
    about = rows[0] if rows else {}
    name = str(about.get("DNSHostName") or about.get("Name") or session.where)
    # It is asked for little here, so what it is, another way knows better.
    one = Observed(SELF, "device", name, unsure=True)
    one.fields = {"name": name, "device_type": "Computer", "os": "Windows"}
    for row in session.query(_IDENT)[:1]:
        one.identifiers = {("smbios", value) for value in id_orders(str(row.get("UUID", "")))}
    one.facts = [("Runs containers with", "Docker")]
    words, status = session.run(_LIST)
    if status:
        raise Unavailable("Docker is not there, or it is not running")
    images, _ = session.run(_IMAGES)
    return one, docker_list(words, images)


def connect(settings: dict, login: dict[str, str]) -> Client:
    return Client(settings, login)


def check(client: Client) -> tuple[list[tuple[str, int | str | None, str]], None]:
    _, boxes = client.fetch()
    return [("Containers", len(boxes), ""), ("Sign-in", client.signed_in, "")], None


def read(client: Client) -> Listing:
    one, boxes = client.fetch()
    return Listing([one, *boxes], scopes={""}, whole={containers.DOCKER})
