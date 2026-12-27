"""An Unraid server over its own API (Unraid 7.2 and newer, or with the plugin Unraid Connect).

A key with the role that may only look is enough. The API is GraphQL, which takes every question
as a POST: the two below are all that is ever sent.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from app.collectors import containers
from app.collectors.api import Talk
from app.collectors.base import CollectorError, Listing, Observed, Part, Refused
from app.collectors.values import (
    id_orders,
    mac,
    real,
    serial_key,
    size_text,
    tells_apart,
    text,
)
from app.collectors.web import Unavailable, Web, checked_token

SELF = "self"
_SYSTEM = """query {
  info {
    os { hostname kernel }
    system { manufacturer model serial uuid virtual }
    baseboard { manufacturer model serial }
    cpu { manufacturer brand cores threads }
    memory { layout { size } }
    versions { core { unraid } }
    networkInterfaces { name macAddress ipAddress virtual internal }
  }
}"""
_CONTAINERS = """query {
  docker {
    containers {
      id names image imageId created state labels
      ports { ip privatePort publicPort type }
    }
  }
}"""


def _dict(value: object) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _rows(value: object) -> list[dict[str, Any]]:
    return [one for one in value if isinstance(one, dict)] if isinstance(value, list) else []


class Client:
    def __init__(self, settings: Mapping[str, Any], login: Mapping[str, str]) -> None:
        host, port = settings["host"], settings["port"]
        self.host = host
        self.where = host if port == 443 else f"{host} port {port}"
        self._url = f"https://{f'[{host}]' if ':' in host else host}:{port}"
        self._certificate = settings.get("certificate")
        self._headers = {"x-api-key": checked_token(login["token"].strip())}
        self._found: tuple[dict[str, Any], list[dict[str, Any]] | None] | None = None
        # Why the containers could not be listed.
        self.failed = ""

    def __enter__(self) -> Client:
        return self

    def __exit__(self, *_: object) -> None:
        pass

    def fetch(self) -> tuple[dict[str, Any], list[dict[str, Any]] | None]:
        """What it says of itself, and its containers or None. Asked only once."""
        if self._found is None:
            web = Web(self._url, self._headers, self._certificate)
            try:
                talk = Talk(self.where, web, "the API of Unraid")
                info = _dict(self._ask(talk, _SYSTEM).get("info"))
                if not info:
                    raise Unavailable("the answer is not what its API gives")
                try:
                    boxes = _dict(self._ask(talk, _CONTAINERS).get("docker")).get("containers")
                    rows = _rows(boxes) if isinstance(boxes, list) else None
                    self.failed = "" if rows is not None else "Docker is turned off there"
                except Unavailable as exc:
                    rows, self.failed = None, str(exc)
                self._found = info, rows
            except Unavailable as exc:
                raise CollectorError(
                    f"{self.where} does not answer as Unraid does: {exc}. Check the port, and that "
                    "its API is turned on."
                ) from exc
            finally:
                web.close()
        return self._found

    def _ask(self, talk: Talk, question: str) -> dict[str, Any]:
        answer = _dict(talk.json("/graphql", method="POST", json={"query": question}))
        data = _dict(answer.get("data"))
        # What it may not say, or does not know in this version, comes back as a list of errors.
        errors = _rows(answer.get("errors"))
        if errors and not any(data.values()):
            codes = {text(_dict(one.get("extensions")).get("code")) for one in errors}
            if "UNAUTHENTICATED" in codes:
                raise Refused(f"{self.where} does not accept the key. It may be wrong or deleted.")
            if "FORBIDDEN" in codes:
                raise Unavailable("the key may not read it")
            raise Unavailable("this version of Unraid does not know the question")
        return data


def connect(settings: dict, login: dict[str, str]) -> Client:
    return Client(settings, login)


def check(client: Client) -> tuple[list[tuple[str, int | None, str]], None]:
    _, rows = client.fetch()
    if rows is None:
        return [("System", 1, ""), ("Containers", None, client.failed)], None
    return [("System", 1, ""), ("Containers", len(rows), "")], None


def read(client: Client) -> Listing:
    info, rows = client.fetch()
    listing = Listing([_observe(client.host, info)], scopes={""})
    if rows is None:
        listing.unread.add(containers.DOCKER)
        return listing
    listing.whole.add(containers.DOCKER)
    listing.objects += containers.observe([_box(row) for row in rows], containers.DOCKER)
    return listing


# ---- what the answers mean ----


def _box(row: dict[str, Any]) -> containers.Box:
    box = containers.of_docker(
        {
            # The ID of the server is in front of that of the container.
            "Id": text(row.get("id")).rpartition(":")[2],
            "Names": row.get("names"),
            "Image": row.get("image"),
            "ImageID": text(row.get("imageId")).rpartition(":")[2],
            "State": row.get("state"),
            "Labels": row.get("labels"),
            "Created": row.get("created"),
        }
    )
    box.ports = containers.ports_of(row.get("ports"), "ip", "publicPort", "privatePort", "type")
    return box


def _observe(host: str, info: dict[str, Any]) -> Observed:
    system, board = _dict(info.get("system")), _dict(info.get("baseboard"))
    about, cpu = _dict(info.get("os")), _dict(info.get("cpu"))
    kind = "vm" if system.get("virtual") else "device"
    name = text(about.get("hostname")) or host
    one = Observed(SELF, kind, name)
    version = text(_dict(_dict(info.get("versions")).get("core")).get("unraid"))
    sizes = [row.get("size") for row in _rows(_dict(info.get("memory")).get("layout"))]
    memory = sum(size for size in sizes if isinstance(size, int) and size > 0)
    cards = [
        (text(row.get("name")), mac(text(row.get("macAddress"))), text(row.get("ipAddress")))
        for row in _rows(info.get("networkInterfaces"))
        if not (row.get("virtual") or row.get("internal"))
    ]
    one.fields = {
        "name": name,
        "os": f"Unraid {version}".strip(),
        "memory": size_text(memory),
        "ip_address": ", ".join(dict.fromkeys(address for _, _, address in cards if address)),
        "mac_address": ", ".join(dict.fromkeys(card for _, card, _ in cards if card)),
    }
    if memory:
        one.sizes["memory"] = memory
    if kind == "vm":
        one.fields["cpus"] = str(cpu.get("threads") or "")
        one.identifiers = {("uuid", value) for value in id_orders(text(system.get("uuid")))}
    else:
        # A computer that someone built has these only on its mainboard.
        best = system if real(system.get("model")) else board
        maker, serial = real(best.get("manufacturer")), real(best.get("serial"))
        one.fields |= {
            "device_type": "NAS",
            "manufacturer": maker,
            "model": real(best.get("model")),
            "serial_number": serial,
        }
        one.identifiers = {("smbios", value) for value in id_orders(text(system.get("uuid")))}
        if number := serial_key(maker, serial):
            one.identifiers.add(("serial", number))
        chip = " ".join(filter(None, (text(cpu.get("manufacturer")), text(cpu.get("brand")))))
        threads = cpu.get("threads")
        if chip:
            words = f"{threads} threads" if threads else ""
            one.parts.append(Part("cpu:1", "cpu", "1", model=chip, details=words))
    one.identifiers |= {("mac", card) for _, card, _ in cards if tells_apart(card, kind)}
    one.parts += [Part(f"port:{port}", "port", port, details=card) for port, card, _ in cards]
    one.facts = [("Kernel", text(about.get("kernel")))]
    return one
