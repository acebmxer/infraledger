"""Firewalls, switches and routers over the web API of their own system.

One source is one device, and an admin says which system it runs, so the login only ever goes
where it belongs. What is asked of each system is in api_systems.py: nothing but questions,
also where a system takes them only as a POST. Always over HTTPS.
"""

from __future__ import annotations

import json
from collections.abc import Mapping
from typing import Any

import httpx

from app.collectors import equipment
from app.collectors.base import CollectorError, Listing, Refused
from app.collectors.web import Unavailable, Web


class NotThere(Unavailable):
    """This device has no such thing."""


class Talk:
    """The questions of one reading, over one connection."""

    def __init__(self, where: str, web: Web, name: str) -> None:
        self.where, self._web, self._name = where, web, name
        # Whether the login was accepted, so that a later refusal is about rights.
        self.known = False

    def sign(self, headers: Mapping[str, str]) -> None:
        """What goes with every question from now on."""
        self._web.http.headers.update(headers)

    def basic(self, login: Mapping[str, str]) -> None:
        self._web.http.auth = httpx.BasicAuth(login["username"], login["password"])

    def refuse(self) -> Refused:
        return Refused(
            f"{self.where} does not accept the login. It may be wrong, expired or locked, or it "
            f"may not use {self._name}."
        )

    def ask(
        self, path: str, params: dict[str, str] | None = None, method: str = "GET", **more: Any
    ) -> httpx.Response:
        answer = self._web.ask(method, path, params, **more)
        code = answer.status_code
        if code == 401 and not self.known:
            raise self.refuse()
        if code in (401, 403):
            raise Unavailable("the login may not read it")
        if code in (404, 405, 501):
            raise NotThere("this device does not have it")
        if 300 <= code < 400:
            raise self._web.elsewhere(answer)
        if not 200 <= code < 300:
            raise Unavailable(f"the device answered with error {code}")
        return answer

    def json(self, path: str, params: dict[str, str] | None = None, **more: Any) -> Any:
        return self.json_of(self.ask(path, params, **more))

    def json_of(self, answer: httpx.Response) -> Any:
        try:
            found = json.loads(answer.content)
        except ValueError as exc:
            raise Unavailable("the answer is not what this API gives") from exc
        self.known = True
        return found


class Said(dict[str, Any]):
    """What each question was answered with. None for what the device does not have."""

    def __init__(self, where: str) -> None:
        super().__init__()
        self.where = where
        # What went wrong, by the name of what was asked for.
        self.failed: dict[str, str] = {}
        # Whether that was about its ports or VLANs.
        self.half = False

    def __missing__(self, key: str) -> None:
        return None


class Client:
    def __init__(self, settings: Mapping[str, Any], login: Mapping[str, str]) -> None:
        from app.collectors.api_systems import SYSTEMS

        host, port = settings["host"], settings["port"]
        self.system = SYSTEMS[settings["system"]]
        self.where = host if port == 443 else f"{host} port {port}"
        self._url = f"https://{f'[{host}]' if ':' in host else host}:{port}"
        self._certificate = settings.get("certificate")
        self._login = login
        self._said: Said | None = None

    def __enter__(self) -> Client:
        return self

    def __exit__(self, *_: object) -> None:
        pass

    def fetch(self) -> Said:
        """Everything it is asked, only once, however often this is called."""
        if self._said is None:
            web = Web(self._url, {}, self._certificate)
            try:
                said = Said(self.where)
                self.system.ask(
                    Talk(self.where, web, f"the API of {self.system.label}"), self._login, said
                )
                self._said = said
            except Unavailable as exc:
                raise CollectorError(
                    f"{self.where} did not answer as {self.system.label} does: {exc}. Check that "
                    "the right system is chosen, that its API is turned on, and the port."
                ) from exc
            finally:
                web.close()
        return self._said


def connect(settings: dict, login: dict[str, str]) -> Client:
    return Client(settings, login)


def check(client: Client) -> tuple[list[tuple[str, int | None, str]], None]:
    said = client.fetch()
    found = [(client.system.label, 1, ""), *equipment.counts(client.system.read(said))]
    found += [(what, None, why) for what, why in said.failed.items()]
    return found, None


def read(client: Client) -> Listing:
    said = client.fetch()
    problems = [f"{what}: {why}." for what, why in said.failed.items()]
    return equipment.listing(said.where, client.system.read(said), problems, nets=not said.half)
