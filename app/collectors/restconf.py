"""Network equipment over RESTCONF: the standard data models as a web API, over HTTPS.

One source is one device. It only ever gets: nothing here sends anything but questions.
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from typing import Any

from app.collectors import equipment, yang
from app.collectors.api import NotThere, Talk
from app.collectors.base import CollectorError, Listing
from app.collectors.web import Unavailable, Web

_KIND = {"Accept": "application/yang-data+json"}
_USUAL = "/restconf"
_LIBRARY = "ietf-yang-library:"


class _Device:
    def __init__(self, talk: Talk) -> None:
        self._talk = talk
        self._root = self._find_root()
        self.modules = self._find_modules()

    def _find_root(self) -> str:
        """Where the device keeps it, which it says at an address that is always the same."""
        try:
            answer = self._talk.ask("/.well-known/host-meta")
        except Unavailable:
            return _USUAL
        for link in re.findall(r"<Link\b[^<>]*>", answer.text):
            told = dict(re.findall(r"(?<!\w)(\w+)\s?=\s?['\"]([^'\"]*)['\"]", link))
            # Only a place on this device: the login goes along.
            if told.get("rel") == "restconf" and re.fullmatch(r"(/[\w.-]+)+/?", told["href"]):
                return told["href"].rstrip("/")
        return _USUAL

    def _json(self, path: str, params: dict[str, str] | None = None) -> Any:
        answer = self._talk.ask(f"{self._root}/{path}", params, headers=_KIND)
        if answer.status_code == 204 or not answer.content.strip():
            self._talk.known = True
            return None
        return self._talk.json_of(answer)

    def _find_modules(self) -> set[str]:
        for name in ("modules-state", "yang-library"):
            try:
                found = yang.without_models(self._json(f"data/{_LIBRARY}{name}"))
            except NotThere:
                continue
            except Unavailable:
                return set()
            found = yang.at(found, name)
            sets = [found, *yang.each(found, "module-set")]
            return {yang.word(row, "name") for one in sets for row in yang.each(one, "module")}
        return set()

    def get(self, place: yang.Place) -> Any:
        first, *rest = place.path
        params = {"fields": f"network-instance({';'.join(place.only)})"} if place.only else None
        try:
            found = self._json("/".join(["data", f"{place.module}:{first}", *rest]), params)
        except NotThere:
            return None
        return yang.at(yang.without_models(found), place.path[-1])


class Client:
    def __init__(self, settings: Mapping[str, Any], login: Mapping[str, str]) -> None:
        host, port = settings["host"], settings["port"]
        self.where = host if port == 443 else f"{host} port {port}"
        self._url = f"https://{f'[{host}]' if ':' in host else host}:{port}"
        self._certificate = settings.get("certificate")
        self._login = login
        self._found: yang.Read | None = None

    def __enter__(self) -> Client:
        return self

    def __exit__(self, *_: object) -> None:
        pass

    def fetch(self) -> yang.Read:
        """Everything it is asked, only once, however often this is called."""
        if self._found is None:
            web = Web(self._url, {}, self._certificate)
            try:
                talk = Talk(self.where, web, "RESTCONF")
                talk.basic(self._login)
                found = yang.ask(_Device(talk))
            finally:
                web.close()
            self._found = checked(self.where, "RESTCONF", found)
        return self._found


def checked(where: str, name: str, found: yang.Read) -> yang.Read:
    if not found.used:
        why = next(iter(found.failed.values()), "it has none of the data models known here")
        raise CollectorError(
            f"{where} tells nothing over {name}: {why}. Check that {name} is turned on there, "
            "and the port."
        )
    return found


def connect(settings: dict, login: dict[str, str]) -> Client:
    return Client(settings, login)


def check(client: Any) -> tuple[list[tuple[str, int | None, str]], None]:
    found = client.fetch()
    rows = [("Data models used", len(found.used), ""), *equipment.counts(found.told)]
    return [*rows, *((what, None, why) for what, why in found.failed.items())], None


def read(client: Any) -> Listing:
    found = client.fetch()
    problems = [f"{what}: {why}." for what, why in found.failed.items()]
    return equipment.listing(client.where, found.told, problems, nets=not found.half)
