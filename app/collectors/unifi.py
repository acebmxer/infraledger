"""UniFi: everything that one console manages, over its own API, with a key.

Two APIs with the same key. The official one lists devices, networks, Wi-Fi and clients.
The older one, which the console's own pages use, adds what that lacks: serial numbers,
neighbours, and the port that something is on. Without it the rest is still read. Of its
answers only the values named here are used: they also hold secrets.

Everything is a GET.
"""

from __future__ import annotations

import datetime as dt
import ipaddress
import time
from collections import defaultdict
from typing import Any

import httpx

from app.collectors import products, web
from app.collectors.base import (
    CollectorError,
    Listing,
    Neighbour,
    Observed,
    Part,
    Refused,
    Table,
)
from app.collectors.values import mac, made_up, real, serial_key, size_text, tells_apart
from app.collectors.values import text as _text
from app.collectors.web import Unavailable

MAKER = "Ubiquiti"
# Where the application is: on a console, and on a server of one's own.
_PLACES = ("/proxy/network", "")
_PAGE = 200
_LONGEST_WAIT = 60  # seconds, when the console asks for patience

# Per site: (path, what it is called). Without the first two the picture is not whole.
_LISTS = {
    "devices": "Devices",
    "networks": "Networks",
    "clients": "Connected clients",
    "wifi/broadcasts": "Wi-Fi networks",
    "wans": "Internet connections",
}
_NEEDED = ("devices", "networks")
_OLDER = {
    "stat/device": "Serial numbers, ports and neighbours",
    "stat/sta": "Ports of the clients",
}
# What the older API calls them: the ones that are a console too, and the two series that are not.
_GATEWAYS = ("udm", "ugw", "uxg")
_STATES = {"ONLINE": "Online", "OFFLINE": "Offline"}


class _NotOffered(Unavailable):
    """The console has no such thing, or not for this key."""


# ---- talking to the console ----


class Client:
    def __init__(self, url: str, key: str, certificate: str | None = None) -> None:
        self.url = url
        self._web = web.Web(url, {"X-API-KEY": web.checked_token(key)}, certificate)
        self._place: str | None = None
        self.version = ""

    def __enter__(self) -> Client:
        return self

    def __exit__(self, *_: object) -> None:
        self._web.close()

    def _get(self, path: str, params: dict[str, str] | None = None) -> httpx.Response:
        answer = self._web.get(path, params)
        if answer.status_code == 429:
            wait = answer.headers.get("retry-after", "")
            seconds = int(wait) if wait.isascii() and wait.isdigit() else 5
            if seconds > _LONGEST_WAIT:
                raise Unavailable("the console asks to wait longer before it answers more")
            time.sleep(seconds)
            answer = self._web.get(path, params)
        return answer

    def _find(self) -> str:
        """Where the API is. The first thing asked, so this is where a wrong key shows."""
        if self._place is not None:
            return self._place
        moved = None
        for place in _PLACES:
            answer = self._get(f"{place}/integration/v1/info")
            if answer.status_code == 401:
                raise Refused(
                    "UniFi does not accept the API key. It may have been deleted, or belong to "
                    "another console."
                )
            if answer.status_code == 403:
                raise Refused("UniFi accepts the API key, but it may not read the network.")
            if answer.is_redirect:
                moved = moved or answer
                continue
            if answer.status_code >= 500 or answer.status_code == 429:
                raise CollectorError(
                    f"UniFi answered with error {answer.status_code}. It may still be starting."
                )
            try:
                self.version = _text(answer.json()["applicationVersion"])
            except (ValueError, KeyError, TypeError):
                continue
            self._place = place
            return place
        if moved:
            raise self._web.elsewhere(moved)
        raise CollectorError(
            f"{self.url} does not offer UniFi's API. It needs a console or server with UniFi "
            "Network 9 or newer, and the address of its own web page."
        )

    def _json(self, path: str, params: dict[str, str] | None = None) -> dict[str, Any]:
        answer = self._get(path, params)
        if answer.status_code in (401, 403, 404):
            raise _NotOffered("this console does not offer it, or not for this key")
        if answer.status_code != 200:
            raise Unavailable(f"UniFi answered with error {answer.status_code}")
        try:
            content = answer.json()
        except ValueError as exc:
            raise Unavailable("the answer is not from UniFi's API") from exc
        if not isinstance(content, dict):
            raise Unavailable("the answer is not what UniFi's API describes")
        return content

    def one(self, path: str) -> dict[str, Any]:
        return self._json(f"{self._find()}/integration/v1/{path}")

    def all(self, path: str) -> list[dict[str, Any]]:
        """Every page of a list."""
        rows: list[dict[str, Any]] = []
        where = f"{self._find()}/integration/v1/{path}"
        while True:
            page = self._json(where, {"offset": str(len(rows)), "limit": str(_PAGE)})
            some, total = page.get("data"), page.get("totalCount")
            if not _rows(some) or not isinstance(total, int):
                raise Unavailable("the answer is not a list")
            rows += some
            if len(rows) >= total:
                return rows
            if not some:
                raise Unavailable("the list broke off")

    def older(self, site: str, path: str) -> list[dict[str, Any]]:
        """A list of the older API. ``site`` is the site's name there."""
        if not site or not site.isascii() or not site.replace("-", "").replace("_", "").isalnum():
            raise _NotOffered("the site has no name in the older API")
        rows = self._json(f"{self._find()}/api/s/{site}/{path}").get("data")
        if not _rows(rows):
            raise Unavailable("the answer is not a list")
        return rows


def _rows(value: object) -> bool:
    return isinstance(value, list) and all(isinstance(row, dict) for row in value)


def connect(settings: dict, login: dict[str, str]) -> Client:
    return Client(settings["url"], login["token"], settings.get("certificate"))


def _sites(client: Client) -> list[dict[str, Any]]:
    try:
        found = [row for row in client.all("sites") if _text(row.get("id"))]
    except Unavailable as exc:
        raise CollectorError(f"Sites: {exc}.") from exc
    if not found:
        raise CollectorError("UniFi lists no site for this API key.")
    return found


# ---- what the button "Test connection" shows ----


def check(client: Client) -> tuple[list[tuple[str, int | None, str]], None]:
    sites = _sites(client)
    found: list[tuple[str, int | None, str]] = [("Sites", len(sites), "")]
    asks = [
        (words, lambda site, path=path: client.all(f"sites/{site['id']}/{path}"))
        for path, words in _LISTS.items()
    ]
    asks += [
        (words, lambda site, path=path: client.older(_text(site.get("internalReference")), path))
        for path, words in _OLDER.items()
    ]
    for words, ask in asks:
        try:
            found.append((words, sum(len(ask(site)) for site in sites), ""))
        except Unavailable as exc:
            found.append((words, None, str(exc)))
    return found, None


# ---- reading everything ----


def read(client: Client) -> Listing:
    sites = _sites(client)
    listing = Listing(scopes={site["id"] for site in sites})
    several = len(sites) > 1
    internet: list[str] = []
    older = True
    for site in sites:
        reader = _Site(client, site, listing, several)
        reader.run()
        internet += [_text(row.get("name")) for row in reader.rows["wans"]]
        older &= reader.has_older
    if not listing.objects and not listing.complete:
        raise CollectorError(" ".join(listing.problems))
    listing.status = {
        "sites": sorted(_text(site.get("name")) or site["id"] for site in sites),
        "version": client.version,
        "internet": sorted(filter(None, internet)),
        "older": older,
    }
    return listing


def _date(value: object) -> dt.date | None:
    try:
        return dt.datetime.fromisoformat(_text(value)).date()
    except ValueError:
        return None


def _address(value: object) -> str:
    try:
        return str(ipaddress.ip_address(_text(value)))
    except ValueError:
        return ""


def _number(value: object) -> int:
    """As a number, whether it came as one or as text. The older API mixes them."""
    if isinstance(value, bool):
        return 0
    if isinstance(value, str) and value.isascii() and value.isdigit():
        return int(value)
    return int(value) if isinstance(value, int | float) else 0


def _speed(megabits: object) -> str:
    speed = _number(megabits)
    if not speed:
        return ""
    return f"{speed / 1000:g} Gb/s" if speed >= 1000 else f"{speed} Mb/s"


def _list(value: object) -> list[dict[str, Any]]:
    return [row for row in value if isinstance(row, dict)] if isinstance(value, list) else []


def _dict(value: object) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _port(number: object) -> str:
    return f"Port {_number(number)}" if _number(number) else ""


class _Site:
    """One site: what it lists becomes objects."""

    def __init__(
        self, client: Client, site: dict[str, Any], listing: Listing, several: bool
    ) -> None:
        self.client = client
        self.id = site["id"]
        self.name = _text(site.get("name")) or self.id
        self.before = f"{self.name}: " if several else ""
        self.listing = listing
        self.rows: dict[str, list[dict[str, Any]]] = {}
        self.has_older = True
        for path, words in _LISTS.items():
            self.rows[path] = self._some(
                words, path in _NEEDED, lambda path=path: client.all(f"sites/{self.id}/{path}")
            )
        reference = _text(site.get("internalReference"))
        for path, words in _OLDER.items():
            try:
                self.rows[path] = client.older(reference, path)
            except _NotOffered:
                self.rows[path], self.has_older = [], False
            except Unavailable as exc:
                self.rows[path], self.has_older = [], False
                self._problem(words, exc)
        self.more = {mac(_text(row.get("mac"))): row for row in self.rows["stat/device"]}
        self.names: dict[str, str] = {}
        self.cards: dict[str, str] = {}
        for row in self.rows["devices"]:
            card = mac(_text(row.get("macAddress")))
            self.cards[_text(row.get("id"))] = card
            if card:
                self.names[card] = _text(row.get("name")) or _text(row.get("model")) or card
        self.networks: list[dict[str, Any]] = []

    def _problem(self, words: str, exc: Exception) -> None:
        self.listing.problems.append(f"{self.before}{words}: {exc}.")

    def _some(self, words: str, needed: bool, ask) -> list[dict[str, Any]]:
        try:
            return ask()
        except Unavailable as exc:
            self._problem(words, exc)
            self.listing.complete &= not needed
            return []

    def _whole(self, kind: str, row: dict[str, Any]) -> tuple[dict[str, Any], bool]:
        """A row with its details, and whether those could be read."""
        try:
            return row | self.client.one(f"sites/{self.id}/{kind}/{row['id']}"), True
        except Unavailable as exc:
            self._problem(_text(row.get("name")) or row["id"], exc)
            return row, False

    def run(self) -> None:
        for row in self.rows["networks"]:
            self._add("Networks", row, self.network)
        for row in self.rows["devices"]:
            self._add("Devices", row, self.device)
        for row in self.rows["wifi/broadcasts"]:
            self._add("Wi-Fi networks", row, self.wifi)
        self._clients()

    def _add(self, words: str, row: dict[str, Any], make) -> None:
        if not _text(row.get("id")):
            self.listing.complete = False
            self.listing.problems.append(f"{self.before}{words}: one has no ID.")
            return
        try:
            self.listing.objects.append(make(row))
        except (KeyError, TypeError, ValueError, AttributeError, IndexError):
            # One odd object must not stop the rest, nor pass for one that is gone.
            self.listing.also_present.add(self._key(row))
            label = _text(row.get("name")) or row["id"]
            self.listing.problems.append(f"{self.before}{words}: {label} could not be read.")

    def _key(self, row: dict[str, Any]) -> str:
        """A device that is adopted again gets a new ID, but stays the same device."""
        return self.cards.get(row["id"]) or row["id"]

    # -- networks --

    def network(self, row: dict[str, Any]) -> Observed:
        row, whole = self._whole("networks", row)
        self.networks.append(row)
        name = _text(row.get("name")) or row["id"]
        found = Observed(row["id"], "network", name, scope=self.id, fields={"name": name})
        vlan = _number(row.get("vlanId"))
        found.fields["vlan"] = str(vlan) if 1 <= vlan <= 4094 else ""
        config = _dict(row.get("ipv4Configuration"))
        gateway = _address(config.get("hostIpAddress"))
        if gateway and _number(config.get("prefixLength")):
            net = ipaddress.ip_network(f"{gateway}/{config['prefixLength']}", strict=False)
            found.fields |= {"subnet": str(net), "gateway": gateway}
        if not whole:
            found.keep_fields |= {"subnet", "gateway"}
        managed = {"GATEWAY": "The gateway", "SWITCH": "A switch"}
        found.facts = [
            ("Site", self.name),
            ("Routed by", managed.get(_text(row.get("management")), "Something else")),
            ("In use", "No" if row.get("enabled") is False else "Yes"),
            ("Isolated", "Yes" if row.get("isolationEnabled") else ""),
            ("Internet access", "No" if row.get("internetAccessEnabled") is False else ""),
        ]
        return found

    # -- devices --

    def device(self, row: dict[str, Any]) -> Observed:
        row, whole = self._whole("devices", row)
        card = self.cards.get(row["id"], "")
        more = self.more.get(card, {})
        name = self.names.get(card) or _text(row.get("name")) or row["id"]
        found = Observed(self._key(row), "device", name, scope=self.id)
        model = real(row.get("model"))
        # A serial number is its network address again, but is what the label says.
        serial = real(more.get("serial"))
        found.fields = {
            "name": name,
            "device_type": self._type(row, more),
            "manufacturer": MAKER,
            "model": model,
            "serial_number": serial,
            "firmware": _text(row.get("firmwareVersion")),
            "ip_address": ", ".join(self._addresses(row, more)),
            "mac_address": card,
        }
        memory = _number(_dict(more.get("sys_stats")).get("mem_total"))
        if memory:
            found.fields["memory"] = size_text(memory)
            found.sizes["memory"] = memory
        found.identifiers = {("mac", card)} if tells_apart(card, "device") else set()
        if number := serial_key(MAKER, serial):
            found.identifiers.add(("serial", number))
        found.installed = _date(row.get("adoptedAt"))
        ports = self._ports(row, more)
        found.parts = [
            Part(f"port:{port['number']}", "port", port["name"], details=port["about"])
            for port in ports
        ]
        found.quiet_ports = {port["name"] for port in ports if port["state"] == "Down"}
        if not whole:
            found.keep_parts.add("port")
        if not more:
            found.keep_fields |= {"serial_number", "memory"}
        if not (whole and more):
            found.keep_links.add("connected_to")
        self._neighbours(found, row, more)
        self._describe(found, row, more, ports)
        return found

    @staticmethod
    def _type(row: dict[str, Any], more: dict[str, Any]) -> str:
        if known := products.type_of_model("UniFi", real(row.get("model"))):
            return known
        # A gateway with switch ports calls itself only a switch in its features.
        if _text(more.get("type")) in _GATEWAYS:
            return "Router"
        features = row.get("features") or ()
        for feature, kind in (
            ("gateway", "Router"),
            ("accessPoint", "Access point"),
            ("switching", "Switch"),
        ):
            if feature in features:
                return kind
        return "Other"

    def _addresses(self, row: dict[str, Any], more: dict[str, Any]) -> list[str]:
        """A gateway says only its address on the internet, but every network names its own."""
        inside = [_address(more.get("lan_ip"))]
        if self._type(row, more) == "Router":
            own = [net for net in self.networks if net.get("management") == "GATEWAY"]
            own.sort(key=lambda net: not net.get("default"))
            inside += [
                _address(_dict(net.get("ipv4Configuration")).get("hostIpAddress")) for net in own
            ]
        return list(dict.fromkeys(filter(None, [*inside, _address(row.get("ipAddress"))])))

    @staticmethod
    def _ports(row: dict[str, Any], more: dict[str, Any]) -> list[dict[str, Any]]:
        named = {_number(port.get("port_idx")): port for port in _list(more.get("port_table"))}
        found = []
        for port in _list(_dict(row.get("interfaces")).get("ports")):
            number = _number(port.get("idx"))
            if not number:
                continue
            given = _text(named.get(number, {}).get("name"))
            power = _dict(port.get("poe"))
            plug = _text(port.get("connector")).replace("PLUS", "+")
            fastest = _speed(port.get("maxSpeedMbps"))
            state = {"UP": "Up", "DOWN": "Down"}.get(_text(port.get("state")), "")
            words = ""
            if power:
                supplies = _text(power.get("state")) == "UP"
                words = "Gives power" if supplies else "Yes" if power.get("enabled") else "Off"
            found.append(
                {
                    "number": number,
                    "name": f"Port {number}",
                    "given": "" if given == f"Port {number}" else given,
                    "about": ", ".join(filter(None, [plug, fastest and f"up to {fastest}"])),
                    "state": state,
                    "speed": _speed(port.get("speedMbps")) if state == "Up" else "",
                    "power": words,
                }
            )
        return sorted(found, key=lambda port: port["number"])

    # -- what is around it --

    def _neighbours(self, found: Observed, row: dict[str, Any], more: dict[str, Any]) -> None:
        own = {value for kind, value in found.identifiers if kind == "mac"}
        lines: dict[tuple[str, str], Neighbour] = {}
        for told in _list(more.get("lldp_table")):
            port = _port(told.get("local_port_idx")) or _text(told.get("local_port_name"))
            chassis = _text(told.get("chassis_id"))
            card = mac(chassis)
            name = self.names.get(card) or _text(told.get("system_name")) or card or chassis
            if not name or card in own:
                continue
            remote = _text(told.get("port_id"))
            if mac(remote):
                remote = _text(told.get("port_descr"))
            ids = frozenset({("mac", card)} if card else ())
            lines[port, name] = Neighbour(port, name, remote, ids)
        self._uplink(found, row, more, lines)
        found.neighbours = sorted(lines.values(), key=lambda line: (line.port, line.name))

    def _uplink(
        self,
        found: Observed,
        row: dict[str, Any],
        more: dict[str, Any],
        lines: dict[tuple[str, str], Neighbour],
    ) -> None:
        """The UniFi device that it reaches the network through."""
        told = _dict(more.get("uplink"))
        card = self.cards.get(_text(_dict(row.get("uplink")).get("deviceId")), "")
        card = card or mac(_text(told.get("uplink_mac")))
        if not card or card not in self.names or ("mac", card) in found.identifiers:
            return
        name = self.names[card]
        found.links.add(("connected_to", card))
        if _text(told.get("type")) == "wireless":
            found.facts.append(("Connected without a cable to", name))
            return
        if any(("mac", card) in line.identifiers for line in lines.values()):
            return
        port = _port(told.get("port_idx")) if told else ""
        remote = _port(told.get("uplink_remote_port"))
        lines[port, name] = Neighbour(port, name, remote, frozenset({("mac", card)}))

    # -- for the page --

    def _describe(
        self,
        found: Observed,
        row: dict[str, Any],
        more: dict[str, Any],
        ports: list[dict[str, Any]],
    ) -> None:
        state = _text(row.get("state"))
        found.facts += [
            ("Site", self.name),
            ("State", _STATES.get(state, state.replace("_", " ").capitalize())),
            ("Firmware update", "Available" if row.get("firmwareUpdatable") else ""),
            ("Still supported", "No" if row.get("supported") is False else ""),
        ]
        if up := _number(more.get("uptime")):
            started = dt.datetime.now(dt.UTC) - dt.timedelta(seconds=up)
            found.facts.append(("Running since", started.strftime("%Y-%m-%d %H:%M UTC")))
        status = [(p["name"], p["state"], p["speed"], p["given"], p["power"]) for p in ports]
        radios = [
            (
                f"{radio.get('frequencyGHz')} GHz",
                str(_number(radio.get("channel")) or ""),
                f"{width} MHz" if (width := _number(radio.get("channelWidthMHz"))) else "",
                _text(radio.get("wlanStandard")),
            )
            for radio in _list(_dict(row.get("interfaces")).get("radios"))
        ]
        outlets = [
            (
                str(_number(outlet.get("index"))),
                _text(outlet.get("name")),
                "On" if outlet.get("relay_state") else "Off",
            )
            for outlet in _list(more.get("outlet_table"))
        ]
        warm = [
            (_text(one.get("name")), f"{_number(one.get('value'))} °C")
            for one in _list(more.get("temperatures"))
            if _number(one.get("value"))
        ]
        tables = [
            Table(
                "Neighbours",
                ("Port", "Neighbour", "Its port"),
                [(line.port, line.name, line.remote_port) for line in found.neighbours],
            ),
            Table("Port status", ("Port", "State", "Speed", "Description", "PoE"), status),
            Table("Radios", ("Band", "Channel", "Width", "Standard"), radios),
            Table("Outlets", ("Outlet", "Name", "State"), outlets),
            Table("MAC addresses seen", ("VLAN", "MAC address", "Port"), self._seen(found)),
            Table("Temperatures", ("Sensor", "Now"), warm),
        ]
        found.tables = [table for table in tables if table.rows]

    def _seen(self, found: Observed) -> list[tuple[str, str, str]]:
        rows = []
        for client in self.rows["stat/sta"]:
            port, card = _port(client.get("sw_port")), mac(_text(client.get("mac")))
            switch = mac(_text(client.get("sw_mac")))
            here = switch and switch == found.fields["mac_address"]
            if here and client.get("is_wired") and port and card:
                rows.append((_number(client.get("sw_port")), card, client))
        rows.sort(key=lambda row: row[:2])
        return [
            (str(_number(client.get("vlan")) or ""), card, f"Port {number}")
            for number, card, client in rows
        ]

    # -- Wi-Fi and clients, for the source's page --

    def wifi(self, row: dict[str, Any]) -> Observed:
        security = _text(_dict(row.get("securityConfiguration")).get("type"))
        words = [
            part if part.startswith("WPA") else part.capitalize() for part in security.split("_")
        ]
        chosen = _text(_dict(row.get("network")).get("networkId"))
        network = next((net for net in self.networks if net["id"] == chosen), {})
        bands = row.get("broadcastingFrequenciesGHz")
        found = Observed(f"wifi:{row['id']}", "wifi", _text(row.get("name")) or row["id"])
        found.scope = self.id
        found.facts = [
            ("Security", " ".join(words)),
            ("Network", _text(network.get("name"))),
            ("Bands", ", ".join(f"{one} GHz" for one in bands) if isinstance(bands, list) else ""),
            ("In use", "No" if row.get("enabled") is False else "Yes"),
            ("Site", self.name),
        ]
        return found

    def _clients(self) -> None:
        more: dict[str, dict[str, Any]] = defaultdict(dict)
        for row in self.rows["stat/sta"]:
            more[mac(_text(row.get("mac")))] = row
        for row in self.rows["clients"]:
            card = mac(_text(row.get("macAddress")))
            # Without a card it is a connection from outside, by VPN.
            if not card or card in self.names:
                continue
            told = more[card]
            uplink = self.cards.get(_text(row.get("uplinkDeviceId")), "")
            behind = self.names.get(uplink, "")
            port = _port(told.get("sw_port"))
            wired = _text(row.get("type")) == "WIRED"
            where = f"{port} of {behind}" if wired and port and behind else behind
            name = _text(row.get("name"))
            address = _address(row.get("ipAddress"))
            found = Observed(f"client:{card}", "found", name or address or card, scope=self.id)
            found.facts = [
                ("Name", "" if mac(name) == card else name or _text(told.get("hostname"))),
                ("Address", address),
                ("MAC address", card),
                # Phones make up another address for every network.
                ("Maker", "" if made_up(card) else _text(told.get("oui"))),
                ("Ports", ", ".join(filter(None, ["By cable" if wired else "By Wi-Fi", where]))),
            ]
            if behind:
                port = port if wired else ""
                found.behind = {"device": uplink, "port": port, "wireless": not wired}
            self.listing.objects.append(found)
