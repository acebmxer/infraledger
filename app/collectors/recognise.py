"""Which ways to read a device fit what a network discovery found out about it.

A way is written as

- a key of ``WAYS`` in app/collectors/ways.py, such as ``ssh``; for a web API with the
  system behind it, such as ``api:opnsense``;
- ``kind:`` and a key of ``KINDS`` in app/sources.py, for what is a source of its own, such
  as ``kind:proxmox``, with the port behind it when it is not the usual one.

Pages are looked at without a login, and without checking the certificate: nothing is sent
that could be stolen.
"""

from __future__ import annotations

import re
from collections.abc import Collection

import httpx

from app.collectors import cli, tls
from app.collectors.values import maker_key

_LARGEST = 256 * 1024
_WAIT = 4.0

# Ports of which one that is open says enough.
_BY_PORT = {
    631: "ipp",
    830: "netconf",
    2375: "docker",
    3493: "kind:nut",
    5985: "winrm",
    5986: "winrm",
}
# What stands in the first page of a system, and which way that is. Any host of a network can
# answer with a page, so no pattern here may look for its end from every place it can start.
_BY_PAGE = (
    (r"<title>\s*UniFi (OS|Network)\b", "kind:unifi"),
    (r"<title>[^<]*Proxmox Virtual Environment", "kind:proxmox"),
    (r"<title>\s*Xen Orchestra", "kind:xo"),
    (r"ID_(EESX|VC)_Welcome|<title>\s*VMware (ESXi|vCenter)", "kind:vmware"),
    (r"<ix-root|<title>\s*TrueNAS", "truenas"),
    (r"<title>[^<]*\bSynology\b", "synology"),
    (r"<title>[^<]*\bOPNsense\b", "api:opnsense"),
    (r"<title>[^<]*\bpfSense\b", "api:pfsense"),
    (r"<title>\s*RouterOS\b", "api:routeros"),
    (r"<title>\s*FortiGate\b|^server: xxxxxxxx-xxxxx", "api:fortios"),
    (r"<title>\s*GlobalProtect Portal", "api:panos"),
)
# The web API of makers with one system only, for when the page does not tell.
_BY_MAKER = {"arista": "eos", "aruba": "aoscx", "fortinet": "fortios", "mikrotik": "routeros"}
_BY_MAKER |= {"palo": "panos"}
_RESTCONF = {"arista", "ciena", "cisco", "dell", "nokia"}
# How the SSH server of a network device names itself.
_EQUIPMENT = re.compile(r"cisco|rosssh|huawei|comware|mocana|fortissh|arista", re.IGNORECASE)
# These make no computers that run a system of the owner's choice.
_ONLY_NETWORK = set(cli.MAKERS) - {"hp", "huawei"}
# Where a web page is looked for, the likeliest first.
PAGES = {443: "https", 8443: "https", 8006: "https", 5001: "https", 6443: "https"}
PAGES |= {80: "http", 5000: "http"}


class Looker:
    """Opens pages, without a login."""

    def __init__(self) -> None:
        self._http = httpx.AsyncClient(
            verify=tls.unchecked(),
            timeout=_WAIT,
            follow_redirects=False,
            trust_env=False,
            headers={"User-Agent": "InfraLedger"},
        )

    async def close(self) -> None:
        await self._http.aclose()

    async def page(self, url: str) -> str:
        """Its headers and what is on it as one text, or empty. Goes along only to another
        page of the same server."""
        try:
            for _ in range(3):
                async with self._http.stream("GET", url) as got:
                    if got.is_redirect:
                        to = got.url.join(got.headers.get("location", ""))
                        if to.host != got.url.host or to.port != got.url.port:
                            return ""
                        url = str(to)
                        continue
                    body = b""
                    async for piece in got.aiter_bytes():
                        body += piece
                        if len(body) > _LARGEST:
                            break
                    head = "\n".join(f"{key}: {value}" for key, value in got.headers.items())
                    return f"{head}\n\n{body.decode('utf-8', 'replace')}"
        except (httpx.HTTPError, httpx.InvalidURL, ValueError, OSError):
            pass
        return ""

    async def raw(self, url: str) -> bytes:
        return (await self.page(url)).partition("\n\n")[2].encode()

    async def ways(self, address: str, ports: Collection[int]) -> set[str]:
        """What its web pages say that it is."""
        found: set[str] = set()
        for port, scheme in PAGES.items():
            if port not in ports or (scheme == "http" and found):
                continue
            place = f"{scheme}://{address}:{port}"
            if port == 6443:
                # Whoever may not know the version is told so in Kubernetes' own words.
                told = await self.page(f"{place}/version")
                if re.search(r'"gitVersion"|"kind": ?"Status"', told):
                    found.add("kind:kubernetes:6443")
                continue
            found |= by_page(await self.page(f"{place}/"), port)
            if port == 443:
                if '"RedfishVersion"' in await self.page(f"{place}/redfish/v1/"):
                    found.add("redfish")
                told = await self.page(f"{place}/.well-known/host-meta")
                if re.search(r"rel=['\"]restconf", told):
                    found.add("restconf")
        return found


def _named_pfsense(page: str) -> bool:
    """Its title can have the name of the firewall in place of its own."""
    title = re.search(r"<title>([^<]*)</title>", page, re.IGNORECASE)
    if not title or not title[1].lower().endswith("- login"):
        return False
    return bool(re.search(r"\bpfSense\b", page[title.end() :], re.IGNORECASE))


def by_page(page: str, port: int) -> set[str]:
    for sign, way in _BY_PAGE:
        found = re.search(sign, page, re.IGNORECASE | re.MULTILINE)
        if found or (way == "api:pfsense" and _named_pfsense(page)):
            if way.startswith("kind:"):
                return {way if port in (80, 443) else f"{way}:{port}"}
            # The API of a firewall is never without TLS.
            return {way} if port == 443 or way in ("truenas", "synology") else set()
    return set()


def ways(
    ports: Collection[int], greeting: str = "", maker: str = "", told: Collection[str] = ()
) -> set[str]:
    """All that fit. ``greeting``: what its SSH server says first. ``told``: those that the
    device itself, its pages or others gave away."""
    key = maker_key(maker)
    network = key in _ONLY_NETWORK
    found = set(told) | {way for port, way in _BY_PORT.items() if port in ports}
    if 22 in ports or "ssh" in found:
        found.discard("ssh")
        if _EQUIPMENT.search(greeting) or network:
            found.add("cli")
        elif "for_Windows" not in greeting:
            found.add("ssh")
            if key in cli.MAKERS:
                found.add("cli")  # it makes both
    if 389 in ports and 445 in ports:
        found.add("kind:ad")
    if 8006 in ports and not any(way.startswith("kind:proxmox") for way in found):
        found.add("kind:proxmox:8006")
    if 443 in ports and key in _BY_MAKER and not any(way.startswith("api:") for way in found):
        found.add(f"api:{_BY_MAKER[key]}")
    if 830 in ports and 443 in ports and key in _RESTCONF:
        found.add("restconf")
    return found
