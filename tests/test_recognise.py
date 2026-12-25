"""Which ways of reading fit what a network discovery found out."""

from __future__ import annotations

import asyncio
import time

import pytest

from app import sources
from app.collectors import recognise
from tests.fake_api import FakeApi, Reply

OPENSSH = "SSH-2.0-OpenSSH_10.0"


@pytest.mark.parametrize(
    ("ports", "greeting", "maker", "ways"),
    [
        ([], "", "", set()),
        ([53, 80, 9100], "", "", set()),
        ([22], OPENSSH, "", {"ssh"}),
        ([22], "", "", {"ssh"}),
        ([22], "SSH-2.0-Cisco-1.25", "", {"cli"}),
        ([22], "SSH-2.0-ROSSSH", "", {"cli"}),
        ([22, 443], OPENSSH, "Arista", {"cli", "api:eos"}),
        ([22], OPENSSH, "HP", {"ssh", "cli"}),
        ([22], OPENSSH, "Dell", {"ssh"}),
        ([22, 5985], "SSH-2.0-OpenSSH_for_Windows_9.5", "", {"winrm"}),
        ([389, 445, 5985], "", "", {"kind:ad", "winrm"}),
        ([389], "", "", set()),
        ([631, 9100], "", "", {"ipp"}),
        ([3493], "", "", {"kind:nut"}),
        ([2375], "", "", {"docker"}),
        ([22, 8006], OPENSSH, "", {"ssh", "kind:proxmox:8006"}),
        ([443, 830], "", "Cisco", {"netconf", "restconf"}),
        ([443], "", "MikroTik", {"api:routeros"}),
    ],
)
def test_by_what_answers(ports, greeting, maker, ways):
    assert recognise.ways(ports, greeting, maker) == ways


@pytest.mark.parametrize(
    ("page", "port", "ways"),
    [
        ("<title>UniFi OS</title>", 443, {"kind:unifi"}),
        ("<title>UniFi Network</title>", 8443, {"kind:unifi:8443"}),
        ("<title>pve1 - Proxmox Virtual Environment</title>", 8006, {"kind:proxmox:8006"}),
        ("<title>Xen Orchestra</title>", 443, {"kind:xo"}),
        ('document.write("<title>" + ID_EESX_Welcome + "</title>");', 443, {"kind:vmware"}),
        ("<html><ix-root></ix-root></html>", 443, {"truenas"}),
        # It has ports of its own, and can be told to use others.
        ("<title>attic&nbsp;-&nbsp;Synology&nbsp;NAS</title>", 5001, {"synology"}),
        ("<title>Synology DiskStation - attic</title>", 5000, {"synology"}),
        ("<title>Login | OPNsense</title>", 443, {"api:opnsense"}),
        ("<title>gw - Login</title><p>pfSense is a trademark", 443, {"api:pfsense"}),
        ("<title>gw - Login</title><p>Welcome", 443, set()),
        ("<title>RouterOS router configuration page</title>", 443, {"api:routeros"}),
        ("<title>RouterOS router configuration page</title>", 80, set()),
        ("server: xxxxxxxx-xxxxx\n\n<html>", 443, {"api:fortios"}),
        ("<title>My blog about OPNsense's rivals</title>", 443, {"api:opnsense"}),
        ("<title>Welcome</title>", 443, set()),
        ("", 443, set()),
    ],
)
def test_by_the_first_page(page, port, ways):
    assert recognise.by_page(page, port) == ways


def test_everything_it_can_name_exists():
    named = {way for _, way in recognise._BY_PAGE} | set(recognise._BY_PORT.values())
    named |= {f"api:{system}" for system in recognise._BY_MAKER.values()}
    named |= {"ssh", "cli", "redfish", "restconf", "snmp", "ipmi", "onvif", "ipp"}
    for way in named:
        if way.startswith("kind:"):
            assert way.removeprefix("kind:") in sources.KINDS
        else:
            key, _, system = way.partition(":")
            assert sources.suggested(way) == {key: system}
    assert sources.suggested("ssh,nonsense,api:nonsense,ssh:x,<b>,") == {"ssh": ""}


@pytest.fixture
def opened(tmp_path):
    """Its answers are these, whatever the port."""
    made = []

    def make(answers: dict) -> FakeApi:
        made.append(FakeApi(tmp_path / "tls", answers, lambda *_: True))
        return made[-1]

    yield make
    for one in made:
        one.close()


def look(work):
    async def go():
        looker = recognise.Looker()
        try:
            return await work(looker)
        finally:
            await looker.close()

    return asyncio.run(go())


def test_a_page_with_a_certificate_of_its_own(opened):
    fake = opened({"/": Reply("", 302, Location="/ui/"), "/ui/": {"a": "OPNsense"}})
    page = look(lambda looker: looker.page(f"{fake.url}/"))
    assert "OPNsense" in page and page.lower().startswith("server:")


@pytest.mark.parametrize("to", ["https://192.0.2.1/", "https://127.0.0.1:1/", "/", "http://["])
def test_it_is_led_nowhere_else(opened, to):
    fake = opened({"/": Reply("", 302, Location=to)})
    assert look(lambda looker: looker.page(f"{fake.url}/")) == ""
    assert len(fake.questions) <= 3


def test_a_page_that_is_not_there_or_has_no_end(opened, monkeypatch):
    assert look(lambda looker: looker.page("https://127.0.0.1:1/")) == ""
    monkeypatch.setattr(recognise, "_LARGEST", 1000)
    fake = opened({"/": {"a": "x" * 1_000_000}})
    assert len(look(lambda looker: looker.page(f"{fake.url}/"))) < 600_000


def test_what_is_behind_a_web_port(monkeypatch):
    pages = {
        "https://192.0.2.1:443/redfish/v1/": '\n\n{"RedfishVersion": "1.6.0"}',
        "https://192.0.2.1:443/.well-known/host-meta": "\n\n<Link rel='restconf' href='/r'/>",
        "https://192.0.2.1:6443/version": '\n\n{"kind": "Status", "code": 401}',
        "http://192.0.2.1:80/": "\n\n<title>Xen Orchestra</title>",
    }
    asked = []

    async def page(self, url):
        asked.append(url)
        return pages.get(url, "")

    monkeypatch.setattr(recognise.Looker, "page", page)
    found = look(lambda looker: looker.ways("192.0.2.1", [443, 6443, 80]))
    # What it is on port 443 is known, so the other page tells nothing new.
    assert found == {"redfish", "restconf", "kind:kubernetes:6443"}
    assert look(lambda looker: looker.ways("192.0.2.1", [80])) == {"kind:xo"}


def test_a_synology_on_its_own_ports(monkeypatch):
    asked = []

    async def page(self, url):
        asked.append(url)
        return "\n\n<title>attic - Synology NAS</title>"

    monkeypatch.setattr(recognise.Looker, "page", page)
    assert look(lambda looker: looker.ways("192.0.2.1", [22, 5000, 5001])) == {"synology"}
    assert asked == ["https://192.0.2.1:5001/"]
    assert look(lambda looker: looker.ways("192.0.2.1", [5000])) == {"synology"}


def test_a_page_that_makes_no_sense_takes_no_long_time():
    """As much of one as is read. Each of these took half a minute or more."""
    before = time.process_time()
    for piece in ("<title>a - Login</title>", "<title>", "<title>gw - Login</title>pfSens"):
        assert recognise.by_page(piece * (recognise._LARGEST // len(piece)), 443) == set()
    assert time.process_time() - before < 5
