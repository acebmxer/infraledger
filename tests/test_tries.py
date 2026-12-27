"""Trying stored logins on what a network discovery found: on what, in which order, and how
often."""

from __future__ import annotations

import asyncio
from types import SimpleNamespace

import asyncssh
import pytest

from app.collectors import discovery, tries
from app.collectors.base import CollectorError, Refused
from app.collectors.discovery import Host
from app.collectors.tls import NotTrusted
from app.collectors.tries import Login, Tries
from tests.fake_snmp import COMMUNITY, FakeSnmp
from tests.fake_ssh import SERVER, FakeSsh

NOW, BEFORE = "2026-12-27T10:00:00+00:00", "2026-12-26T10:00:00+00:00"
CARD = "3c:ec:ef:30:00:01"


def key(name: str, user: str = "reader") -> Login:
    private = asyncssh.generate_private_key("ssh-ed25519").export_private_key().decode()
    return Login(name, name, "ssh_key", {"username": user, "private_key": private})


def v2c(name: str) -> Login:
    return Login(name, name, "snmp_v2c", {"community": name})


def v3(name: str) -> Login:
    return Login(name, name, "snmp_v3", {"username": name})


def attempt(hosts: list[Host], *logins: Login, before=None, read=None) -> Tries:
    one = Tries(logins, before or {}, read or {}, NOW, ())
    asyncio.run(one.run(hosts))
    return one


def ended(card: str = "", refused: tuple[str, ...] = (), accepted: tuple[str, ...] = ()) -> dict:
    return {
        "card": card,
        "refused": dict.fromkeys(refused, BEFORE),
        "accepted": list(accepted),
    }


@pytest.fixture
def network(monkeypatch):
    """What each address accepts, and every login that was sent to one."""
    there = SimpleNamespace(
        sent=[], accepts={}, silent=set(), keys={}, knows_v3=set(), asked_v3=[], system="Linux pc"
    )

    async def ask(addresses, *, everyone=True, only=()):
        assert not everyone and only == ("snmp",)
        there.asked_v3 = list(addresses)
        return {one: None for one in addresses if one in there.knows_v3}

    async def host_key(host: str, port: int) -> SimpleNamespace:
        if host not in there.keys:
            raise CollectorError("no host key")
        return SimpleNamespace(line=there.keys[host])

    def answer(host: str, login: str) -> None:
        there.sent.append((host, login))
        if host in there.silent:
            raise CollectorError("no answer")
        if login not in there.accepts.get(host, ()):
            raise Refused("no")

    class Session:
        def __init__(self, host, port, kind, given, *, timeout, retries):
            self.host, self.login = host, given.get("community") or given["username"]

        async def __aenter__(self):
            return self

        async def __aexit__(self, *_):
            pass

        async def get(self, *oids):
            answer(self.host, self.login)
            return [b"sw", None, None]

    class Client(tries.ssh.Client):
        def __init__(self, settings, given):
            super().__init__(settings, given)  # refuses a key that cannot be used
            self.login = given["username"]
            assert settings.get("host_key") == there.keys.get(self.host)

        async def greet(self):
            answer(self.host, self.login)
            system, _, name = there.system.partition(" ")
            return system, name

    monkeypatch.setattr(tries.announced, "ask", ask)
    monkeypatch.setattr(tries, "Session", Session)
    monkeypatch.setattr(tries.ssh, "host_key", host_key)
    monkeypatch.setattr(tries.ssh, "Client", Client)
    monkeypatch.setattr(tries.cli, "Client", Client)
    monkeypatch.setattr(tries, "_PAUSE", 0)
    return there


def test_the_safest_first_and_none_after_one_that_works(network):
    network.knows_v3 = {"192.0.2.1"}
    network.accepts = {"192.0.2.1": {"b3"}, "192.0.2.2": {"a2"}}
    one, two = Host("192.0.2.1"), Host("192.0.2.2", name="own")
    done = attempt([one, two], v3("a3"), v3("b3"), v2c("a2"), v2c("b2"))
    # What does not know SNMPv3 is sent no user of it.
    assert sorted(network.sent) == [
        ("192.0.2.1", "a3"),
        ("192.0.2.1", "b3"),
        ("192.0.2.2", "a2"),
    ]
    assert (one.accepts, two.accepts) == ({"snmp": "b3"}, {"snmp": "a2"})
    assert (one.name, two.name) == ("sw", "own") and "snmp" in one.ways
    assert done.ended["192.0.2.1"]["refused"] == {"a3": NOW}
    # Not sent, so not refused.
    assert done.ended["192.0.2.2"] == {"card": "", "refused": {}, "accepted": ["a2"]}


def test_what_was_refused_is_not_tried_again(network):
    network.accepts = {"192.0.2.1": {"new"}}
    before = {"192.0.2.1": ended(refused=("old",))}
    done = attempt([Host("192.0.2.1")], v2c("old"), v2c("new"), before=before)
    assert network.sent == [("192.0.2.1", "new")]
    assert done.ended["192.0.2.1"]["refused"] == {"old": BEFORE}
    # What was not found this time is not forgotten.
    done = attempt([], v2c("old"), before=before)
    assert done.ended == before


def test_it_goes_by_the_network_card(network):
    before = {
        "192.0.2.1": ended(CARD, refused=("old",)),
        "192.0.2.2": ended("3c:ec:ef:30:00:02", refused=("old",)),
    }
    # The first has another address now, and that of the second is now something else's.
    attempt(
        [Host("192.0.2.9", card=CARD), Host("192.0.2.2", card="3c:ec:ef:30:00:03")],
        v2c("old"),
        before=before,
    )
    assert network.sent == [("192.0.2.2", "old")]


def test_silence_after_it_worked_is_no_refusal(network):
    network.silent = {"192.0.2.1", "192.0.2.2"}
    before = {"192.0.2.1": ended(accepted=("good",))}
    done = attempt([Host("192.0.2.1"), Host("192.0.2.2")], v2c("good"), before=before)
    assert done.ended["192.0.2.1"] == ended()
    assert done.ended["192.0.2.2"]["refused"] == {"good": NOW}


def test_a_way_that_is_read_already_is_left_alone(network):
    network.keys = {"192.0.2.1": "k1", "192.0.2.2": "k2", "192.0.2.3": "k3"}
    hosts = [
        Host("192.0.2.1", ways={"ssh"}),
        Host("192.0.2.2", card=CARD, ways={"ssh"}),
        Host("192.0.2.3", name="PC", ways={"ssh"}),
    ]
    read = {"192.0.2.1": ["ssh"], CARD: ["cli"], "pc": ["snmp"]}
    attempt(hosts, key("k", "u"), v2c("c"), read=read)
    assert sorted(network.sent) == [
        ("192.0.2.1", "c"),
        ("192.0.2.2", "c"),
        ("192.0.2.3", "u"),
    ]


def test_one_device_at_several_addresses_gets_a_wrong_key_once(network):
    network.keys = {"192.0.2.1": "same", "192.0.2.2": "same", "192.0.2.3": "other"}
    network.accepts = {"192.0.2.1": {"b"}, "192.0.2.2": {"b"}}
    hosts = [Host(address, ways={"ssh"}) for address in network.keys]
    done = attempt(hosts, key("ka", "a"), key("kb", "b"))
    assert sorted(network.sent) == [
        ("192.0.2.1", "a"),
        ("192.0.2.1", "b"),
        ("192.0.2.2", "b"),
        ("192.0.2.3", "a"),
        ("192.0.2.3", "b"),
    ]
    assert hosts[1].accepts == {"ssh": "kb"} and hosts[1].host_key == "same"
    assert done.ended["192.0.2.2"]["refused"] == {"ka": NOW}


@pytest.mark.parametrize(
    ("system", "ways", "accepted"),
    [
        ("FreeBSD gw", {"ssh"}, "ssh"),
        ("Darwin mac", {"ssh"}, ""),
        ("", {"ssh", "cli"}, "cli"),
        ("", {"cli"}, "cli"),
        ("Linux pc", {"winrm"}, None),
    ],
)
def test_which_way_a_key_is_good_for(network, system, ways, accepted):
    network.system = system
    network.keys, network.accepts = {"192.0.2.1": "k"}, {"192.0.2.1": {"u"}}
    host = Host("192.0.2.1", ways=set(ways))
    done = attempt([host], key("k", "u"))
    assert list(host.accepts) == ([accepted] if accepted else [])
    assert bool(network.sent) == (accepted is not None)
    assert bool(done.ended["192.0.2.1"]["refused"]) == (accepted == "")


def test_nothing_is_sent_to_who_shows_another_host_key(network, monkeypatch):
    class Client:
        def __init__(self, *_):
            pass

        async def greet(self):
            raise NotTrusted("another")

    network.keys = {"192.0.2.1": "k"}
    monkeypatch.setattr(tries.ssh, "Client", Client)
    host = Host("192.0.2.1", ways={"ssh"})
    assert attempt([host], key("k")).ended["192.0.2.1"] == ended() and not host.accepts


def test_a_key_that_cannot_be_used_is_told(network):
    network.keys, network.accepts = {"192.0.2.1": "k"}, {"192.0.2.1": {"u"}}
    broken = Login("x", "Old key", "ssh_key", {"username": "u", "private_key": "nonsense"})
    host = Host("192.0.2.1", ways={"ssh"})
    done = attempt([host], broken, key("k", "u"))
    assert host.accepts == {"ssh": "k"}
    assert len(done.problems) == 1 and done.problems[0].startswith("Old key: ")


def test_what_there_is_no_time_for_waits(network, monkeypatch):
    monkeypatch.setattr(tries, "_LONGEST", -1)
    network.keys = {"192.0.2.1": "k"}
    done = attempt([Host("192.0.2.1", ways={"ssh"})], v2c("c"), key("k"))
    assert not network.sent and not done.ended["192.0.2.1"]["refused"]
    assert "not enough time" in done.problems[0]


# ---- in a search ----


@pytest.fixture
def quiet(monkeypatch, network):
    """A search without a real network, where one address answers."""

    async def nothing(*_, **__):
        return None

    async def knock(address: str, port: int) -> str | None:
        return "SSH-2.0-OpenSSH_10.0" if (address, port) == ("192.0.2.1", 22) else None

    async def ask(addresses, *, everyone=True, only=()):
        return {}

    async def name(address: str) -> str:
        return ""

    monkeypatch.setattr(discovery, "_open_pings", nothing)
    monkeypatch.setattr(discovery, "_knock", knock)
    monkeypatch.setattr(discovery, "_name", name)
    monkeypatch.setattr(tries.announced, "ask", ask)
    network.keys = {"192.0.2.1": "k", "192.0.2.2": "k2"}
    network.accepts = {"192.0.2.1": {"u", "c"}, "192.0.2.2": {"u", "c"}}
    return network


@pytest.mark.parametrize("look", list(discovery.LOOKS))
def test_only_on_what_is_there_and_in_the_ranges(quiet, look):
    seen = [
        discovery.Seen("192.0.2.1", CARD, by="gw"),
        discovery.Seen("192.0.2.2", "", by="gw"),  # does not answer
        discovery.Seen("2001:db8::1", "", by="gw"),
    ]
    given = {"ranges": "192.0.2.0/29", "look": look, "seen": seen, "at": NOW}
    # Not without an admin who chose one.
    listing = discovery.read(discovery.connect(given, {}))
    assert not quiet.sent and listing.status.keys() == {"pinged"}
    given["logins"] = [v2c("c"), key("k", "u")]
    client = discovery.connect(given, {})
    checks, _ = discovery.check(client)
    assert not quiet.sent and checks[-1] == (
        "Stored logins that a search tries, and this test does not",
        2,
        "",
    )
    listing = discovery.read(client)
    assert {host for host, _ in quiet.sent} == {"192.0.2.1"}
    facts = {row.external_id: dict(row.facts) for row in listing.objects}
    assert facts["192.0.2.1"]["Accepts"] == "snmp:c,ssh:k"
    assert facts["192.0.2.1"]["Host key"] == "k" and facts["192.0.2.1"]["Name"] in ("sw", "pc")
    assert not facts["192.0.2.2"]["Accepts"]
    assert listing.status["tried_at"] == NOW and list(listing.status["tried"]) == ["192.0.2.1"]
    assert not listing.problems


# ---- with real servers ----


def test_a_real_ssh_server(monkeypatch):
    fake = FakeSsh(SERVER)
    try:
        monkeypatch.setattr(tries, "_SSH", fake.port)
        monkeypatch.setattr(tries, "_PAUSE", 0)
        host = Host("127.0.0.1", ways={"ssh"})
        good = Login("good", "good", "ssh_key", fake.login)
        done = attempt([host], key("bad"), good)
        assert host.accepts == {"ssh": "good"} and host.name == "db01"
        assert host.host_key == fake.settings["host_key"]
        assert list(done.ended["127.0.0.1"]["refused"]) == ["bad"]
        # Nothing but its name and system was asked.
        assert fake.asked == ["greeting"]
        # The same key where only a command line fits.
        host = Host("127.0.0.1", ways={"cli"})
        attempt([host], good)
        assert host.accepts == {"cli": "good"} and fake.asked == ["greeting"]
    finally:
        fake.close()


def test_a_real_snmp_device(monkeypatch):
    fake = FakeSnmp("switch-cisco")
    try:
        monkeypatch.setattr(tries, "_SNMP", fake.port)

        async def ask(addresses, *, everyone=True, only=()):
            return dict.fromkeys(addresses)

        monkeypatch.setattr(tries.announced, "ask", ask)
        user = Login("user", "user", "snmp_v3", fake.login)
        other = Login("other", "other", "snmp_v3", fake.login | {"username": "nobody"})
        host = Host("127.0.0.1")
        done = attempt([host], other, user)
        assert host.accepts == {"snmp": "user"} and host.name
        assert list(done.ended["127.0.0.1"]["refused"]) == ["other"]
        host = Host("127.0.0.1")
        done = attempt([host], v2c("wrong"), v2c(COMMUNITY))
        assert host.accepts == {"snmp": COMMUNITY}
        assert list(done.ended["127.0.0.1"]["refused"]) == ["wrong"]
        # One that may read nothing of use.
        fake.rows = {(1, 3, 6, 1, 9): b"x"}
        host = Host("127.0.0.1")
        attempt([host], v2c(COMMUNITY))
        assert not host.accepts
    finally:
        fake.close()


def test_a_login_is_never_shown():
    assert "S3cret" not in repr(Login("1", "a", "snmp_v2c", {"community": COMMUNITY}))
