"""The stored logins of a network discovery: who may choose them, what a search is given, and
what accepts one is added with one click."""

from __future__ import annotations

import datetime as dt
import re
from types import SimpleNamespace

import asyncssh
import pytest
from sqlalchemy import func, select, update

from app import credentials, sources, sync
from app.collectors import discovery, tries
from app.collectors.base import Listing, Observed
from app.models import (
    AuditEvent,
    Credential,
    Source,
    SourceRecord,
    SourceWay,
    SyncRun,
    UserSession,
    source_logins,
)
from app.security import utcnow
from tests.conftest import PASSWORD
from tests.test_matching import CARD, thing

RANGE = "192.0.2.0/24"
FORM = {"name": "net", "ranges": RANGE, "look": "quiet", "interval_minutes": "1440"}
HOST_KEY = asyncssh.generate_private_key("ssh-ed25519").export_public_key().decode().strip()
FINGERPRINT = asyncssh.import_public_key(HOST_KEY).get_fingerprint()


@pytest.fixture
def logins(db, settings) -> SimpleNamespace:
    def add(kind: str, name: str, **given: str) -> Credential:
        return credentials.create(db, kind, name, given, secret_key=settings.secret_key, by="admin")

    private = asyncssh.generate_private_key("ssh-ed25519").export_private_key().decode()
    found = SimpleNamespace(
        key=add("ssh_key", "the key", username="reader", private_key=private),
        snmp=add("snmp_v2c", "public one", community="S3cret-community"),
        password=add("password", "a password", username="reader", password="x"),
        more=[add("ssh_key", f"k{n}", username="u", private_key=private) for n in range(4)],
    )
    db.commit()
    return found


@pytest.fixture
def net(db, logins) -> Source:
    """A discovery that may try a key and a community."""
    ticked = {f"try_{one.id}": "yes" for one in (logins.key, logins.snmp)}
    found = sources.create(db, "discovery", FORM | ticked)
    db.commit()
    return found


def one(address: str, card: str = "", name: str = "", **accepts: Credential) -> Observed:
    facts = [("Ports", "22 SSH"), ("Name", name), ("Address", address), ("MAC address", card)]
    facts += [
        ("Ways", "snmp,ssh"),
        ("Accepts", ",".join(f"{way}:{login.id}" for way, login in accepts.items())),
        ("Host key", HOST_KEY if accepts.keys() & {"ssh", "cli"} else ""),
    ]
    return Observed(address or card, "found", name or address, facts=facts)


@pytest.fixture
def search(db, engine, settings, reads):
    """One search that found these, and tried the logins now."""

    def run(source: Source, *found: Observed) -> None:
        now = utcnow().isoformat()
        status = {"pinged": None, "tried": {}, "tried_at": now}
        reads[source.id] = Listing(list(found), complete=True, scopes={""}, status=status)
        sync.request(db, source.id, "request", "someone")
        db.commit()
        mine = SyncRun.source_id == source.id  # one that was added waits as well
        run_id = db.scalar(select(SyncRun.id).where(SyncRun.id.in_(sync.claim(db)), mine))
        sync.run(engine, settings, run_id)
        db.expire_all()
        assert db.get(SyncRun, run_id).state == "ok"

    return run


def record(db, address: str) -> int:
    return db.scalar(select(SourceRecord.id).where(SourceRecord.external_id == address))


def click(admin, net: Source, record_id: int, **form: str):
    return admin.submit(f"/sources/{net.id}/found/{record_id}/add", **form)


# ---- choosing them ----


def test_the_form(admin, db, logins):
    text = admin.get("/sources/new?kind=discovery").text
    assert "First store what InfraLedger signs in with" not in text
    boxes = re.findall(r'name="try_([0-9a-f-]+)" value="yes"( checked)?', text)
    keys = {str(login.id) for login in (logins.key, logins.snmp, *logins.more)}
    # No password, and nothing is chosen by itself.
    assert {box for box, _ in boxes} == keys and not any(ticked for _, ticked in boxes)
    ticked = {f"try_{logins.key.id}": "yes"}
    answer = admin.submit("/sources/new", kind="discovery", **FORM, **ticked)
    assert answer.status_code == 303
    source = db.scalar(select(Source))
    assert source.logins == [logins.key]
    text = admin.get(f"/sources/{source.id}/edit").text
    assert re.findall(r'name="try_([0-9a-f-]+)" value="yes" checked', text) == [str(logins.key.id)]
    # Another choice leads to the test, the same one back to the page.
    same = admin.submit(f"/sources/{source.id}/edit", **FORM, **ticked)
    assert same.headers["location"] == f"/sources/{source.id}"
    none = admin.submit(f"/sources/{source.id}/edit", **FORM)
    assert none.headers["location"] == f"/sources/{source.id}/test"
    db.expire_all()
    assert source.logins == []


def test_what_is_refused(admin, db, logins):
    def add(*chosen: object):
        ticked = {f"try_{one}": "yes" for one in chosen}
        return admin.submit("/sources/new", kind="discovery", **FORM, **ticked)

    for wrong in (logins.password.id, "nonsense", "00000000-0000-4000-8000-000000000000"):
        answer = add(wrong)
        assert answer.status_code == 400 and "Choose a stored login" in answer.text
    answer = add(logins.key.id, *(login.id for login in logins.more))
    assert answer.status_code == 400 and "4 SSH keys at most" in answer.text
    # What was ticked stays so.
    assert answer.text.count(" checked") == 5
    assert db.scalar(select(func.count()).select_from(Source)) == 0


def test_the_password_is_asked_for(admin, db, logins, net):
    def forget() -> None:
        db.execute(update(UserSession).values(confirmed_at=None))
        db.commit()

    kept = {f"try_{login.id}": "yes" for login in (logins.key, logins.snmp)}
    url = f"/sources/{net.id}/edit"
    forget()
    assert admin.submit(url, **FORM | {"look": "search"}, **kept).status_code == 303
    # Another range, or another login, sends one somewhere new.
    for more in ({"ranges": "192.0.3.0/24"}, {f"try_{logins.more[0].id}": "yes"}):
        given = FORM | kept | more
        asked = admin.submit(url, **given)
        assert asked.status_code == 400 and "Your current password" in asked.text
        assert admin.submit(url, **given, current=PASSWORD).status_code == 303
        forget()
    db.expire_all()
    assert len(net.logins) == 3
    assert admin.submit(url, **FORM | {"ranges": "192.0.3.0/24"}).status_code == 303


def test_a_login_that_is_tried_cannot_be_deleted(db, logins, net):
    with pytest.raises(credentials.CredentialError, match="still uses this login"):
        credentials.delete(db, logins.key)
    credentials.delete(db, logins.more[0])


def test_removing_the_discovery_lets_go_of_them(admin, db, logins, net):
    assert "login" in admin.get(f"/sources/{net.id}/remove").text
    assert admin.submit(f"/sources/{net.id}/remove").status_code == 303
    assert db.scalar(select(func.count()).select_from(source_logins)) == 0
    credentials.delete(db, logins.key)


# ---- what a search is given ----


def given(db, source: Source, settings) -> dict:
    return sources.opening(db, source, settings).args[0]


def test_nothing_without_a_choice(db, make, settings, logins):
    net = make("net", "discovery", ranges=RANGE)
    assert given(db, net, settings).keys() == {"ranges", "interval_minutes", "host", "seen"}


def test_the_logins_and_what_is_read_already(db, make, settings, logins, net, say):
    box = make("Box", host="192.0.2.5")
    box.ways.append(SourceWay(way="ssh", settings={"port": 22}, credential=logins.key))
    make("off", host="192.0.2.6")
    db.commit()
    fields = {"ip_address": "192.0.2.5, 192.0.2.7", "mac_address": CARD + "5"}
    say(box, thing("box", ("mac", CARD + "6"), key="self", fields=fields))
    found = sources._to_try(db, net, settings)
    assert [login.kind for login in found["logins"]] == ["snmp_v2c", "ssh_key"]
    assert found["logins"][0].given == {"community": "S3cret-community"}
    places = ("192.0.2.5", "192.0.2.7", CARD + "5", CARD + "6")
    assert {place: found["read"][place] for place in places} == dict.fromkeys(places, ["ssh"])
    assert "192.0.2.6" not in found["read"] and not found["problems"]


def test_a_login_that_cannot_be_opened(db, settings, logins, net):
    logins.key.secret = logins.snmp.secret
    db.commit()
    found = sources._to_try(db, net, settings)
    assert [login.name for login in found["logins"]] == ["public one"]
    assert found["problems"] == [
        "The stored login the key cannot be opened with the current key file."
    ]


def test_a_refusal_counts_until_the_login_changes(db, settings, logins, net, search):
    search(net, one("192.0.2.1"), one("192.0.2.2"))
    key, snmp = str(logins.key.id), str(logins.snmp.id)
    now = utcnow().isoformat()
    ended = {"card": "", "refused": {key: now, snmp: now, "gone": now}, "accepted": []}
    good = {"card": CARD, "refused": {}, "accepted": [key, snmp]}
    tried = {"192.0.2.1": ended, "192.0.2.2": good, "192.0.2.99": ended}
    net.status = {"tried": tried, "tried_at": now}
    db.commit()
    assert sources._tried(db, net) == {
        "192.0.2.1": ended | {"refused": {key: now, snmp: now}},
        "192.0.2.2": good,
    }
    logins.key.changed_at = utcnow() + dt.timedelta(seconds=1)
    db.commit()
    assert sources._tried(db, net) == {
        "192.0.2.1": ended | {"refused": {snmp: now}},
        "192.0.2.2": good | {"accepted": [snmp]},
    }
    sources.try_again(net)
    assert sources._tried(db, net) == {} and "tried_at" in net.status


def test_from_one_search_to_the_next(db, engine, settings, logins, net, monkeypatch):
    """The whole way: what a search learned is what the next one is given."""
    sent = []

    async def look(self):
        return [discovery.Host("192.0.2.1", says={"SNMP"}, ways={"ssh"})], None

    async def still_there(self, hosts):
        hosts[0].answered = True

    async def refuse(self, host, login):
        sent.append(login.name)
        return self._said_no(host, login)

    async def host_key(host, port):
        return tries.ssh.describe(HOST_KEY)

    monkeypatch.setattr(discovery.Client, "_look", look)
    monkeypatch.setattr(discovery.Client, "_see_who_is_there", still_there)
    monkeypatch.setattr(tries.Tries, "_try_snmp", refuse)
    monkeypatch.setattr(tries.Tries, "_try_key", refuse)
    monkeypatch.setattr(tries.ssh, "host_key", host_key)

    def once() -> None:
        sync.request(db, net.id, "request", "someone")
        db.commit()
        (run_id,) = sync.claim(db)
        sync.run(engine, settings, run_id)
        db.expire_all()
        assert db.get(SyncRun, run_id).state == "ok"

    once()
    assert set(net.status["tried"]["192.0.2.1"]["refused"]) == {
        str(logins.key.id),
        str(logins.snmp.id),
    }
    assert sorted(sent) == ["public one", "the key"]
    once()
    assert len(sent) == 2
    # Someone asks for it.
    sources.try_again(net)
    db.commit()
    once()
    assert len(sent) == 4
    # What it keeps has no secret in it.
    assert "S3cret" not in str(net.status)


# ---- adding what accepts one ----


def test_what_is_ready(admin, editor, db, logins, net, search):
    search(
        net,
        one("192.0.2.1", name="pc", ssh=logins.key, snmp=logins.snmp),
        one("192.0.2.2", snmp=logins.snmp),
        one("192.0.2.3"),
        one("192.0.2.4", ssh=logins.more[0]),  # not chosen
    )
    text = admin.get(f"/sources/{net.id}").text
    ready = text.split("Ready to add")[1].split("Found, not recorded yet")[0]
    assert ready.count("/add") == 2 and FINGERPRINT in ready
    assert ready.index("192.0.2.1<") < ready.index("192.0.2.2<")
    assert "the key" in ready and "192.0.2.3" not in ready and "192.0.2.4" not in ready
    # Nothing was added by that.
    assert db.scalar(select(func.count()).select_from(Source)) == 1
    text = editor.get(f"/sources/{net.id}").text
    assert "Ready to add" not in text and "the key" not in text and FINGERPRINT not in text
    first = record(db, "192.0.2.1")
    assert click(editor, net, first, fingerprint=FINGERPRINT).status_code == 403


def test_one_click(admin, db, logins, net, search):
    search(net, one("192.0.2.1", name="pc", ssh=logins.key, snmp=logins.snmp))
    first = record(db, "192.0.2.1")
    db.execute(update(UserSession).values(confirmed_at=None))
    db.commit()
    answer = click(admin, net, first, fingerprint=FINGERPRINT)
    assert answer.status_code == 303
    added = db.scalar(select(Source).where(Source.kind == "device"))
    assert (added.name, added.settings["host"]) == ("pc", "192.0.2.1")
    ways = {way.way: way for way in added.ways}
    assert ways["ssh"].credential == logins.key
    assert ways["ssh"].settings == {"port": 22, "host_key": HOST_KEY}
    assert ways["snmp"].credential == logins.snmp and ways["snmp"].settings == {"port": 161}
    assert added.rank == 200
    waiting = select(SyncRun.source_id).where(SyncRun.state == "queued")
    assert db.scalars(waiting).all() == [added.id]
    last = db.scalar(select(AuditEvent).order_by(AuditEvent.id.desc()))
    assert (last.event, last.detail) == ("source added", "pc")
    text = admin.get(answer.headers["location"]).text
    assert "pc was added" in text and "Ready to add" not in text
    # A second click adds nothing.
    again = click(admin, net, first, fingerprint=FINGERPRINT)
    assert again.status_code == 400 and "not ready" in again.text
    assert db.scalar(select(func.count()).select_from(Source)) == 2


def test_a_name_that_is_taken(admin, db, make, logins, net, search):
    make("PC", host="198.51.100.1")
    search(net, one("192.0.2.2", snmp=logins.snmp))
    record_id = record(db, "192.0.2.2")
    row = db.get(SourceRecord, record_id)
    row.raw = row.raw | {"facts": [*row.raw["facts"], ["Name", "gw" * 60]]}
    db.commit()
    assert click(admin, net, record_id).status_code == 303
    assert db.scalar(select(Source.id).where(Source.name == ("gw" * 60)[:100]))
    search(net, one("192.0.2.3", name="net", snmp=logins.snmp))
    assert click(admin, net, record(db, "192.0.2.3")).status_code == 303
    assert db.scalar(select(Source.id).where(Source.name == "net (192.0.2.3)"))


def test_another_way_for_what_is_read_already(admin, db, make, logins, net, search):
    box = make("box", host="192.0.2.1")
    box.ways.append(
        SourceWay(way="snmp", settings={"port": 161}, credential=logins.snmp, error="", refusals=0)
    )
    box.rank = 300
    db.commit()
    search(net, one("192.0.2.1", ssh=logins.key))
    first = record(db, "192.0.2.1")
    assert "Add to box" in admin.get(f"/sources/{net.id}").text
    assert click(admin, net, first, fingerprint=FINGERPRINT).status_code == 303
    db.expire_all()
    assert {way.way for way in box.ways} == {"snmp", "ssh"} and box.rank == 200
    assert db.scalar(select(func.count()).select_from(Source)) == 2


def test_one_that_is_read_at_another_address_is_looked_at_first(
    admin, db, make, logins, net, search, say
):
    box = make("box", host="192.0.2.5")
    box.ways.append(
        SourceWay(way="snmp", settings={"port": 161}, credential=logins.snmp, error="", refusals=0)
    )
    db.commit()
    fields = {"ip_address": "192.0.2.5, 192.0.2.1"}
    say(box, thing("box", ("mac", CARD + "5"), key="self", fields=fields))
    search(net, one("192.0.2.1", ssh=logins.key))
    text = admin.get(f"/sources/{net.id}").text.split("Ready to add")[1]
    assert f"/sources/{box.id}/edit?ways=" in text.split("Found, not recorded")[0]
    answer = click(admin, net, record(db, "192.0.2.1"), fingerprint=FINGERPRINT)
    assert answer.status_code == 400


def test_only_the_host_key_that_was_shown(admin, db, logins, net, search):
    search(net, one("192.0.2.1", ssh=logins.key))
    for shown in ({}, {"fingerprint": "SHA256:other"}):
        answer = click(admin, net, record(db, "192.0.2.1"), **shown)
        assert answer.status_code == 400 and "another host key" in answer.text
    assert db.scalar(select(func.count()).select_from(Source)) == 1


def test_what_is_not_ready_any_more(admin, db, make, logins, net, search):
    def refused() -> bool:
        answer = click(admin, net, record(db, "192.0.2.1"))
        return answer.status_code == 400 and "not ready" in answer.text

    here = one("192.0.2.1", snmp=logins.snmp)
    search(net, here)
    logins.snmp.changed_at = utcnow() + dt.timedelta(seconds=5)
    db.commit()
    assert refused()
    logins.snmp.changed_at = utcnow() - dt.timedelta(days=1)
    net.logins = [logins.key]
    db.commit()
    assert refused()
    net.logins = [logins.snmp]
    db.commit()
    search(net)  # it did not answer
    assert refused()
    # A record of another source, or of nothing.
    search(net, here)
    other = make("other", "discovery", ranges=RANGE)
    assert click(admin, other, record(db, "192.0.2.1")).status_code == 400
    assert click(admin, net, 2**40).status_code == 400
    assert click(admin, net, record(db, "192.0.2.1")).status_code == 303


def test_the_export_has_it(admin, db, logins, net, search):
    from tests.test_export import excel

    row = one("192.0.2.1", ssh=logins.key, snmp=logins.snmp)
    row.facts.append(("IPv6 addresses", "2001:db8::1"))
    search(net, row)
    (told,) = excel(admin, what=f"source:{net.id}")["Found in networks"]
    assert told["Accepts a stored login over"] == "SNMP, SSH"
    assert told["IPv6 addresses"] == "2001:db8::1"
    assert "2001:db8::1" in admin.get(f"/sources/{net.id}").text
