"""Signing in with Kerberos, against a real Kerberos server and a pretend Windows."""

from __future__ import annotations

import re

import pytest
from sqlalchemy import select

from app.collectors import kerberos, winrm, winrm_client
from app.collectors.base import CollectorError, Refused
from app.models import Source
from tests.fake_kdc import AVAILABLE, DOMAIN, FakeKdc
from tests.fake_winrm import LOGIN, FakeWinrm
from tests.test_devices import add_login

NAME = f"{LOGIN['username']}@{DOMAIN}"
MEMBER = LOGIN | {"username": NAME}
real = pytest.mark.skipif(not AVAILABLE, reason="there is no Kerberos server to start")


@pytest.fixture(scope="module")
def server(tmp_path_factory):
    password = LOGIN["password"]
    users = dict.fromkeys((LOGIN["username"], "gone", "stale"), password)
    one = FakeKdc(tmp_path_factory.mktemp("kdc"), users, ["http/localhost"])
    one.manage(f'modprinc -allow_tix "gone\\@{DOMAIN}"')
    one.manage(f'modprinc +needchange "stale\\@{DOMAIN}"')
    yield one
    one.close()


@pytest.fixture
def kdc(server, monkeypatch):
    """Where DNS would name the domain controller, it is known already."""
    monkeypatch.setattr(kerberos, "PORT", server.port)
    known = f"{DOMAIN.upper()} = {{{{\n kdc = 127.0.0.1:{server.port}\n}}}}\n"
    monkeypatch.setattr(kerberos, "_CONFIG", kerberos._CONFIG + known)
    monkeypatch.setenv("KRB5_CONFIG", "/dev/null")
    monkeypatch.setenv("KRB5_KTNAME", str(server.keys))
    monkeypatch.setenv("KRB5RCACHENAME", "none:")
    return server


@pytest.fixture
def windows(tmp_path, monkeypatch):
    made = []

    def make(with_tls: bool = False, **changes: object) -> FakeWinrm:
        fake = FakeWinrm(tmp_path, monkeypatch, with_tls=with_tls)
        for name, value in changes.items():
            setattr(fake, name, value)
        if not with_tls:
            for module in (winrm, winrm_client):
                monkeypatch.setattr(module, "PLAIN", fake.server.server_port)
        made.append(fake)
        return fake

    yield make
    for one in made:
        one.close()


def sign_in(fake: FakeWinrm, login: dict[str, str] = MEMBER, **settings: object) -> str:
    """How the connection test says it was."""
    how = fake.settings | {"host": "localhost"} | settings
    rows, _ = winrm.check(winrm.connect(how, login))
    return next(words for what, words, _ in rows if what == "Sign-in")


# ---- the ticket ----


@real
@pytest.mark.parametrize("name", [NAME, LOGIN["username"]])
def test_a_ticket_is_only_in_memory_and_goes_away(kdc, name):
    with kerberos.Ticket(name, LOGIN["password"], [DOMAIN], "127.0.0.1") as ticket:
        assert ticket.credential.ccache.startswith("MEMORY:")
        folder = ticket._folder.name
    with pytest.raises(FileNotFoundError):
        open(f"{folder}/krb5.conf")


@real
@pytest.mark.parametrize(
    ("name", "password", "words"),
    [
        (NAME, "wrong", "the username or password is wrong"),
        (f"gone@{DOMAIN}", LOGIN["password"], "disabled, locked out or expired"),
        (f"stale@{DOMAIN}", LOGIN["password"], "has expired, or must be changed first"),
    ],
)
def test_the_domain_says_no(kdc, name, password, words):
    with pytest.raises(kerberos.Denied, match=words):
        kerberos.Ticket(name, password, [DOMAIN], "127.0.0.1")


@real
def test_a_user_that_the_domain_does_not_have(kdc):
    with pytest.raises(kerberos.NotPossible, match=f"{DOMAIN} knows no such user"):
        kerberos.Ticket(f"nobody@{DOMAIN}", "x", [DOMAIN], "127.0.0.1")


def test_a_domain_controller_without_kerberos(monkeypatch):
    monkeypatch.setattr(kerberos, "PORT", 1)
    with pytest.raises(kerberos.NotPossible, match="127.0.0.1 does not answer on port 1"):
        kerberos.Ticket(NAME, "x", [DOMAIN], "127.0.0.1")


def test_no_line_of_the_settings_can_come_from_a_name(monkeypatch):
    monkeypatch.setattr(kerberos, "_answers", lambda controller: None)
    for domain in ("a.test\n[x]", "a}.test", ""):
        with pytest.raises(kerberos.NotPossible, match="characters that it cannot have"):
            kerberos.Ticket("reader", "x", [domain], "127.0.0.1")


@pytest.mark.parametrize(
    ("username", "host", "domains"),
    [
        ("reader@ad.example.test", "files01.ad.example.test", ["ad.example.test"]),
        # An address for email, or a computer in a domain below.
        ("reader@example.test", "files01.ad.example.test", ["example.test", "ad.example.test"]),
        ("reader@ad.example.test", "files01", ["ad.example.test"]),
        ("reader@AD", "files01.ad.example.test", ["ad.example.test"]),
        ("AD\\reader", "files01.ad.example.test", ["ad.example.test"]),
        ("ad.example.test\\reader", "files01", ["ad.example.test"]),
    ],
)
def test_which_domain_a_login_is_of(username, host, domains):
    assert kerberos.domains_of(username, host) == domains


@pytest.mark.parametrize(
    ("username", "host", "words"),
    [
        ("reader@ad.example.test", "192.0.2.31", "needs its name"),
        ("reader@ad.example.test", "2001:db8::31", "needs its name"),
        ("reader", "files01.ad.example.test", "names no domain"),
        (".\\reader", "files01.ad.example.test", "of the computer itself"),
        ("FILES01\\reader", "files01.ad.example.test", "of the computer itself"),
        # It can be another domain, with someone of the same name.
        ("OTHER\\reader", "files01.ad.example.test", "name@example.com"),
        ("AD\\reader", "files01", "name@example.com"),
        ("reader@AD", "files01", "name@example.com"),
    ],
)
def test_which_logins_cannot_use_it(username, host, words):
    with pytest.raises(kerberos.NotPossible, match=words):
        kerberos.domains_of(username, host)


@pytest.mark.parametrize(
    ("number", "words"),
    [
        (37, "clocks do not agree"),
        (7, "no computer with the name files01"),
        (14, "no encryption that is still safe"),
        (60, "error 60"),
    ],
)
def test_what_was_missing(number, words):
    problem = OSError()
    # As the library has it: without a sign.
    problem.min_code = kerberos._BASE + number + 2**32
    outer = ValueError()
    outer.__cause__ = problem
    assert words in kerberos.why(outer, "files01")


def test_a_domain_that_dns_does_not_know():
    words = kerberos._words(kerberos._BASE + 220, DOMAIN, "")
    assert f"DNS names no domain controller for {DOMAIN}" in words


# ---- a computer with Windows ----


@real
@pytest.mark.parametrize("with_tls", [False, True])
def test_windows_with_kerberos(kdc, windows, with_tls):
    # One that insists on the certificate, and has turned NTLM off.
    fake = windows(with_tls, strict=with_tls, ntlm=False)
    assert sign_in(fake, only_kerberos=True) == "Kerberos"
    assert (fake.signed_in, fake.refused, fake.ways) == (1, 0, ["kerberos"])
    # The password is in none of it, and neither is anything that was asked.
    assert not any(b"SELECT" in one or b"Kiezel" in one for one in fake.plain)


@real
def test_windows_that_only_calls_it_kerberos(kdc, windows):
    fake = windows(offers="Kerberos")
    assert sign_in(fake) == "Kerberos"


def test_ntlm_is_tied_to_the_certificate(windows):
    fake = windows(True, strict=True)
    assert "NTLM, because" in sign_in(fake, LOGIN) and fake.signed_in == 1


@real
def test_ntlm_where_kerberos_does_not_work(kdc, windows):
    fake = windows()
    words = sign_in(fake, host="127.0.0.1", login=LOGIN)
    assert words.startswith("NTLM, because Kerberos did not work") and "needs its name" in words
    assert fake.ways == ["ntlm"]


@real
def test_only_kerberos_never_tries_ntlm(kdc, windows):
    fake = windows()
    for how in ({"host": "127.0.0.1"}, {"login": LOGIN}):
        with pytest.raises(CollectorError, match="may use nothing else") as told:
            sign_in(fake, only_kerberos=True, **how)
        assert not isinstance(told.value, Refused)
    assert fake.ways == []


@real
def test_a_wrong_password_is_not_tried_again_with_ntlm(kdc, windows):
    fake = windows()
    with pytest.raises(Refused, match="the username or password is wrong"):
        sign_in(fake, MEMBER | {"password": "wrong"})
    assert fake.ways == []


@real
def test_a_computer_that_does_not_take_the_ticket(kdc, windows, monkeypatch, tmp_path):
    monkeypatch.setenv("KRB5_KTNAME", str(tmp_path / "none"))
    fake = windows()
    with pytest.raises(CollectorError, match="localhost did not accept it"):
        sign_in(fake, only_kerberos=True)
    assert fake.ways == ["kerberos"]
    # A login of the domain, which this one does not know with NTLM.
    with pytest.raises(Refused) as told:
        sign_in(fake)
    assert "NTLM may be turned off there. Kerberos did not work either" in str(told.value)
    assert fake.ways == ["kerberos", "kerberos", "ntlm"]


# ---- the form ----


def test_only_kerberos_on_the_form_of_a_device(admin, db):
    login = add_login(admin, db, "password", **LOGIN)
    given = {"kind": "device", "name": "files01", "address": "files01.ad.example.test"}
    given |= {"interval_minutes": "1440"}
    for way in ("winrm", "windows_docker"):
        given |= {f"{way}_credential_id": login}
    admin.submit("/sources/new", **given)
    source = db.scalar(select(Source))
    fields = re.findall(r'name="(\w+)_sign_in"', admin.get("/sources/1/edit").text)
    assert fields == ["winrm", "windows_docker"]

    def kept() -> dict[str, dict[str, object]]:
        db.expire_all()
        return {way.way: way.settings for way in source.ways}

    assert kept() == {"winrm": {"port": 5985}, "windows_docker": {"port": 5985}}
    # What an admin trusted stays, and a login that was refused can be tried again.
    way = next(way for way in source.ways if way.way == "winrm")
    way.settings, way.refusals, way.error = {"port": 5985, "certificate": "PEM"}, 2, "No."
    db.commit()
    changed = admin.submit("/sources/1/edit", **given, winrm_sign_in="kerberos")
    assert changed.headers["location"] == "/sources/1/test"
    assert kept()["winrm"] == {"port": 5985, "certificate": "PEM", "only_kerberos": True}
    assert kept()["windows_docker"] == {"port": 5985}
    assert (way.refusals, way.error) == (0, "")
    page = admin.get("/sources/1/edit").text
    assert page.count('<option value="kerberos" selected>') == 1
    assert admin.submit("/sources/1/edit", **given, winrm_sign_in="ntlm").status_code == 400
    admin.submit("/sources/1/edit", **given, winrm_sign_in="")
    assert kept()["winrm"] == {"port": 5985, "certificate": "PEM"}
