"""The first account, signing in and out, sessions, passwords and users."""

from __future__ import annotations

import datetime as dt
import logging
from dataclasses import replace

import pytest
from fastapi import Request
from sqlalchemy import func, select, update
from uvicorn.middleware.proxy_headers import ProxyHeadersMiddleware

from app.dependencies import safe_next
from app.models import AuditEvent, LoginAttempt, User, UserSession
from app.resetpw import reset
from app.security import client_ip, purge_expired, start_attempt, token_hash, utcnow
from tests.conftest import PASSWORD, Browser

NEW = "another-long-password"


def login(browser, username="admin", password=PASSWORD, **more):
    return browser.post("/login", data={"username": username, "password": password, **more})


# ---- first account ----


def _first(browser, code, **more):
    form = {"code": code, "username": "boss", "password": NEW, "password_again": NEW, **more}
    return browser.post("/setup", data=form)


def test_the_first_account_needs_the_code_from_the_log(open_browser, db, caplog):
    with caplog.at_level(logging.WARNING, "infraledger.web"):
        browser = open_browser()
    assert browser.get("/").headers["location"].startswith("/login")
    assert browser.get("/login").headers["location"] == "/setup"
    assert _first(browser, "wrong").status_code == 401
    assert db.scalar(select(User)) is None

    code = caplog.text.split("setup code: ")[1].split()[0]
    assert _first(browser, code, password_again="different").status_code == 400
    assert _first(browser, code).status_code == 303
    assert "boss" in browser.get("/").text
    assert db.scalar(select(User)).role == "admin"
    # Once there is an account the page is closed, code or not.
    assert _first(browser, code, username="second").headers["location"] == "/"
    assert len(db.scalars(select(User)).all()) == 1


def test_the_setup_code_cannot_be_guessed_endlessly(open_browser):
    browser = open_browser()
    answers = [_first(browser, f"guess-{n}").status_code for n in range(6)]
    assert answers == [401] * 5 + [429]
    assert _first(browser, browser.app.state.setup_code).status_code == 429


def test_the_first_account_can_be_made_only_once(open_browser, admin, db):
    """Two web containers, or two people at once: the database decides."""
    late = open_browser()
    late.app.state.setup_code = "code"
    assert _first(late, "code").headers["location"] == "/"
    assert [user.username for user in db.scalars(select(User))] == ["admin"]


# ---- signing in and out ----


def test_wrong_passwords_and_unknown_names_answer_alike(admin, open_browser):
    browser = open_browser()
    wrong, unknown = login(browser, password="no"), login(browser, username="admix", password="no")
    assert wrong.status_code == unknown.status_code == 401
    assert wrong.text.replace("admin", "admix") == unknown.text


def test_too_many_tries_lock_an_address_for_a_while(admin, open_browser, db):
    browser = open_browser()
    assert [login(browser, password="no").status_code for _ in range(6)] == [401] * 5 + [429]
    assert login(browser).status_code == 429  # even with the right password
    # The refused tries did not count, so the wait is over on time.
    db.execute(update(LoginAttempt).values(attempted_at=utcnow() - dt.timedelta(minutes=16)))
    db.commit()
    assert login(browser).status_code == 303


def test_an_own_account_does_not_buy_more_guesses_at_another(admin, viewer, open_browser):
    browser = open_browser()
    assert [login(browser, password="no").status_code for _ in range(4)] == [401] * 4
    assert login(browser, "viewer").status_code == 303
    form = {"current": PASSWORD, "password": NEW, "password_again": NEW}
    assert viewer.submit("/account/password", **form).status_code == 303
    assert [login(browser, password="no").status_code for _ in range(2)] == [401, 429]


def test_signing_in_does_not_use_up_tries(admin, open_browser):
    assert [login(open_browser()).status_code for _ in range(7)] == [303] * 7


def test_signing_out_ends_the_session_for_real(admin):
    cookie = admin.cookies["infraledger_session"]
    assert admin.submit("/logout").status_code == 303
    admin.cookies.set("infraledger_session", cookie)
    assert admin.get("/").status_code == 303


def test_the_database_holds_no_usable_session(admin, db):
    assert admin.cookies["infraledger_session"] != db.scalar(select(UserSession)).token_hash


@pytest.mark.parametrize(
    "aged", [{"expires_at": dt.timedelta(seconds=1)}, {"created_at": dt.timedelta(hours=169)}]
)
def test_sessions_end(admin, db, aged):
    assert admin.get("/").status_code == 200
    db.execute(update(UserSession).values({k: utcnow() - v for k, v in aged.items()}))
    db.commit()
    assert admin.get("/").status_code == 303
    assert db.scalar(select(UserSession)) is None


def test_use_keeps_a_session_open_but_never_past_its_longest_life(admin, db, settings):
    started = utcnow() - dt.timedelta(hours=settings.session_max_hours - 1)
    soon = utcnow() + dt.timedelta(minutes=5)
    db.execute(update(UserSession).values(created_at=started, expires_at=soon))
    db.commit()
    assert admin.get("/").status_code == 200
    left = db.scalar(select(UserSession.expires_at)) - utcnow()
    assert dt.timedelta(minutes=55) < left <= dt.timedelta(hours=1)


def test_the_cookie_is_protected(admin, open_browser):
    plain = login(open_browser()).headers["set-cookie"].lower()
    assert "httponly" in plain and "samesite=lax" in plain and "secure" not in plain
    for mode in ("self", "proxy"):
        assert "secure" in login(open_browser(tls=mode)).headers["set-cookie"].lower()


def test_signing_in_returns_to_the_page_asked_for(admin, open_browser):
    browser = open_browser()
    assert browser.get("/assets?kind=vm").headers["location"] == "/login?next=/assets%3Fkind%3Dvm"
    assert login(browser, next="/assets?kind=vm").headers["location"] == "/assets?kind=vm"


@pytest.mark.parametrize("url", ["//evil.example", "https://evil.example", "/\\evil", "/a\nb", ""])
def test_signing_in_never_leads_to_another_site(url):
    assert safe_next(url) == "/"


# ---- passwords ----


def test_changing_a_password_signs_other_browsers_out(admin, open_browser, db):
    other = open_browser()
    login(other)
    form = {"current": PASSWORD, "password": NEW, "password_again": NEW}
    assert admin.submit("/account/password", **form | {"current": "no"}).status_code == 400
    assert admin.submit("/account/password", **form | {"password": "short"}).status_code == 400
    assert other.get("/").status_code == 200
    assert admin.submit("/account/password", **form).status_code == 303
    assert admin.get("/").status_code == 200 and other.get("/").status_code == 303
    assert login(other).status_code == 401 and login(other, password=NEW).status_code == 303


def test_resetting_a_password_on_the_server(admin, open_browser, db):
    db.execute(update(User).values(disabled=True))
    db.commit()
    assert reset(db, "ADMIN", NEW, NEW) == "admin"
    assert admin.get("/").status_code == 303
    assert login(open_browser(), password=NEW).status_code == 303


# ---- users ----


def _id(db, username) -> int:
    return db.scalar(select(User.id).where(User.username == username))


def test_an_admin_manages_accounts(admin, open_browser, db):
    form = {"username": "pat", "password": NEW, "password_again": NEW, "role": "viewer"}
    assert admin.submit("/users", **form).status_code == 303
    assert admin.submit("/users", **form | {"username": "PAT"}).status_code == 400
    assert admin.submit("/users", **form | {"username": "a b"}).status_code == 400
    assert admin.submit("/users", **form | {"username": "x", "role": "root"}).status_code == 400
    pat, url = open_browser(), f"/users/{_id(db, 'pat')}"
    login(pat, "pat", NEW)
    assert pat.get("/assets/new").status_code == 403
    admin.submit(f"{url}/role", role="editor")
    assert pat.get("/assets/new").status_code == 200
    admin.submit(f"{url}/disabled", disabled="yes")
    assert pat.get("/").status_code == 303 and login(pat, "pat", NEW).status_code == 401
    admin.submit(f"{url}/disabled", disabled="no")
    admin.submit(f"{url}/password", password=PASSWORD, password_again=PASSWORD)
    assert login(pat, "pat").status_code == 303
    assert "pat" in admin.get(f"{url}/delete").text
    assert admin.submit(f"{url}/delete").status_code == 303
    assert pat.get("/").status_code == 303 and _id(db, "pat") is None


def test_history_keeps_the_name_of_a_deleted_user(admin, editor, db):
    editor.submit("/assets/new", kind="device", name="box")
    admin.submit(f"/users/{_id(db, 'editor')}/delete")
    assert '<td class="nowrap">editor</td>' in admin.get("/changes").text


def test_nobody_changes_their_own_account_from_the_users_page(admin, db):
    url = f"/users/{_id(db, 'admin')}"
    for path, form in (("role", {"role": "viewer"}), ("disabled", {"disabled": "yes"})):
        assert admin.submit(f"{url}/{path}", **form).status_code == 400
    assert admin.submit(f"{url}/delete").status_code == 400
    assert db.get(User, _id(db, "admin")).role == "admin"


def test_the_activity_log_names_who_did_what_and_no_password(admin, open_browser, db, caplog):
    with caplog.at_level(logging.INFO):
        login(open_browser(), "nobody\nfake line", "a-typed-password")
        form = {"username": "pat", "password": NEW, "password_again": NEW, "role": "viewer"}
        admin.submit("/users", **form)
    events = [(e.username, e.event) for e in db.scalars(select(AuditEvent).order_by(AuditEvent.id))]
    assert ("nobody\nfake line", "sign-in failed") in events and ("admin", "user added") in events
    page = admin.get("/activity").text
    assert "user added" in page
    for text in (page, caplog.text):
        assert NEW not in text and "a-typed-password" not in text
    assert "nobody\nfake" not in caplog.text


def test_the_worker_clears_what_has_expired(admin, db, settings):
    db.add(LoginAttempt(ip="192.0.2.1", attempted_at=utcnow() - dt.timedelta(hours=1)))
    db.add(LoginAttempt(ip="192.0.2.2"))
    old = utcnow() - dt.timedelta(days=1)
    db.add(UserSession(token_hash="x", user_id=1, created_at=old, expires_at=old))
    db.commit()
    purge_expired(db, settings)
    db.commit()
    assert db.scalars(select(LoginAttempt.ip)).all() == ["192.0.2.2"]
    assert len(db.scalars(select(UserSession)).all()) == 1


def test_the_theme_is_remembered(admin):
    assert 'data-theme="system"' in admin.get("/").text
    answer = admin.submit("/theme", theme="dark", next="/assets")
    assert answer.headers["location"] == "/assets"
    assert 'data-theme="dark"' in admin.get("/").text


def test_a_locked_out_address_gets_one_entry_and_not_one_per_try(admin, open_browser, db):
    browser = open_browser()
    for _ in range(12):
        login(browser, password="no")
    blocked = AuditEvent.event == "sign-in blocked"
    query = select(func.count()).select_from(AuditEvent).where(blocked)
    assert db.scalar(query) == 1
    # The next time that it is locked out, there is another.
    db.execute(update(LoginAttempt).values(attempted_at=utcnow() - dt.timedelta(minutes=16)))
    db.commit()
    for _ in range(12):
        login(browser, password="no")
    assert db.scalar(query) == 2


@pytest.mark.parametrize(
    ("first", "second", "together"),
    [
        ("2001:db8:1:2::1", "2001:db8:1:2:ffff::9", True),
        ("2001:db8:1:2::1", "2001:db8:1:3::1", False),
        ("192.0.2.1", "192.0.2.2", False),
        ("::ffff:192.0.2.1", "192.0.2.1", True),
        ("::1", "::2", True),
        ("account 1", "account 2", False),
    ],
)
def test_what_tries_are_counted_under(db, settings, first, second, together):
    settings = replace(settings, login_max_attempts=1)
    assert start_attempt(db, first, settings) is not None
    assert (start_attempt(db, second, settings) is None) is together


@pytest.mark.parametrize(
    ("said", "address"),
    [
        ("192.0.2.1", "192.0.2.1"),
        ("2001:DB8:0::1", "2001:db8::1"),
        ("::ffff:192.0.2.1", "192.0.2.1"),
        ("fe80::1%" + "x" * 5000, "fe80::1"),
        ("account 1", "unknown"),
        ("refused 192.0.2.1", "unknown"),
        ("192.0.2.1\nfake line", "unknown"),
        ("", "unknown"),
    ],
)
def test_only_an_address_is_taken_for_one(said, address):
    assert client_ip(Request({"type": "http", "client": (said, 0)})) == address


def test_a_visitor_behind_a_proxy_cannot_make_up_who_it_is(admin, db):
    """What a proxy passes on can start with whatever the visitor sent."""
    proxy = ProxyHeadersMiddleware(admin.app, trusted_hosts="testclient")
    browser = Browser(proxy, follow_redirects=False)

    def tries(*said: str, username: str = "admin") -> list[int]:
        form = {"username": username, "password": "no"}
        return [
            browser.post("/login", data=form, headers={"X-Forwarded-For": one}).status_code
            for one in said
        ]

    assert tries(*(f"account {n}" for n in range(6))) == [401] * 5 + [429]
    assert tries(*(f"2001:db8::{n}%{n}" for n in range(1, 7))) == [401] * 5 + [429]
    # The account has no tries left now, so this one is for another name.
    assert tries("192.0.2.1", username="someone") == [401]
    seen = set(db.scalars(select(LoginAttempt.ip)))
    assert seen == {
        "unknown",
        "refused unknown",
        "2001:db8::/64",
        "refused 2001:db8::/64",
        "192.0.2.1",
        f"username {token_hash('admin')}",
        f"username {token_hash('someone')}",
    }
    # The activity log has the whole address, not the network.
    assert "2001:db8::3" in set(db.scalars(select(AuditEvent.ip)))


# ---- guesses at one account from many addresses ----


@pytest.fixture
def guess(admin):
    """Tries from a new address each time, as someone with many of them does."""
    proxy = ProxyHeadersMiddleware(admin.app, trusted_hosts="testclient")
    count = iter(range(1, 250))

    def make(browser=None, username="admin", password="no") -> int:
        browser = browser or Browser(proxy, follow_redirects=False)
        form = {"username": username, "password": password}
        said = {"X-Forwarded-For": f"192.0.2.{next(count)}"}
        return browser.post("/login", data=form, headers=said).status_code

    make.new_browser = lambda: Browser(proxy, follow_redirects=False)
    return make


def _later(db):
    db.execute(update(LoginAttempt).values(attempted_at=utcnow() - dt.timedelta(minutes=16)))
    db.commit()


def test_many_addresses_do_not_get_more_guesses_at_one_account(guess, viewer, db):
    assert [guess() for _ in range(12)] == [401] * 10 + [429] * 2
    assert guess(username="ADMIN", password=PASSWORD) == 429  # even with the right password
    assert guess(username="viewer", password=PASSWORD) == 303
    blocked = select(AuditEvent.detail).where(AuditEvent.event == "sign-in blocked")
    assert db.scalars(blocked).all() == ["too many wrong passwords for this account"]
    # The refused tries did not count, so the wait is over on time.
    _later(db)
    assert guess(password=PASSWORD) == 303


def test_guesses_from_elsewhere_do_not_keep_out_a_browser_that_signed_in_before(guess):
    known = guess.new_browser()
    assert guess(known, password=PASSWORD) == 303
    assert [guess() for _ in range(11)][-1] == 429
    known.cookies.delete("infraledger_session")
    assert guess(known, password=PASSWORD) == 303


def test_a_browser_that_signed_in_before_has_no_endless_guesses(guess):
    known = guess.new_browser()
    assert guess(known, password=PASSWORD) == 303
    assert [guess(known) for _ in range(6)] == [401] * 5 + [429]
    assert guess(password=PASSWORD) == 303  # its tries are its own


def test_a_browser_is_only_known_for_the_account_it_signed_in_to(guess, viewer, db):
    known = guess.new_browser()
    assert guess(known, "viewer", PASSWORD) == 303
    name = f"infraledger_known_{_id(db, 'viewer')}"
    own = f"infraledger_known_{_id(db, 'admin')}"
    given = known.cookies[name]
    assert [guess() for _ in range(11)][-1] == 429
    assert guess(known, password=PASSWORD) == 429
    for made_up in (given, "x", ".", "", given.partition(".")[0] + "."):
        known.cookies.set(own, made_up, path="/login")
        assert guess(known, password=PASSWORD) == 429


def test_a_name_without_an_account_is_refused_alike(guess):
    assert [guess(username="admix") for _ in range(11)] == [401] * 10 + [429]


def test_an_open_session_has_no_endless_guesses_from_many_addresses(admin, open_browser, db):
    owner = open_browser()
    login(owner)
    proxy = ProxyHeadersMiddleware(admin.app, trusted_hosts="testclient")
    thief = Browser(proxy, follow_redirects=False)
    thief.cookies.set("infraledger_session", admin.cookies["infraledger_session"])
    form = {"csrf": thief.token(), "password": NEW, "password_again": NEW}

    def tries(number: int, current: str) -> int:
        said = {"X-Forwarded-For": f"192.0.2.{number}"}
        data = form | {"current": current}
        return thief.post("/account/password", data=data, headers=said).status_code

    assert [tries(n, "no") for n in range(6)] == [400] * 5 + [429]
    assert tries(7, PASSWORD) == 429
    # The owner can still change the password in another browser, which ends that session.
    new = {"current": PASSWORD, "password": NEW, "password_again": NEW}
    assert owner.submit("/account/password", **new).status_code == 303
    assert thief.get("/").status_code == 303
