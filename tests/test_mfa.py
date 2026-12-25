"""Multi-factor authentication: apps, security keys and passkeys, and recovery codes."""

from __future__ import annotations

import datetime as dt
import html
import json
import re

import pytest
from sqlalchemy import func, select, update

from app import mfa, resetmfa
from app.models import AuditEvent, LoginAttempt, MfaStep, RecoveryCode, SecondFactor, User
from app.security import purge_expired, utcnow
from app.users import UserError
from tests.conftest import PASSWORD
from tests.fake_key import FakeKey

SECRET = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"  # the one of RFC 6238
WRONG = "The key or passkey was not accepted"


class Clock:
    def __init__(self) -> None:
        self.now = utcnow()

    def __call__(self) -> dt.datetime:
        return self.now

    def pass_(self, **time: float) -> None:
        self.now += dt.timedelta(**time)

    def code(self, secret: str, steps: int = 0) -> str:
        return mfa.code_at(secret, int(self.now.timestamp()) // 30 + steps)


@pytest.fixture
def clock(monkeypatch) -> Clock:
    clock = Clock()
    monkeypatch.setattr(mfa, "utcnow", clock)
    return clock


def add_app(browser, clock, name="Phone") -> tuple[str, list[str]]:
    """Returns the app's secret, and the recovery codes if there were any."""
    assert browser.submit("/account/mfa/app", current=PASSWORD).status_code == 303
    secret = re.search(r'class="key">([A-Z2-7 ]+)<', browser.get("/account/mfa/app").text)[1]
    secret = secret.replace(" ", "")
    answer = browser.submit("/account/mfa/app/confirm", code=clock.code(secret), name=name)
    assert answer.status_code in (200, 303), answer.text
    clock.pass_(seconds=60)  # the code that added it is used up
    return secret, codes_on(answer)


def codes_on(answer) -> list[str]:
    return re.findall(r"\b(?:[a-z2-9]{4}-){3}[a-z2-9]{4}\b", answer.text)


def asked_on(page) -> dict:
    return json.loads(html.unescape(re.search(r'data-key="([^"]*)"', page.text)[1]))


def add_key(browser, key: FakeKey, **how) -> object:
    assert browser.submit("/account/mfa/key", current=PASSWORD).status_code == 303
    asked = asked_on(browser.get("/account/mfa/key"))
    return browser.submit("/account/mfa/key/confirm", answer=key.make(asked, **how), name="Key")


def give_password(browser, username="admin", **more) -> object:
    form = {"username": username, "password": PASSWORD, **more}
    return browser.post("/login", data=form)


def second(browser, **form) -> object:
    return browser.post("/login/second", data=form)


def is_in(browser) -> bool:
    return browser.get("/").status_code == 200


# ---- the codes of an app ----


@pytest.mark.parametrize(
    ("time", "code"),
    [(59, "287082"), (1111111109, "081804"), (1234567890, "005924"), (20000000000, "353130")],
)
def test_codes_are_those_of_the_standard(time, code):
    assert mfa.code_at(SECRET, time // 30) == code


def test_the_password_alone_is_not_enough_any_more(admin, open_browser, clock):
    secret, codes = add_app(admin, clock)
    assert len(set(codes)) == 10
    browser = open_browser()
    answer = give_password(browser, next="/assets?kind=vm")
    assert answer.headers["location"] == "/login/second?next=/assets%3Fkind%3Dvm"
    assert not is_in(browser)
    page = browser.get(answer.headers["location"])
    assert "authenticator app" in page.text and "data-key" not in page.text
    assert second(browser, code="000000").status_code == 401 and not is_in(browser)
    typed = clock.code(secret)
    answer = second(browser, code=f"{typed[:3]} {typed[3:]}", next="/assets?kind=vm")
    assert answer.headers["location"] == "/assets?kind=vm" and is_in(browser)


def test_a_code_works_once(admin, open_browser, clock):
    secret, _ = add_app(admin, clock)
    code = clock.code(secret)
    first, late = open_browser(), open_browser()
    give_password(first), give_password(late)
    assert second(first, code=code).status_code == 303
    assert second(late, code=code).status_code == 401
    # Nor does one from before the one that was used.
    assert second(late, code=clock.code(secret, -1)).status_code == 401
    assert second(late, code=clock.code(secret, 1)).status_code == 303


def test_a_clock_may_be_half_a_minute_off(admin, open_browser, clock):
    secret, _ = add_app(admin, clock)
    clock.pass_(minutes=5)
    browser = open_browser()
    give_password(browser)
    for steps, status in ((-2, 401), (2, 401), (-1, 303)):
        assert second(browser, code=clock.code(secret, steps)).status_code == status


@pytest.mark.parametrize("code", ["", "12345", "1234567", "abcdef", "１２３４５６", "²²²²²²"])
def test_what_is_not_a_code_is_refused(admin, open_browser, clock, code):
    add_app(admin, clock)
    browser = open_browser()
    give_password(browser)
    assert second(browser, code=code).status_code == 401


def test_an_app_is_added_only_with_the_right_code(admin, clock, db):
    admin.submit("/account/mfa/app", current=PASSWORD)
    page = admin.get("/account/mfa/app").text
    assert "<svg" in page and 'class="qr"' in page
    answer = admin.submit("/account/mfa/app/confirm", code="000000", name="My phone")
    assert answer.status_code == 400 and 'value="My phone"' in answer.text
    assert db.scalar(select(func.count()).select_from(SecondFactor)) == 0


def test_the_qr_code_says_who_it_is_for():
    address = mfa.app_address(User(username="a@b.example"), SECRET)
    assert address == (
        f"otpauth://totp/InfraLedger%3Aa%40b.example?secret={SECRET}&issuer=InfraLedger"
    )


def test_wrong_codes_are_limited_for_an_account_from_all_addresses(admin, open_browser, clock, db):
    secret, codes = add_app(admin, clock)
    browser = open_browser()
    give_password(browser)
    for _ in range(5):
        assert second(browser, code="000000").status_code == 401
        db.execute(update(LoginAttempt).where(LoginAttempt.ip == "testclient").values(ip="else"))
        db.commit()
    assert second(browser, code=clock.code(secret)).status_code == 429
    # Someone who knows the password cannot lock the owner out with it.
    assert second(browser, recovery=codes[0]).status_code == 303


def test_wrong_codes_are_limited_for_an_address(admin, open_browser, clock):
    _, codes = add_app(admin, clock)
    browser = open_browser()
    give_password(browser)
    answers = [second(browser, recovery="no").status_code for _ in range(6)]
    assert answers == [401] * 5 + [429]
    assert second(browser, recovery=codes[0]).status_code == 429
    assert give_password(browser).status_code == 429


def test_the_secret_is_not_readable_in_the_database(admin, clock, db):
    secret, codes = add_app(admin, clock)
    assert secret not in db.scalar(select(SecondFactor)).secret
    assert not set(codes) & set(db.scalars(select(RecoveryCode.code_hash)))


def test_with_another_key_file_a_recovery_code_still_works(admin, open_browser, clock):
    secret, codes = add_app(admin, clock)
    browser = open_browser(secret_key="another")
    give_password(browser)
    answer = second(browser, code=clock.code(secret))
    assert answer.status_code == 400 and "key file" in answer.text
    assert second(browser, recovery=codes[0]).status_code == 303


# ---- security keys and passkeys ----


@pytest.mark.parametrize("counts", [True, False])
def test_signing_in_with_a_key(admin, open_browser, db, counts):
    key = FakeKey(counts=counts)
    assert len(codes_on(add_key(admin, key))) == 10
    for _ in range(2):
        browser = open_browser()
        give_password(browser)
        page = browser.get("/login/second")
        asked = asked_on(page)
        assert 'name="code"' not in page.text
        assert [one["site"] for one in asked["keys"]] == ["ledger.example.com"]
        assert second(browser, answer=key.use(asked)).status_code == 303 and is_in(browser)


def test_a_key_is_asked_for_at_once_but_not_after_a_refusal(admin, open_browser, clock):
    """passkeys.js does so when the page has the words for it. After a refusal it would ask again
    and again, and hide the reason."""
    add_app(admin, clock)
    browser = open_browser()
    give_password(browser)
    assert 'id="key-wait"' not in browser.get("/login/second").text  # there is no key yet
    add_key(admin, FakeKey())
    page = browser.get("/login/second").text
    # The rest is in view without JavaScript too: only the script hides it.
    assert 'id="key-wait" role="status" hidden' in page and '<div id="ways">' in page
    for wrong in ({"answer": "{}"}, {"code": "000000"}, {"recovery": "x"}):
        page = second(browser, **wrong)
        assert page.status_code == 401 and 'id="key-wait"' not in page.text
        assert 'id="key-form"' in page.text and 'name="recovery"' in page.text


def test_a_key_answers_one_question_only(admin, open_browser):
    key = FakeKey(counts=False)
    add_key(admin, key)
    browser, other = open_browser(), open_browser()
    give_password(browser), give_password(other)
    answer = key.use(asked_on(browser.get("/login/second")))
    other.get("/login/second")
    assert second(other, answer=answer).status_code == 401
    # The one it was for, but only until a new question is asked.
    page = second(browser, answer="{}")
    assert page.status_code == 401 and second(browser, answer=answer).status_code == 401


@pytest.mark.parametrize(
    "how",
    [
        {"origin": "https://ledger.example.net"},
        {"origin": "https://ledger.example.net", "site": "ledger.example.net"},
        {"origin": "https://evil.ledger.example.com"},
        {"origin": "http://ledger.example.com"},
        {"site": "example.com"},
        {"crossOrigin": True},
        {"crossOrigin": True, "topOrigin": "https://ledger.example.net"},
    ],
)
def test_an_answer_made_for_another_site_is_refused(admin, open_browser, how):
    key = FakeKey()
    add_key(admin, key)
    browser = open_browser()
    give_password(browser)
    answer = second(browser, answer=key.use(asked_on(browser.get("/login/second")), **how))
    assert answer.status_code == 401 and WRONG in answer.text and not is_in(browser)


def test_someone_elses_key_and_a_copy_are_refused(admin, viewer, open_browser):
    key, others = FakeKey(), FakeKey()
    add_key(admin, key), add_key(viewer, others)
    browser = open_browser()
    give_password(browser)
    assert (
        second(browser, answer=others.use(asked_on(browser.get("/login/second")))).status_code
        == 401
    )
    # The right ID, signed by another key.
    others.id = key.id
    assert (
        second(browser, answer=others.use(asked_on(browser.get("/login/second")))).status_code
        == 401
    )
    # A copy of a key that counts is behind the real one.
    asked = asked_on(browser.get("/login/second"))
    assert second(browser, answer=key.use(asked)).status_code == 303
    key.count -= 1
    late = open_browser()
    give_password(late)
    assert second(late, answer=key.use(asked_on(late.get("/login/second")))).status_code == 401


@pytest.mark.parametrize(
    "answer", ["", "{", "[]", "null", "1", '{"rawId": 1}', '{"id": "é"}', "[" * 5000]
)
def test_answers_that_make_no_sense_are_refused(admin, open_browser, answer):
    admin.submit("/account/mfa/key", current=PASSWORD)
    assert admin.submit("/account/mfa/key/confirm", answer=answer).status_code == 400
    add_key(admin, FakeKey())
    browser = open_browser()
    give_password(browser)
    assert second(browser, answer=answer).status_code == 401


@pytest.mark.parametrize(
    "how", [{"origin": "http://ledger.example.com"}, {"site": "example.com"}, {"origin": "x"}]
)
def test_a_key_is_added_only_for_the_site_that_is_open(admin, how):
    answer = add_key(admin, FakeKey(), **how)
    assert answer.status_code == 400 and WRONG in answer.text


def test_a_key_works_on_localhost_without_https(admin):
    add = add_key(admin, FakeKey(), origin="http://localhost:8443", site="localhost")
    assert add.status_code == 200


def test_a_key_is_added_once(admin, viewer):
    key = FakeKey()
    add_key(admin, key)
    admin.submit("/account/mfa/key", current=PASSWORD)
    known = asked_on(admin.get("/account/mfa/key"))["options"]["excludeCredentials"]
    assert len(known) == 1
    for browser in (admin, viewer):
        answer = add_key(browser, key)
        assert answer.status_code == 400 and "already in use" in answer.text


def test_an_app_and_a_key_on_one_account(admin, open_browser, clock):
    key = FakeKey()
    secret, codes = add_app(admin, clock)
    assert codes and not codes_on(add_key(admin, key))  # the codes stay as they are
    for way in ("app", "key"):
        browser = open_browser()
        give_password(browser)
        page = browser.get("/login/second")
        assert 'name="code"' in page.text and "data-key" in page.text
        form = {"code": clock.code(secret)} if way == "app" else {"answer": key.use(asked_on(page))}
        assert second(browser, **form).status_code == 303


# ---- recovery codes ----


def test_a_recovery_code_works_once_however_it_is_typed(admin, open_browser, clock, db):
    _, codes = add_app(admin, clock)
    typed = codes[0].upper().replace("-", " ")
    first, late = open_browser(), open_browser()
    give_password(first), give_password(late)
    assert second(first, recovery=typed).status_code == 303
    assert second(late, recovery=codes[0]).status_code == 401
    assert "9 recovery codes left" in admin.get("/account").text
    detail = db.scalars(select(AuditEvent.detail).where(AuditEvent.event == "signed in")).all()
    assert "with a recovery code, 9 left" in detail


def test_new_recovery_codes_replace_the_old(admin, viewer, open_browser, clock):
    _, old = add_app(admin, clock)
    _, others = add_app(viewer, clock)
    assert admin.submit("/account/mfa/codes", current="no").status_code == 400
    new = codes_on(admin.submit("/account/mfa/codes", current=PASSWORD))
    assert len(new) == 10 and not set(new) & set(old)
    browser = open_browser()
    give_password(browser)
    for code, status in ((old[0], 401), (others[0], 401), (new[0], 303)):
        assert second(browser, recovery=code).status_code == status


def test_no_recovery_codes_without_a_second_factor(admin, db):
    assert admin.submit("/account/mfa/codes", current=PASSWORD).status_code == 303
    assert db.scalar(select(RecoveryCode)) is None


def test_few_recovery_codes_left_is_said(admin, clock, db):
    add_app(admin, clock)
    db.execute(RecoveryCode.__table__.delete())
    db.commit()
    assert "You have no recovery codes left" in admin.get("/account").text


# ---- the page after the password ----


def test_it_opens_only_after_the_password(admin, open_browser, clock):
    secret, codes = add_app(admin, clock)
    browser = open_browser()
    assert browser.get("/login/second?next=/map").headers["location"] == "/login?next=/map"
    for form in ({"code": clock.code(secret)}, {"recovery": codes[0]}):
        assert second(browser, **form).status_code == 401
    # The cookie of a signed-in browser is not one either.
    browser.cookies.set(mfa.SECOND_COOKIE, admin.cookies["infraledger_session"])
    assert second(browser, recovery=codes[0]).status_code == 401


def test_it_does_not_wait_forever(admin, open_browser, clock):
    _, codes = add_app(admin, clock)
    browser = open_browser()
    give_password(browser)
    clock.pass_(minutes=11)
    assert "took too long" in second(browser, recovery=codes[0]).text and not is_in(browser)


def test_it_ends_with_the_first_sign_in(admin, open_browser, clock):
    _, codes = add_app(admin, clock)
    browser = open_browser()
    give_password(browser)
    cookie = browser.cookies[mfa.SECOND_COOKIE]
    assert second(browser, recovery=codes[0]).status_code == 303
    again = open_browser()
    again.cookies.set(mfa.SECOND_COOKIE, cookie)
    assert second(again, recovery=codes[1]).status_code == 401


@pytest.mark.parametrize("change", ["disabled", "password"])
def test_it_ends_when_the_account_is_changed(admin, viewer, open_browser, clock, db, change):
    _, codes = add_app(viewer, clock)
    browser = open_browser()
    give_password(browser, "viewer")
    url = f"/users/{db.scalar(select(User.id).where(User.username == 'viewer'))}/{change}"
    new = "another-long-password"
    form = {"disabled": "yes"} if change == "disabled" else {"password": new, "password_again": new}
    assert admin.submit(url, **form).status_code == 303
    assert second(browser, recovery=codes[0]).status_code == 401 and not is_in(browser)


def test_its_cookie_is_protected(admin, open_browser, clock):
    add_app(admin, clock)
    cookie = give_password(open_browser(tls="self")).headers["set-cookie"].lower()
    for words in ("httponly", "samesite=lax", "secure", "path=/login"):
        assert words in cookie


def test_it_never_leads_to_another_site(admin, open_browser, clock):
    _, codes = add_app(admin, clock)
    browser = open_browser()
    assert give_password(browser, next="//evil.example").headers["location"].endswith("next=/")
    answer = second(browser, recovery=codes[0], next="//evil.example")
    assert answer.headers["location"] == "/"


def test_the_worker_clears_what_was_not_finished(admin, open_browser, clock, db, settings):
    add_app(admin, clock)
    give_password(open_browser())
    db.execute(update(MfaStep).values(expires_at=utcnow() - dt.timedelta(seconds=1)))
    purge_expired(db, settings)
    assert db.scalar(select(MfaStep)) is None


# ---- turning it on and off ----


def test_it_is_optional_and_recommended(admin, open_browser, clock):
    assert is_in(admin) and "highly recommended" in admin.get("/").text
    assert admin.submit("/account/mfa/later").status_code == 303
    assert "highly recommended" not in admin.get("/").text
    assert "highly recommended" in admin.get("/account").text
    add_app(admin, clock)
    assert "highly recommended" not in admin.get("/account").text


@pytest.mark.parametrize("path", ["app", "key", "codes"])
def test_changing_it_needs_the_password(admin, clock, db, path):
    add_app(admin, clock)
    before = set(db.scalars(select(RecoveryCode.code_hash)))
    assert admin.submit(f"/account/mfa/{path}").status_code == 400
    assert set(db.scalars(select(RecoveryCode.code_hash))) == before
    assert db.scalar(select(MfaStep)) is None


def test_nothing_is_added_without_starting_with_the_password(admin, db):
    for path, form in (("app", {"code": "000000"}), ("key", {"answer": "{}"})):
        answer = admin.submit(f"/account/mfa/{path}/confirm", **form)
        assert answer.headers["location"] == "/account?done=late"
        assert admin.get(f"/account/mfa/{path}").headers["location"] == "/account"


def test_turning_it_on_signs_other_browsers_out(admin, open_browser, clock):
    other = open_browser()
    give_password(other)
    assert is_in(other)
    add_app(admin, clock)
    assert is_in(admin) and not is_in(other)


def test_removing_the_last_one_turns_it_off(admin, open_browser, clock, db):
    add_app(admin, clock, "One"), add_app(admin, clock, "Two")
    first, last = db.scalars(select(SecondFactor.id).order_by(SecondFactor.id)).all()
    assert admin.submit(f"/account/mfa/{first}/remove", current="no").status_code == 400
    assert "authentication is off" not in admin.get(f"/account/mfa/{first}/remove").text
    assert admin.submit(f"/account/mfa/{first}/remove", current=PASSWORD).status_code == 303
    assert give_password(open_browser()).headers["location"].startswith("/login/second")
    assert "authentication is off" in admin.get(f"/account/mfa/{last}/remove").text
    assert admin.submit(f"/account/mfa/{last}/remove", current=PASSWORD).status_code == 303
    assert db.scalar(select(RecoveryCode)) is None
    browser = open_browser()
    assert give_password(browser).headers["location"] == "/" and is_in(browser)


def test_nobody_removes_what_is_someone_elses(admin, viewer, clock, db):
    add_app(viewer, clock)
    theirs = db.scalar(select(SecondFactor.id))
    assert admin.get(f"/account/mfa/{theirs}/remove").status_code == 404
    assert admin.submit(f"/account/mfa/{theirs}/remove", current=PASSWORD).status_code == 404


def test_an_account_has_a_limit_of_them(admin, clock, monkeypatch):
    monkeypatch.setattr(mfa, "MAX_FACTORS", 1)
    add_app(admin, clock)
    for path in ("app", "key"):
        answer = admin.submit(f"/account/mfa/{path}", current=PASSWORD)
        assert answer.status_code == 400 and "Remove one first" in answer.text


def test_an_admin_turns_it_off_for_someone_who_lost_theirs(admin, viewer, open_browser, clock, db):
    add_app(admin, clock), add_app(viewer, clock)
    ids = dict(db.execute(select(User.username, User.id)).all())
    assert "Turn off MFA for viewer" in admin.get("/users").text
    # Their own only with their password.
    assert admin.submit(f"/users/{ids['admin']}/mfa").status_code == 400
    assert admin.submit(f"/users/{ids['viewer']}/mfa").status_code == 303
    assert give_password(open_browser(), "viewer").headers["location"] == "/"
    assert give_password(open_browser()).headers["location"].startswith("/login/second")


def test_turning_it_off_on_the_server(admin, open_browser, clock, db):
    with pytest.raises(UserError):
        resetmfa.reset(db, "admin")
    with pytest.raises(UserError):
        resetmfa.reset(db, "nobody")
    add_app(admin, clock)
    assert resetmfa.reset(db, "ADMIN") == "admin"
    assert give_password(open_browser()).headers["location"] == "/"


def test_the_activity_log_says_what_happened_and_no_secret(admin, open_browser, clock, caplog):
    with caplog.at_level("INFO"):
        secret, codes = add_app(admin, clock)
        browser = open_browser()
        give_password(browser)
        second(browser, code="000000")
        second(browser, code=clock.code(secret))
    page = admin.get("/activity").text
    for words in ("MFA added", "password right, MFA asked", "wrong at MFA", "with Phone"):
        assert words in page
    for text in (page, caplog.text):
        assert secret not in text and not any(code in text for code in codes)
