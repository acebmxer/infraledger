"""The time zone of the pages: chosen with the first account, or later by an admin."""

from __future__ import annotations

import datetime as dt
from zoneinfo import ZoneInfo

import pytest
from sqlalchemy import select

from app import sync, zone
from app.models import AuditEvent, Preferences, User
from app.security import today
from app.worker import Syncs, one_round
from tests.conftest import PASSWORD

NEW_YORK = "America/New_York"
# Still the day before in New York.
NIGHT = dt.datetime(2026, 12, 25, 2, 51, tzinfo=dt.UTC)


def first(browser, **more):
    form = {
        "code": browser.app.state.setup_code,
        "username": "boss",
        "password": PASSWORD,
        "password_again": PASSWORD,
    }
    return browser.post("/setup", data=form | more)


def test_the_list_has_places_and_no_oddities():
    names = zone.names()
    assert names[0] == "UTC" and {NEW_YORK, "Europe/Amsterdam", "Asia/Kolkata"} <= set(names)
    assert not {"GB", "EST", "Factory", "localtime", "posixrules"} & set(names)
    for name in names:
        ZoneInfo(name)
    america = zone.groups("UTC")["America"]
    assert (NEW_YORK, "New York") in america
    assert ("America/Argentina/Buenos_Aires", "Argentina/Buenos Aires") in america
    # One that only INFRALEDGER_TIMEZONE can have named is not lost from the page.
    assert zone.groups("GB")["General"][0] == ("GB", "GB")


def test_the_first_account_comes_with_a_time_zone(open_browser, db):
    browser = open_browser()
    page = browser.get("/setup").text
    assert "/static/timezone.js" in page and '<option value="UTC" selected>' in page
    # A mistake elsewhere in the form does not lose the choice, or fill in another.
    page = first(browser, timezone=NEW_YORK, password_again="different").text
    assert f'<option value="{NEW_YORK}" selected>' in page and "timezone.js" not in page
    assert db.get(Preferences, 1) is None
    assert first(browser, timezone=NEW_YORK).status_code == 303
    assert f"Times in {NEW_YORK}" in browser.get("/").text


def test_a_made_up_zone_makes_no_first_account(open_browser, db):
    browser = open_browser()
    answer = first(browser, timezone="Mars/Base")
    assert answer.status_code == 400 and "from the list" in answer.text
    assert db.scalar(select(User)) is None and db.get(Preferences, 1) is None
    assert first(browser).status_code == 303
    assert db.get(Preferences, 1) is None


def test_a_zone_from_the_settings_stays_until_one_is_chosen(open_browser, db):
    browser = open_browser(timezone=ZoneInfo("Europe/Amsterdam"))
    page = browser.get("/setup").text
    assert '<option value="Europe/Amsterdam" selected>' in page and "timezone.js" not in page
    assert first(browser, timezone="Europe/Amsterdam").status_code == 303
    assert db.get(Preferences, 1) is None
    assert "timezone.js" not in browser.get("/timezone").text
    browser.submit("/timezone", timezone=NEW_YORK)
    assert f"Times in {NEW_YORK}" in browser.get("/").text
    # Also after a restart, whatever the settings say.
    again = open_browser(timezone=ZoneInfo("Asia/Tokyo"))
    assert again.app.state.settings.timezone.key == NEW_YORK


def test_an_admin_changes_it_for_everyone(admin, sign_in, db):
    viewer = sign_in("viewer")
    db.add(AuditEvent(at=NIGHT, event="old", username="x", ip="", detail=""))
    db.commit()
    assert "2026-12-25 02:51" in admin.get("/activity").text
    page = admin.get("/timezone").text
    assert "Times in UTC" in page and "/static/timezone.js" in page
    assert admin.submit("/timezone", timezone=NEW_YORK).headers["location"] == "/timezone"
    assert "2026-12-24 21:51" in admin.get("/activity").text
    page = viewer.get("/").text
    assert f"Times in {NEW_YORK}" in page and 'href="/timezone"' not in page
    page = admin.get("/timezone").text
    assert f'<option value="{NEW_YORK}" selected>' in page and "timezone.js" not in page
    event = db.scalar(select(AuditEvent).where(AuditEvent.event == "time zone changed"))
    assert event.username == "admin" and event.detail == f"UTC → {NEW_YORK}"


def test_choosing_utc_is_a_choice_too(admin, db):
    admin.submit("/timezone", timezone="UTC")
    assert "timezone.js" not in admin.get("/timezone").text
    said = select(AuditEvent).where(AuditEvent.event == "time zone changed")
    assert db.scalar(said) is None


@pytest.mark.parametrize("name", ["", "Mars/Base", "../etc/passwd", "GB"])
def test_only_a_zone_from_the_list_is_taken(admin, db, name):
    answer = admin.submit("/timezone", timezone=name)
    assert answer.status_code == 400 and "from the list" in answer.text
    assert db.get(Preferences, 1) is None and "Times in UTC" in admin.get("/").text


def test_a_zone_that_is_no_longer_known_stops_nothing(db, settings, caplog):
    zone.keep(db, "Mars/Base")
    assert zone.applied(db, settings) is settings and "Mars/Base" in caplog.text


@pytest.mark.parametrize(("name", "day"), [(None, 25), (NEW_YORK, 24)])
def test_the_worker_saves_dates_in_the_chosen_zone(
    db, engine, settings, make, reads, monkeypatch, name, day
):
    """It has no part in the choice, and is not restarted for it."""
    monkeypatch.setattr("app.security.utcnow", lambda: NIGHT)
    if name:
        zone.keep(db, name)
        db.commit()
    seen = []
    monkeypatch.setattr(sync, "run", lambda _, given, __: seen.append(given))
    monkeypatch.setattr("app.worker.matching.run", lambda _, given: seen.append(given))
    Syncs(engine, settings)._run(1)
    assert one_round(engine, settings)
    assert [today(given) for given in seen] == [dt.date(2026, 12, day)] * 2
