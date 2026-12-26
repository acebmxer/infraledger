"""How long the activity log is kept."""

from __future__ import annotations

import datetime as dt

import pytest
from sqlalchemy import select, update

from app import audit, zone
from app.models import AuditEvent, Change, Preferences, UserSession
from app.security import utcnow
from app.worker import one_round
from tests.conftest import PASSWORD


def add(db, *ages):
    for days in ages:
        at = utcnow() - dt.timedelta(days=days)
        db.add(AuditEvent(at=at, event="old", username="x", ip="", detail=f"{days} days"))
    db.commit()


def ages(db):
    query = select(AuditEvent.detail).where(AuditEvent.event == "old").order_by(AuditEvent.id)
    return db.scalars(query).all()


def test_nothing_is_deleted_until_an_admin_chooses(admin, db, engine, settings):
    add(db, 5000, 1)
    assert one_round(engine, settings)
    assert ages(db) == ["5000 days", "1 days"]
    assert "All lines are kept" in admin.get("/activity").text


def test_older_lines_are_deleted_and_only_those(admin, db, engine, settings):
    admin.submit("/assets/new", kind="device", name="box")
    db.execute(update(AuditEvent).values(at=utcnow() - dt.timedelta(days=99)))
    db.commit()
    changes = len(db.scalars(select(Change)).all())
    add(db, 91, 89, 0)
    answer = admin.submit("/activity/keep", days=" 90 ")
    assert answer.status_code == 303 and answer.headers["location"] == "/activity"
    assert one_round(engine, settings)
    assert ages(db) == ["89 days", "0 days"]
    # The history of assets is something else.
    assert changes and len(db.scalars(select(Change)).all()) == changes
    page = admin.get("/activity").text
    assert "deleted after 90 days" in page and "for ever → 90 days" in page
    # And back.
    admin.submit("/activity/keep", days="")
    add(db, 400)
    assert one_round(engine, settings)
    assert "400 days" in ages(db) and "90 days → for ever" in admin.get("/activity").text


@pytest.mark.parametrize("days", ["29", "0", "-90", "3651", "9.5", "a", "٩٠", "9" * 5000])
def test_only_a_sensible_number_of_days_is_taken(admin, db, days):
    answer = admin.submit("/activity/keep", days=days)
    assert answer.status_code == 400 and "from 30 to 3650" in answer.text
    assert audit.kept_days(db) is None


def test_a_shorter_time_needs_the_password_and_a_longer_one_does_not(new_admin, db):
    def choose(days, **more):
        return new_admin.submit("/activity/keep", days=days, **more).status_code

    assert "Your current password" in new_admin.get("/activity/keep").text
    assert choose("90") == 400 and choose("90", current="no") == 400
    assert audit.kept_days(db) is None
    assert choose("90", current=PASSWORD) == 303
    db.execute(update(UserSession).values(confirmed_at=None))
    db.commit()
    assert choose("60") == 400
    assert choose("120") == 303 and choose("120") == 303 and choose("") == 303
    said = select(AuditEvent.detail).where(AuditEvent.event == "time to keep this log changed")
    assert db.scalars(said.order_by(AuditEvent.id)).all() == [
        "for ever → 90 days",
        "90 days → 120 days",
        "120 days → for ever",
    ]


def test_a_log_that_grew_for_long_is_deleted_bit_by_bit(db, monkeypatch):
    monkeypatch.setattr(audit, "_AT_ONCE", 2)
    add(db, 100, 300, 200, 5)
    audit.keep(db, 30)
    audit.forget_old(db)
    assert ages(db) == ["100 days", "5 days"]
    audit.forget_old(db)
    assert ages(db) == ["5 days"]


def test_it_and_the_time_zone_leave_each_other_alone(db):
    audit.keep(db, 30)
    zone.keep(db, "Asia/Tokyo")
    audit.keep(db, 60)
    row = db.get(Preferences, 1)
    assert (row.timezone, row.activity_days) == ("Asia/Tokyo", 60)
