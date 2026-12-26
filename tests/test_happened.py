"""What the history says of software and restarts, from one reading to the next."""

from __future__ import annotations

import datetime as dt
from zoneinfo import ZoneInfo

import pytest

from app import happened
from app.collectors.base import Observed, Table

ZONE = ZoneInfo("Europe/Amsterdam")
START = dt.datetime(2026, 7, 1, 10, 0, tzinfo=dt.UTC)


def started(at: dt.datetime, boot_id: str = "") -> dict:
    return happened.remembered({}, Observed("self", "device", "a", started=at, boot_id=boot_id))


@pytest.mark.parametrize(
    ("before", "now", "again"),
    [
        (("a", 0), ("a", 60), False),  # a clock that was an hour wrong
        (("a", 0), ("b", 60), True),
        (("a", 0), ("b", -60), True),
        (("", 0), ("", 1), False),
        (("", 0), ("", 5), True),
        (("", 0), ("", -5), False),
        (("", 0), ("b", 5), True),
    ],
)
def test_a_restart(before, now, again):
    both = [started(START + dt.timedelta(minutes=late), name) for name, late in (before, now)]
    found = happened.between(*both, ZONE)
    assert bool(found) is again
    if again:
        assert found[0][:3] == ("restarted", "", "2026-07-01 12:00 CEST")


def test_nothing_known_before_is_no_news():
    now = started(START, "a") | {"noted": {"Kernel": "1"}, "tables": [listed(("a", "1"))]}
    assert happened.between({}, now, ZONE) == []
    assert happened.between(now, {}, ZONE) == []


def listed(*rows: tuple[str, ...], columns: tuple[str, ...] = ("Name", "Version")) -> dict:
    return {"title": "Packages", "columns": list(columns), "rows": [list(row) for row in rows]}


def software(before: dict, now: dict) -> list[str]:
    found = happened.between({"tables": [before]}, {"tables": [now]}, ZONE)
    return [happened.in_words(subject, new) for _, subject, _, new in found]


def test_software():
    before = listed(("kernel", "6.1"), ("kernel", "6.2"), ("nano", ""), ("Vim", "9"))
    now = listed(("kernel", "6.2"), ("kernel", "6.3"), ("nano", "8"), ("Vim", "9"))
    words = "Packages: kernel 6.1, 6.2 → 6.2, 6.3; nano without a version → 8"
    assert software(before, now) == [words]
    assert software(now, now) == []
    # The order of a list, and a list of another kind, say nothing.
    assert software(before, before | {"rows": before["rows"][::-1]}) == []
    assert software(before, listed(("a", "x", "1"), columns=("Name", "Maker", "Version"))) == []
    more = listed(*((name, "1") for name in "abcd"))
    assert software(before, more) == ["Packages: 4 added, 3 removed"]


def test_updates_without_versions():
    names = ("Number", "Kind", "Installed")
    old, new = (
        {"title": "Updates", "columns": list(names), "rows": rows}
        for rows in (
            [["KB1", "Update", "1/1/2026"]],
            [["KB1", "Security Update", "2/1/2026"], ["KB2", "Update", "2/1/2026"]],
        )
    )
    assert software(old, new) == ["Updates: KB2 added"]


def test_a_list_that_was_not_told_stays():
    before = {"tables": [listed(("a", "1")), {"title": "Volumes", "columns": [], "rows": []}]}
    item = Observed("self", "device", "a", keep_tables={"Packages"})
    assert happened.kept_tables(before, item) == [listed(("a", "1"))]
    item.tables = [Table("Packages", ("Name", "Version"), [("a", "2")])]
    assert happened.kept_tables(before, item) == []
