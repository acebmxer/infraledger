"""Racks: putting devices in one, and what happens to their place."""

from __future__ import annotations

import datetime as dt
import re

import pytest
from sqlalchemy import select

from app import assets as ledger
from app.assets import Actor
from app.collectors.values import serial_key
from app.exports.collect import Choice
from app.models import Asset, Join, RackPlace
from tests.test_assets import add, history
from tests.test_export import excel, report
from tests.test_matching import thing

PERSON = Actor("someone")
TODAY = dt.date(2026, 12, 1)


def put(browser, device: int, rack: int, unit: object, height: object = 1):
    form = {"rack": str(rack), "unit": str(unit), "height": str(height)}
    return browser.submit(f"/assets/{device}/rack", **form)


def where(db) -> dict[str, tuple[str, int, int]]:
    db.expire_all()
    rows = db.scalars(select(RackPlace))
    return {row.asset.name: (row.rack.name, row.unit, row.height) for row in rows}


def refusal(answer) -> str:
    assert answer.status_code == 400
    return re.search(r'role="alert">(.*?)<', answer.text)[1]


@pytest.fixture
def rack(editor) -> int:
    return add(editor, "rack a", "rack", height="12")


def test_a_device_is_put_in_moved_and_taken_out(editor, viewer, db, rack):
    box = add(editor, "box")
    assert "Put it in a rack" in editor.get(f"/assets/{box}").text
    assert "No rack is recorded" not in editor.get(f"/assets/{box}/rack").text
    assert put(editor, box, rack, 3, 2).headers["location"] == f"/assets/{rack}"
    assert where(db) == {"box": ("rack a", 3, 2)}
    page = viewer.get(f"/assets/{box}").text
    assert "units 3–4" in page and "Move or take out" not in page
    assert 'rowspan="2"' in viewer.get(f"/assets/{rack}").text

    assert put(editor, box, rack, 4, 2).status_code == 303, "its own units are free to itself"
    put(editor, box, rack, 4, 2)  # the same again is no change
    assert editor.submit(f"/assets/{box}/rack/remove").status_code == 303
    assert where(db) == {}
    assert "not in a rack" in refusal(editor.submit(f"/assets/{box}/rack/remove"))
    assert [row[2:] for row in history(db, box)[1:]] == [
        ("Rack", "", "rack a, units 3–4"),
        ("Rack", "rack a, units 3–4", "rack a, units 4–5"),
        ("Rack", "rack a, units 4–5", ""),
    ]
    assert [row[2:] for row in history(db, rack)[1:]] == [
        ("Units 3–4", "", "box"),
        ("Units 3–4", "box", ""),
        ("Units 4–5", "", "box"),
        ("Units 4–5", "box", ""),
    ]


@pytest.mark.parametrize(
    ("unit", "height", "words"),
    [
        (5, 1, "low is in units 4–5 of rack a already"),
        (2, 3, "low is in units 4–5 of rack a already"),
        (3, 6, "low is in units 4–5 of rack a already"),
        (12, 2, "rack a has 12 units, and this would need unit 13"),
        (0, 1, "Lowest unit must be a whole number"),
        ("²", 1, "Lowest unit must be a whole number"),
        (1, "", "Height in units must be a whole number"),
        (1, 101, "Height in units must be a whole number from 1 to 100"),
    ],
)
def test_a_place_that_is_taken_or_not_there_is_refused(editor, db, rack, unit, height, words):
    put(editor, add(editor, "low"), rack, 4, 2)
    box = add(editor, "box")
    assert words in refusal(put(editor, box, rack, unit, height))
    assert set(where(db)) == {"low"}


def test_right_above_and_below_is_free(editor, db, rack):
    put(editor, add(editor, "middle"), rack, 4, 2)
    for name, unit in (("below", 3), ("above", 6), ("bottom", 1), ("top", 12)):
        assert put(editor, add(editor, name), rack, unit).status_code == 303
    assert len(where(db)) == 5


def test_only_devices_go_in_racks(editor, db, rack):
    machine, box = add(editor, "vm", "vm"), add(editor, "box")
    assert "Only a physical device" in refusal(put(editor, machine, rack, 1))
    assert "Only a physical device" in refusal(put(editor, box, add(editor, "other"), 1))
    assert put(editor, box, 999, 1).status_code == 404
    assert editor.get(f"/assets/{machine}/rack").status_code == 404
    assert editor.get(f"/assets/{box}/place").status_code == 404
    assert put(editor, rack, rack, 1).status_code == 400
    assert where(db) == {}


def test_a_rack_cannot_become_lower_than_what_is_in_it(editor, db, rack):
    put(editor, add(editor, "box"), rack, 9, 2)
    form = {"name": "rack a", "revision": "1"}
    answer = editor.submit(f"/assets/{rack}/edit", **form, height="9")
    assert "box is in units 9–10, so the rack cannot be 9 high" in refusal(answer)
    assert editor.submit(f"/assets/{rack}/edit", **form, height="10").status_code == 303
    assert "from 1 to 100" in refusal(
        editor.submit(f"/assets/{rack}/edit", name="rack a", revision="2", height="101")
    )


def test_a_rack_without_a_height_has_42_units(editor):
    page = editor.get(f"/assets/{add(editor, 'plain', 'rack')}").text
    assert page.count('<th scope="row">') == 42


def test_what_is_retired_leaves_its_place(editor, db, rack):
    box = add(editor, "box", installed_on="2024-01-01")
    put(editor, box, rack, 1)
    editor.submit(f"/assets/{box}/retire", removed_on="2024-02-01")
    assert where(db) == {} and history(db, box)[-2][2:] == ("Rack", "rack a, unit 1", "")
    assert "retired" in refusal(put(editor, box, rack, 1))
    assert "Put it in a rack" not in editor.get(f"/assets/{box}").text


def test_a_retired_rack_keeps_what_was_in_it(editor, db, rack):
    box = add(editor, "box")
    put(editor, box, rack, 1)
    editor.submit(f"/assets/{rack}/retire", removed_on=dt.date.today().isoformat())
    assert "box" in editor.get(f"/assets/{rack}").text
    assert "rack a" not in editor.get("/racks").text
    assert "retired" in refusal(put(editor, add(editor, "new"), rack, 5))
    other = add(editor, "rack b", "rack")
    assert put(editor, box, other, 1).status_code == 303
    assert where(db) == {"box": ("rack b", 1, 1)}


def test_the_rack_view_and_choosing_a_device(editor, viewer, rack):
    assert "No rack is recorded" not in viewer.get("/racks").text
    placed, loose = add(editor, "a placed one"), add(editor, "loose <b>")
    put(editor, placed, rack, 1, 2)
    page = viewer.get("/racks").text
    assert "rack a" in page and "10 of 12 units free" in page and "a placed one" in page
    assert "Put a device here" not in page and "Put a device here" in editor.get("/racks").text
    page = editor.get(f"/assets/{rack}/place?unit=7").text
    # What has no place comes first.
    assert page.index("loose &lt;b&gt;") < page.index("a placed one")
    link = re.search(rf'href="(/assets/{loose}/rack\?[^"]+)"', page)[1].replace("&amp;", "&")
    form = editor.get(link).text
    assert f'<option value="{rack}" selected>' in form and 'name="unit" type="number"' in form
    assert 'value="7"' in form
    assert "Nothing matches" in editor.get(f"/assets/{rack}/place?q=zzz").text


def test_no_rack_yet(editor, viewer):
    assert "No rack is recorded yet" in viewer.get("/racks").text
    assert "Add a rack</a> first" in editor.get(f"/assets/{add(editor)}/rack").text


# ---- two that are one ----


def join(db, first: int, second: int) -> Asset:
    kept = ledger.join(
        db, db.get(Asset, first), db.get(Asset, second), PERSON, reason="", today=TODAY
    )
    db.commit()
    return kept


def apart(db) -> None:
    ledger.separate(db, db.scalar(select(Join).where(Join.undone_at.is_(None))), PERSON)
    db.commit()


def test_a_joined_device_has_the_place_of_either(editor, db, rack):
    one, two = add(editor, "one"), add(editor, "two")
    put(editor, two, rack, 5, 2)
    assert join(db, one, two).id == one
    assert where(db) == {"one": ("rack a", 5, 2)}
    apart(db)
    assert where(db) == {"two": ("rack a", 5, 2)}


def test_of_two_places_the_one_that_stays_counts(editor, db, rack):
    one, two = add(editor, "one"), add(editor, "two")
    put(editor, one, rack, 1)
    put(editor, two, rack, 5)
    join(db, one, two)
    assert where(db) == {"one": ("rack a", 1, 1)}
    # Someone used the other place since.
    put(editor, add(editor, "three"), rack, 5)
    apart(db)
    assert where(db) == {"one": ("rack a", 1, 1), "three": ("rack a", 5, 1)}


def test_joined_racks_have_the_contents_of_both(editor, db, rack):
    other = add(editor, "rack b", "rack", height="20")
    for name, where_to, unit in (
        ("a", rack, 1),
        ("b", other, 1),
        ("c", other, 2),
        ("d", other, 20),
    ):
        put(editor, add(editor, name), where_to, unit)
    join(db, rack, other)
    # Unit 1 was taken, and there is no unit 20.
    assert where(db) == {"a": ("rack a", 1, 1), "c": ("rack a", 2, 1)}
    apart(db)
    assert where(db) == {"a": ("rack a", 1, 1), "c": ("rack b", 2, 1)}


def test_a_sync_never_touches_a_place(editor, db, rack, make, say):
    source = make("a")
    serial = ("serial", serial_key("Dell Inc.", "S1"))
    say(source, thing("box", serial))
    box = db.scalar(select(Asset.id).where(Asset.name == "box"))
    put(editor, box, rack, 1)
    say(source, thing("box2", serial))
    say(source)
    assert where(db) == {"box2": ("rack a", 1, 1)}


# ---- exports ----


def test_places_are_in_the_exports(editor, db, rack):
    box = add(editor, "box", model="M1")
    put(editor, box, rack, 3, 2)
    (row,) = excel(editor, what="all", details="yes")["Racks from the front"]
    assert (row["Rack"], row["Lowest unit"], row["Units"], row["Name"]) == ("rack a", 3, 2, "box")
    assert "Racks from the front" not in excel(editor, what="all")
    assert "rack a, units 3–4" in report(db, Choice(what=f"asset:{box}", status="all"))
    text = report(db, Choice(what=f"asset:{rack}", status="all"))
    assert "Units 3–4" in text and "M1" in text
