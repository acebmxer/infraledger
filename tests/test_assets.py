"""Assets through the web pages: adding, editing, retiring, parts, links, history."""

from __future__ import annotations

import datetime as dt
import html
import re
from zoneinfo import ZoneInfo

import pytest
from sqlalchemy import select, text, update
from sqlalchemy.exc import DBAPIError

from app import assets as ledger
from app.models import Asset, Change, Component, LifecyclePeriod


def add(browser, name="nas-01", kind="device", **form) -> int:
    answer = browser.submit("/assets/new", kind=kind, name=name, **form)
    assert answer.status_code == 303, answer.text
    return int(answer.headers["location"].rsplit("/", 1)[1])


def history(db, asset_id) -> list[tuple[str, str, str, str, str]]:
    db.expire_all()
    rows = db.scalars(select(Change).where(Change.asset_id == asset_id).order_by(Change.id))
    return [(r.actor, r.action, r.subject, r.old_value, r.new_value) for r in rows]


def test_add_edit_and_retire_leave_a_history_with_the_users_name(editor, db):
    asset_id = add(editor, installed_on="2024-01-05", manufacturer="Example", vlan="7")
    form = {"revision": "1", "name": "nas-02", "manufacturer": "Example", "serial_number": "S1"}
    assert editor.submit(f"/assets/{asset_id}/edit", **form).status_code == 303
    assert editor.submit(f"/assets/{asset_id}/retire", removed_on="2025-02-06").status_code == 303
    assert history(db, asset_id) == [
        ("editor", "created", "", "", "nas-01"),
        ("editor", "changed", "Name", "nas-01", "nas-02"),
        ("editor", "changed", "Serial number", "", "S1"),
        ("editor", "retired", "", "", "2025-02-06"),
    ]
    shown = editor.get(f"/assets/{asset_id}").text
    assert "Retired" in shown and "Name: nas-01 → nas-02" in shown and "2024-01-05" in shown
    # A field that belongs to another kind is not stored.
    assert "vlan" not in db.get(Asset, asset_id).shown


def test_retired_assets_stay_and_leave_only_the_usual_list(editor):
    asset_id = add(editor)
    editor.submit(f"/assets/{asset_id}/retire", removed_on=dt.date.today().isoformat())
    assert "nas-01" not in editor.get("/assets").text
    assert "nas-01" in editor.get("/assets?status=retired").text
    assert "nas-01" in editor.get("/assets?status=all").text


def test_putting_back_starts_a_second_period(editor, db):
    asset_id = add(editor, installed_on="2024-01-01")
    editor.submit(f"/assets/{asset_id}/retire", removed_on="2024-06-01")
    early = editor.submit(f"/assets/{asset_id}/restore", installed_on="2024-05-01")
    assert early.status_code == 400 and "before it was removed" in early.text
    assert (
        editor.submit(f"/assets/{asset_id}/restore", installed_on="2024-07-01").status_code == 303
    )
    periods = db.scalars(select(LifecyclePeriod).order_by(LifecyclePeriod.id)).all()
    assert [(str(p.installed_on), str(p.removed_on)) for p in periods] == [
        ("2024-01-01", "2024-06-01"),
        ("2024-07-01", "None"),
    ]


def test_install_date_is_assumed_until_corrected(editor, db):
    asset_id = add(editor)
    assert "assumed" in editor.get(f"/assets/{asset_id}").text
    period = db.scalar(select(LifecyclePeriod))
    url = f"/assets/{asset_id}/dates/{period.id}"
    assert editor.submit(url, installed_on="2023-03-04").status_code == 303
    page = editor.get(f"/assets/{asset_id}").text
    assert 'badge-warn">assumed' not in page and "2023-03-04" in page
    assert history(db, asset_id)[-1][1:3] == ("changed", "Installed")


@pytest.mark.parametrize("day", ["", "yesterday", "2999-01-01", "2023-12-31"])
def test_retiring_refuses_an_impossible_date(editor, db, day):
    asset_id = add(editor, installed_on="2024-01-01")
    assert editor.submit(f"/assets/{asset_id}/retire", removed_on=day).status_code == 400
    assert db.get(Asset, asset_id).status == "active"


def test_two_people_editing_do_not_overwrite_each_other(editor, admin, db):
    asset_id = add(editor)
    first = {"revision": "1", "name": "nas-01", "location": "Room A"}
    assert editor.submit(f"/assets/{asset_id}/edit", **first).status_code == 303
    late = admin.submit(f"/assets/{asset_id}/edit", revision="1", name="nas-01", location="Room B")
    assert late.status_code == 409 and "This was changed while" in late.text
    assert 'value="Room A"' in late.text
    assert db.get(Asset, asset_id).shown["location"] == "Room A"


def test_saving_without_a_change_adds_no_history(editor, db):
    asset_id = add(editor, model="X")
    editor.submit(f"/assets/{asset_id}/edit", revision="1", name="nas-01", model="X")
    assert len(history(db, asset_id)) == 1


@pytest.mark.parametrize(
    ("kind", "field", "typed", "stored"),
    [
        ("device", "mac_address", "00-1A-2B-3C-4D-5E", "00:1a:2b:3c:4d:5e"),
        ("device", "ip_address", "192.0.2.1, 2001:DB8::1", "192.0.2.1, 2001:db8::1"),
        ("network", "vlan", "0010", "10"),
        ("network", "subnet", "192.0.2.77/24", "192.0.2.0/24"),
        ("vm", "cpus", "4", "4"),
    ],
)
def test_values_are_stored_in_one_form(editor, db, kind, field, typed, stored):
    asset_id = add(editor, kind=kind, **{field: typed})
    assert db.get(Asset, asset_id).shown[field] == stored


@pytest.mark.parametrize(
    ("kind", "field", "typed"),
    [
        ("device", "name", "   "),
        ("device", "mac_address", "nope"),
        ("device", "ip_address", "300.1.1.1"),
        ("device", "device_type", "Toaster"),
        ("device", "purchase_date", "31/12/2024"),
        ("network", "vlan", "4095"),
        ("network", "subnet", "192.0.2.0/99"),
        ("vm", "cpus", "²"),
        ("device", "model", "x" * 501),
    ],
)
def test_a_wrong_value_is_refused_and_what_was_typed_is_kept(editor, db, kind, field, typed):
    form = {"kind": kind, "name": "thing", "notes": "typed text", field: typed}
    answer = editor.submit("/assets/new", **form)
    assert answer.status_code == 400
    assert 'role="alert"' in answer.text and "typed text" in answer.text
    assert db.scalar(select(Asset)) is None


def test_search_looks_in_every_value_and_takes_signs_literally(editor):
    add(editor, name="alpha", serial_number="ZX-81_100%")
    add(editor, name="beta", notes="spare")
    for query, expected in [("zx-81", "alpha"), ("_100%25", "alpha"), ("SPARE", "beta")]:
        page = editor.get(f"/assets?q={query}").text
        assert expected in page and {"alpha": "beta", "beta": "alpha"}[expected] not in page
    assert "Nothing matches" in editor.get("/assets?q=%25%25%25").text


def test_long_lists_are_paged(editor, db):
    db.add_all(
        Asset(kind="vm", name=f"vm-{n:03}", shown={"name": f"vm-{n:03}"}, search_text="")
        for n in range(51)
    )
    db.commit()
    first, second = editor.get("/assets?kind=vm").text, editor.get("/assets?kind=vm&page=2").text
    assert "vm-049" in first and "vm-050" not in first and "page=2" in first
    assert "vm-050" in second and "vm-049" not in second


def test_a_list_has_two_halves_with_every_row_once_and_in_order(editor):
    def names() -> tuple[list[str], int, int]:
        page = editor.get("/assets?kind=vm").text
        table = page[page.index("<table") : page.index("</table>")]
        assert table.count("<tbody>") == table.count("</tbody>") == table.count("head-again") == 2
        found = re.findall(r'<a href="/assets/\d+">(vm-\d)</a>', table)
        left = table[: table.index("</tbody>")].count("/assets/")
        return found, left, table.count('class="filler"')

    for number in range(1, 6):
        add(editor, f"vm-{number}", kind="vm")
        found, left, empty = names()
        assert found == [f"vm-{n}" for n in range(1, number + 1)]
        # An empty row makes both halves equally long.
        assert left == number - left + empty


def test_sections_of_a_device_show_once_whether_short_or_long(editor, db):
    asset_id = add(editor)
    for number in range(1, 14):
        editor.submit(
            f"/assets/{asset_id}/parts/new",
            kind="disk",
            name=f"Bay {number}",
            added_on="2026-01-02",
        )
        page = editor.get(f"/assets/{asset_id}").text
        assert page.count(">Parts ") == 1
        assert page.count(f'<td class="long">Bay {number}</td>') == 1


def test_a_swapped_disk_shows_in_history(editor, db):
    asset_id = add(editor)
    url = f"/assets/{asset_id}/parts"
    part = {"kind": "disk", "name": "Bay 1", "serial_number": "OLD", "added_on": "2024-01-01"}
    assert editor.submit(f"{url}/new", **part).status_code == 303
    old = db.scalar(select(Component))
    assert editor.submit(f"{url}/{old.id}/remove", removed_on="2023-01-01").status_code == 400
    assert editor.submit(f"{url}/{old.id}/remove", removed_on="2024-05-01").status_code == 303
    new = part | {"serial_number": "NEW", "added_on": "2024-05-01"}
    assert editor.submit(f"{url}/new", **new).status_code == 303
    assert history(db, asset_id)[1:] == [
        ("editor", "part added", "Disk Bay 1", "", "OLD"),
        ("editor", "part removed", "Disk Bay 1", "", "2024-05-01"),
        ("editor", "part added", "Disk Bay 1", "", "NEW"),
    ]
    page = editor.get(f"/assets/{asset_id}").text
    assert "OLD" in page and "NEW" in page
    # Only the part still there can be removed.
    assert page.count(">Edit or remove</a>") == 1 and page.count(">Edit</a>") == 2


def test_correcting_a_part(editor, db):
    asset_id = add(editor)
    editor.submit(f"/assets/{asset_id}/parts/new", kind="cpu", name="CPU 1")
    part = db.scalar(select(Component))
    url = f"/assets/{asset_id}/parts/{part.id}"
    form = {"name": "CPU 1", "model": "Fast", "added_on": part.added_on.isoformat()}
    assert editor.submit(url, **form).status_code == 303
    assert history(db, asset_id)[-1] == ("editor", "changed", "CPU CPU 1: model", "", "Fast")
    # A part is only reachable through its own device.
    other = add(editor, name="other")
    assert editor.submit(f"/assets/{other}/parts/{part.id}", **form).status_code == 404


def test_only_devices_have_parts(editor):
    asset_id = add(editor, kind="network")
    assert editor.get(f"/assets/{asset_id}/parts/new").status_code == 404
    answer = editor.submit(f"/assets/{asset_id}/parts/new", kind="disk", name="x")
    assert answer.status_code == 400


def test_links_show_on_both_sides(editor, db):
    host, vm = add(editor, name="host-1"), add(editor, name="vm-1", kind="vm")
    assert "host-1" in editor.get(f"/assets/{vm}/links/new?q=host").text
    link = {"kind": "runs_on", "other": str(host)}
    assert editor.submit(f"/assets/{vm}/links/new", **link).status_code == 303
    assert editor.submit(f"/assets/{vm}/links/new", **link).status_code == 400  # already there
    assert "Runs on" in editor.get(f"/assets/{vm}").text
    assert "Runs</td>" in editor.get(f"/assets/{host}").text
    assert history(db, host)[-1] == ("editor", "link added", "Runs", "", "vm-1")
    assert editor.submit(f"/assets/{host}/links/1/remove").status_code == 303
    assert "Not linked" in editor.get(f"/assets/{vm}").text
    assert history(db, vm)[-1] == ("editor", "link removed", "Runs on", "host-1", "")
    assert editor.submit(f"/assets/{host}/links/1/remove").status_code == 404


@pytest.mark.parametrize("other", ["1", "999", "", "x", "9" * 30])
def test_a_link_to_itself_or_to_nothing_is_refused(editor, other):
    asset_id = add(editor)
    answer = editor.submit(f"/assets/{asset_id}/links/new", kind="part_of", other=other)
    assert answer.status_code in (400, 404)


def test_changes_page_filters_by_time(editor, db):
    asset = db.get_one(Asset, add(editor, name="web-1"))
    for hour in (4, 5, 6):
        # In winter, New York is five hours behind UTC.
        at = dt.datetime(2026, 1, 5, hour + 5, 30, 40, tzinfo=dt.UTC)
        change = Change(asset_id=asset.id, action="changed", subject=f"Field {hour}", at=at)
        change.actor, change.actor_kind = "jan", "user"
        db.add(change)
    # On this night 01:30 is there twice.
    for number, hour in enumerate((5, 6), 1):
        at = dt.datetime(2026, 11, 1, hour, 30, tzinfo=dt.UTC)
        change = Change(asset_id=asset.id, action="changed", subject=f"Turn {number}", at=at)
        change.actor, change.actor_kind = "jan", "user"
        db.add(change)
    db.commit()

    def shown(*times):
        query = ledger.history(
            times[0],
            times[2],
            "jan",
            since_time=times[1],
            until_time=times[3],
            people=True,
            zone=ZoneInfo("America/New_York"),
        )
        return [change.subject for change in db.scalars(query)]

    day = "2026-01-05"
    assert shown(day, "", day, "") == ["Field 6", "Field 5", "Field 4"]
    assert shown(day, "05:30", day, "05:30") == ["Field 5"]
    assert shown(day, "05:31", day, "") == ["Field 6"]
    assert shown(day, "", day, "05:29") == ["Field 4"]
    assert shown("2026-11-01", "01:30", "2026-11-01", "01:30") == ["Turn 2", "Turn 1"]
    assert "has a time but no date" in editor.get("/changes?since_time=05:00").text
    assert "not a time" in editor.get(f"/changes?until={day}&until_time=soon").text
    assert editor.get("/changes?until=9999-12-31&until_time=23:59").status_code == 200


def test_changes_page_filters_by_asset(editor, viewer, db, owner):
    one, ten = add(editor, name="web1"), add(editor, name="web10")
    add(editor, name="100%_Sure")
    person = add(editor, name="web")
    with owner.begin() as conn:
        conn.execute(update(Asset).where(Asset.id == person).values(kind="ad_user"))

    def shown(name, who=editor):
        page = who.get("/changes", params={"asset": name}).text
        return set(re.findall(r'<a href="/assets/\d+">([^<]+)</a></td>', page))

    # Just that one, unless none is called so.
    assert shown("WEB1 ") == {"web1"} and shown("eb1") == {"web1", "web10"}
    assert shown("%_") == {"100%_Sure"} and shown("nothing") == set()
    # A person is not found, nor in the way, for who may not see people.
    assert shown("web") == {"web"} and shown("web", viewer) == {"web1", "web10"}
    assert '<option value="web">' in editor.get("/changes").text
    page = viewer.get("/changes").text
    assert '<option value="web">' not in page and '<option value="web1">' in page
    # With the history of what was joined to it.
    editor.submit(f"/assets/{one}/join", other=str(ten))
    kept = db.scalar(select(Asset.name).where(Asset.status == "active", Asset.name.like("web1%")))
    assert shown(kept) == {"web1", "web10"}


def test_each_change_is_of_one_kind(editor, viewer, db, source):
    asset = db.get_one(Asset, add(editor, name="web1"))
    kinds = {
        "life": [("retired", ""), ("joined", "")],
        "details": [("changed", "Operating system"), ("changed", "Disk")],
        "hardware": [("part added", "Disk sda"), ("changed", "Network port eth0: details")],
        "links": [("link added", "Runs on"), ("link removed", "Has member")],
        "software": [("software", "Packages")],
        "restarts": [("restarted", ""), ("changed", "Kernel"), ("changed", "Version")],
        "service": [("part added", "Service ssh"), ("changed", "Service ssh: start")],
        "job": [("part removed", "Scheduled job backup")],
        "mount": [("part added", "Disk at startup /srv"), ("changed", "Disk at startup /: disk")],
        "network": [("part added", "Network setting Gateway")],
        "security": [("part added", f"{one} x") for one in ("SSH setting", "Firewall rule")],
        "account": [("part removed", "Local account eva")],
        "directory": [("part added", "DNS record www"), ("changed", "Setting Timeout: value")],
        "power": [("changed", "Power"), ("changed", "Cluster status")],
        "snapshot": [("part added", "Snapshot a"), ("part removed", "Snapshot b")],
        "source": [("added", "Template a"), ("changed", "Backup job b: name")],
    }
    assert kinds.keys() == ledger.CHANGE_KINDS.keys()
    for action, subject in [one for some in kinds.values() for one in some]:
        change = Change(asset_id=asset.id, action=action, subject=subject)
        if (action, subject) in kinds["source"]:
            change.asset_id, change.source_id = None, source.id
        change.actor, change.actor_kind = "jan", "user"
        db.add(change)
    db.commit()
    zone = ZoneInfo("UTC")
    for kind, expected in kinds.items():
        found = db.scalars(ledger.history(who="jan", kind=kind, people=True, zone=zone))
        assert sorted((one.action, one.subject) for one in found) == sorted(expected), kind
    page = editor.get("/changes?kind=service").text
    assert "Service ssh added" in page and "Retired" not in page.split("<tbody>")[1]
    # Who may not see accounts cannot choose them, and sees no more by asking for them.
    page = viewer.get("/changes?kind=account").text
    assert "Local account" not in page and "Service ssh added" in page
    page = viewer.get("/changes?kind=security").text
    assert "Firewall rule x added" in page and "SSH setting x" not in page
    assert "Service ssh added" in editor.get("/changes?kind=nonsense").text


def test_the_filters_stay_in_the_links(editor):
    add(editor, name="web 1 & 2")
    chosen = {"since": "2026-01-01", "since_time": "03:00", "asset": "web 1 & 2", "kind": "life"}
    page = editor.get("/changes", params=chosen).text
    (link,) = re.findall(r'class="btn" href="(/export\?[^"]+)"', page)
    form = editor.get(html.unescape(link)).text
    assert 'value="03:00"' in form and 'value="web 1 &amp; 2"' in form
    assert '<option value="life" selected>' in form


def test_changes_page_filters_by_day_and_person(editor, admin):
    add(editor, name="by-editor")
    add(admin, name="by-admin")
    assert "by-editor" in editor.get("/changes").text
    page = editor.get("/changes?who=admin").text
    assert "Added as by-admin" in page and "Added as by-editor" not in page
    today = dt.datetime.now(dt.UTC).date()
    assert "Added as" in editor.get(f"/changes?since={today}&until={today}").text
    assert "No changes" in editor.get(f"/changes?until={today - dt.timedelta(1)}").text
    assert "not a date" in editor.get("/changes?since=soon").text
    assert editor.get("/changes?until=9999-12-31").status_code == 200
    assert editor.get("/changes?since=0001-01-01").status_code == 200


@pytest.mark.parametrize("statement", ["UPDATE changes SET actor = 'x'", "DELETE FROM changes"])
def test_the_database_refuses_to_rewrite_history(editor, owner, statement):
    add(editor)
    with pytest.raises(DBAPIError, match="cannot be altered"), owner.begin() as conn:
        conn.execute(text(statement))


def test_text_is_escaped_on_every_page(editor, db):
    evil = "<script>alert(1)</script>"
    asset_id = add(editor, name=evil, notes=f"</textarea>{evil}")
    editor.submit(f"/assets/{asset_id}/parts/new", kind="disk", name=evil)
    part = db.scalar(select(Component))
    pages = ["", "/edit", "/history", "/links/new", f"/parts/{part.id}"]
    for url in ["/", "/assets", "/changes", *(f"/assets/{asset_id}{p}" for p in pages)]:
        answer = editor.get(url)
        assert answer.status_code == 200 and "<script" not in answer.text, url


@pytest.mark.parametrize("url", ["/assets/999", "/assets/abc", "/assets/" + "9" * 30, "/nothing"])
def test_unknown_addresses_answer_not_found(editor, url):
    answer = editor.get(url)
    assert answer.status_code == 404 and "Not found" in answer.text


def test_a_nul_character_does_not_break_saving(editor, db):
    asset_id = add(editor, name="a\x00b")
    assert db.get(Asset, asset_id).name == "ab"
