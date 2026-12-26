"""Exports: what is in the file, for whom, and what it cannot be made to do."""

from __future__ import annotations

import datetime as dt
import io
import re
from zoneinfo import ZoneInfo

import openpyxl
import pytest
from sqlalchemy import func, select

from app import assets as ledger
from app import sources
from app.assets import Actor
from app.exports import make as making
from app.exports import pdf, write
from app.exports.collect import Choice, ExportError, read
from app.models import Asset, AuditEvent, Component, Source, SourceRecord
from tests.test_assets import add

TODAY = dt.date.today()
ALL = {"what": "all", "status": "all", "details": "yes", "history": "yes"}


def book(answer) -> dict[str, list[dict]]:
    """Per sheet its rows, by the heads of the columns."""
    assert answer.status_code == 200, re.findall(r'role="alert">(.*?)<', answer.text)
    file = openpyxl.load_workbook(io.BytesIO(answer.content))
    sheets = {}
    for sheet in file:
        rows = list(sheet.iter_rows(values_only=True))
        if sheet.title == "About":
            sheets["About"] = [tuple(row) for row in rows]
        else:
            sheets[sheet.title] = [dict(zip(rows[0], row, strict=True)) for row in rows[1:]]
    return sheets


def excel(browser, **form) -> dict[str, list[dict]]:
    return book(browser.submit("/export", **{"format": "excel", **form}))


def refused(browser, **form) -> str:
    answer = browser.submit("/export", **{"format": "excel", **form})
    assert answer.status_code == 400
    return re.search(r'role="alert">(.*?)<', answer.text)[1]


def names(rows: list[dict]) -> set[str]:
    return {row["Name"] for row in rows}


def report(db, choice: Choice, *, people: bool = True) -> str:
    """The HTML that the PDF is made of."""
    zone = ZoneInfo("UTC")
    found = read(db, choice, made_by="editor", people=people, zone=zone, most=pdf.MOST_LINES)
    return pdf.html(found, "A4")


@pytest.fixture
def lab(editor, db):
    """A server with a replaced disk, a virtual machine on it, and a retired switch."""
    server = add(editor, "server-1", installed_on="2024-01-05", purchase_date="2023-12-24")
    machine = add(editor, "vm-1", "vm", cpus="4", notes="first\nsecond")
    switch = add(editor, "old-switch", installed_on="2020-01-01")
    for name, serial in (("disk a", "S1"), ("disk b", "S2")):
        form = {"kind": "disk", "name": name, "serial_number": serial, "added_on": "2024-01-05"}
        assert editor.submit(f"/assets/{server}/parts/new", **form).status_code == 303
    part = db.scalar(select(Component.id).where(Component.name == "disk a"))
    url = f"/assets/{server}/parts/{part}/remove"
    assert editor.submit(url, removed_on="2024-02-01").status_code == 303
    link = {"kind": "runs_on", "other": str(server)}
    assert editor.submit(f"/assets/{machine}/links/new", **link).status_code == 303
    editor.submit(f"/assets/{switch}/retire", removed_on="2021-01-01")
    return {"server": server, "vm": machine, "switch": switch}


# ---- what is in it ----


def test_everything_with_all_that_belongs_to_it(editor, lab):
    sheets = excel(editor, **ALL)
    assert names(sheets["Physical devices"]) == {"server-1", "old-switch"}
    server = next(row for row in sheets["Physical devices"] if row["Name"] == "server-1")
    assert server["Installed"] == dt.datetime(2024, 1, 5) and server["State"] == "In service"
    assert server["Purchase date"] == dt.datetime(2023, 12, 24) and server["ID"] == lab["server"]
    old = next(row for row in sheets["Physical devices"] if row["Name"] == "old-switch")
    assert old["Removed"] == dt.datetime(2021, 1, 1) and old["State"] == "Retired"
    (machine,) = sheets["Virtual machines"]
    assert machine["CPUs"] == 4 and machine["Notes"] == "first\nsecond"
    assert [(row["Name"], row["Removed"]) for row in sheets["Parts"]] == [
        ("disk b", None),
        ("disk a", dt.datetime(2024, 2, 1)),
    ]
    (link,) = sheets["Links"]  # once, though both ends are in it
    assert (link["Name"], link["Link"], link["Other"]) == ("vm-1", "Runs on", "server-1")
    assert any(row["What happened"] == "Retired" for row in sheets["Changes"])
    about = dict(row[:2] for row in sheets["About"] if row[0])
    assert about["Made by"] == "editor" and about["Physical devices"] == 2
    assert about["Changes"] == len(sheets["Changes"])


def test_what_is_in_service_leaves_out_what_is_gone(editor, lab):
    sheets = excel(editor, what="all", status="active", details="yes")
    assert names(sheets["Physical devices"]) == {"server-1"}
    assert [row["Name"] for row in sheets["Parts"]] == ["disk b"]
    assert "Changes" not in sheets
    assert names(excel(editor, what="all", status="retired")["Physical devices"]) == {"old-switch"}


def test_a_list_exports_what_it_shows(editor, lab):
    page = editor.get("/assets?kind=device&status=all&q=old").text
    link = re.search(r'href="(/export\?[^"]+)"', page)[1].replace("&amp;", "&")
    form = editor.get(link).text
    assert 'value="kind:device" selected' in form and 'value="all" selected' in form
    assert 'value="old"' in form
    sheets = excel(editor, what="kind:device", status="all", q="old")
    assert list(sheets) == ["About", "Physical devices"]
    assert names(sheets["Physical devices"]) == {"old-switch"}


def test_one_asset_with_all_of_its_own(editor, lab):
    url = f"/export?what=asset:{lab['server']}"
    assert url in editor.get(f"/assets/{lab['server']}").text
    page = editor.get(url).text
    assert "Export server-1" in page and 'id="status"' not in page
    sheets = excel(editor, what=f"asset:{lab['server']}", history="yes")
    assert names(sheets["Physical devices"]) == {"server-1"} and "Virtual machines" not in sheets
    assert len(sheets["Parts"]) == 2 and sheets["Links"][0]["Link"] == "Runs"
    assert {row["Asset"] for row in sheets["Changes"]} == {"server-1"}
    retired = excel(editor, what=f"asset:{lab['switch']}")
    assert names(retired["Physical devices"]) == {"old-switch"}


def test_the_history_of_a_time(editor, lab):
    today, before = TODAY.isoformat(), (TODAY - dt.timedelta(days=5)).isoformat()
    assert len(excel(editor, what="changes")["Changes"]) == 9
    assert excel(editor, what="changes", since=before)["Changes"]
    assert "no changes" in refused(editor, what="changes", until=before)
    assert "not a date" in refused(editor, what="changes", since="soon")
    assert "no changes" in refused(editor, what="changes", who="nobody")
    # The filters of the page are there too.
    sheets = excel(
        editor, what="changes", since=before, since_time="03:00", asset="server-1", kind="hardware"
    )
    assert {row["What happened"] for row in sheets["Changes"]} == {"Part added", "Part removed"}
    assert {row["Asset"] for row in sheets["Changes"]} == {"server-1"}
    about = str(sheets["About"])
    for words in (f"From {before} 03:00", "server-1", "Hardware"):
        assert words in about
    assert "no changes" in refused(editor, what="changes", asset="nothing")
    assert "no date" in refused(editor, what="kind:vm", until_time="03:00")
    # Dates ask for the history, also when the box is not ticked.
    assert excel(editor, what="kind:vm", since=today, until="9999-12-31")["Changes"]
    assert "/export?what=changes&amp;since=&amp;" in editor.get("/changes").text


def test_the_history_of_something_joined_goes_along(editor, db):
    first, second = add(editor, "one"), add(editor, "two")
    assert editor.submit(f"/assets/{first}/join", other=str(second)).status_code == 303
    kept = db.scalar(select(Asset.id).where(Asset.status == "active"))
    rows = excel(editor, what=f"asset:{kept}", history="yes")["Changes"]
    assert {"one", "two"} <= {row["New value"] for row in rows if row["What happened"] == "Created"}
    gone = ({first, second} - {kept}).pop()
    assert editor.get(f"/export?what=asset:{gone}").headers["location"] == f"/assets/{kept}"


def test_put_back_shows_when_it_was_in_service_before(editor, lab):
    editor.submit(f"/assets/{lab['switch']}/restore", installed_on="2022-01-01")
    sheets = excel(editor, what="all", details="yes")
    (row,) = sheets["In service before"]
    assert row["Installed"] == dt.datetime(2020, 1, 1) and row["Name"] == "old-switch"


# ---- what sources report ----


@pytest.fixture
def synced(source, work):
    work()
    return source


@pytest.fixture
def work(engine, settings, db):
    from app import sync

    def run() -> None:
        sync.queue_due(db)
        db.commit()
        for run_id in sync.claim(db):
            sync.run(engine, settings, run_id)
        db.expire_all()

    return run


def test_a_source_with_the_time_it_was_last_read(editor, db, synced):
    add(editor, "by hand")
    sheets = excel(editor, what=f"source:{synced.id}", status="all", details="yes")
    numbers = dict(
        db.execute(
            select(Asset.kind, func.count())
            .join(SourceRecord, SourceRecord.asset_id == Asset.id)
            .group_by(Asset.kind)
        ).all()
    )
    assert numbers["vm"] and len(sheets["Virtual machines"]) == numbers["vm"]
    assert len(sheets["Physical devices"]) == numbers["device"]
    assert "by hand" not in names(sheets["Physical devices"]) and sheets["Backup jobs"]
    (row,) = [row for row in sheets["About"] if row[0] == "Lab XO"]
    read_at = db.get_one(Source, synced.id).last_success_at
    assert row[2] == read_at.replace(tzinfo=None, microsecond=0)
    facts = [row for row in sheets["Reported details"] if row["What"] == "Pool"]
    assert facts and all(row["Reported by"] == "Lab XO" for row in facts)


def test_lists_of_two_sources_are_one_sheet(editor, db, synced):
    one, two = db.scalars(select(SourceRecord).where(SourceRecord.asset_id.is_not(None))).all()[:2]
    ports = {"title": "Port status", "columns": ["Port", "State"], "rows": [["1", "Up"]]}
    named = {"title": "Port status", "columns": ["Port", "Speed"], "rows": [["2", "1 Gb/s"]]}
    one.raw, two.raw = one.raw | {"tables": [ports]}, two.raw | {"tables": [named]}
    db.commit()
    rows = excel(editor, what="all", details="yes")["Port status"]
    assert {(row["Port"], row["State"], row["Speed"]) for row in rows} == {
        ("1", "Up", None),
        ("2", None, "1 Gb/s"),
    }


def test_a_pdf_says_what_is_too_long_for_it(db, synced):
    record = db.scalar(select(SourceRecord).where(SourceRecord.asset_id.is_not(None)))
    rows = [[f"package-{n}", "1"] for n in range(1200)]
    table = {"title": "Packages", "columns": ["Name", "Version"], "rows": rows}
    record.raw = record.raw | {"tables": [table]}
    db.commit()
    text = report(db, Choice(status="all"))
    assert "in the Excel export: Packages (1,200)" in text and "package-7" not in text


# ---- who gets what ----


@pytest.fixture
def people(db):
    """A group with one member, as a directory reports them."""
    actor, today = Actor("Directory", "source"), TODAY
    source = Source(name="Directory", kind="ad", settings={"interval_minutes": 60})
    db.add(source)
    db.flush()
    who = {}
    for kind, name in (("ad_user", "Alice Jansen"), ("ad_group", "Engineers")):
        asset = Asset(kind=kind, name=name, shown={"name": name}, search_text=name.lower())
        db.add(asset)
        db.flush()
        ledger._record(db, asset, actor, "created", new=name)
        asset.periods.append(
            ledger.LifecyclePeriod(installed_on=today, installed_assumed=True, removed_on=None)
        )
        who[kind] = asset
    link = ledger.Relationship(kind="member_of", source_id=source.id)
    link.from_id, link.to_id = who["ad_user"].id, who["ad_group"].id
    db.add(link)
    ledger._record(db, who["ad_group"], actor, "link added", "Has member", new="Alice Jansen")
    db.commit()
    return who


def test_viewers_get_no_trace_of_people(editor, viewer, db, people):
    for form in ("excel", "pdf"):
        assert editor.submit("/export", **ALL, format=form).status_code == 200
    whole = str(excel(editor, **ALL))
    assert "Alice" in whole and "User accounts" in whole
    seen = excel(viewer, **ALL)
    assert "Alice" not in str(seen) and "User accounts" not in seen
    assert "Engineers" in str(seen["Groups"])
    assert ("Left out", "User accounts. Only editors and admins see those.") in [
        row[:2] for row in seen["About"]
    ]
    assert "Alice" not in str(excel(viewer, what="changes"))
    assert "Alice" not in report(db, Choice(status="all", history=True), people=False)
    assert "Alice" in report(db, Choice(status="all", history=True))
    for what in ("kind:ad_user", f"asset:{people['ad_user'].id}"):
        assert viewer.submit("/export", what=what, format="excel").status_code == 403
        assert viewer.get(f"/export?what={what}").status_code == 403
    assert "User accounts</option>" not in viewer.get("/export").text


def test_stored_logins_are_never_in_it(editor, synced):
    answer = editor.submit("/export", **ALL, format="excel")
    file = openpyxl.load_workbook(io.BytesIO(answer.content))
    text = str([[cell.value for cell in row] for sheet in file for row in sheet.iter_rows()])
    from tests.fake_xo import TOKEN

    assert "Lab XO" in text and TOKEN not in text


def test_each_export_is_in_the_activity_log(admin, db, lab):
    excel(admin, what="kind:device")
    refused(admin, what="all", q="nothing like it")
    events = db.scalars(select(AuditEvent).where(AuditEvent.event == "exported")).all()
    assert [(e.username, e.detail) for e in events] == [("admin", "Physical devices (Excel)")]


# ---- text that someone else chose ----

NASTY = '=HYPERLINK("http://192.0.2.1/","x")'


def test_no_text_can_run_as_a_formula(editor):
    for name in (NASTY, "+1+1", "-2", "@SUM(A1)", "#N/A", "007"):
        add(editor, name)
    answer = editor.submit("/export", what="kind:device", format="excel")
    file = openpyxl.load_workbook(io.BytesIO(answer.content))
    cells = {row[0].value: row[0] for row in file["Physical devices"].iter_rows(min_row=2)}
    assert set(cells) == {NASTY, "+1+1", "-2", "@SUM(A1)", "#N/A", "007"}
    assert {cell.data_type for cell in cells.values()} == {"s"}
    assert all(cells[name].quotePrefix for name in (NASTY, "+1+1", "-2", "@SUM(A1)"))


def test_no_text_can_become_part_of_the_report(editor, db):
    add(editor, '<img src="http://192.0.2.1/x"><script>', notes="</td><style>*{}</style>")
    text = report(db, Choice())
    assert "<img" not in text and "<script" not in text and text.count("<style") == 1


def test_a_report_fetches_nothing(monkeypatch):
    import socket

    def no(*_):
        raise AssertionError("it opened a connection")

    monkeypatch.setattr(socket.socket, "connect", no)
    page = '<link rel=stylesheet href="http://192.0.2.1/a.css"><img src="file:///etc/passwd">x'
    assert write.pdf(page).startswith(b"%PDF-")


def test_odd_and_long_text_still_makes_a_file():
    sheet = {"title": "T", "columns": ["A"], "rows": [["a\x07b\uffff"], ["x" * 40_000]]}
    file = openpyxl.load_workbook(io.BytesIO(write.excel([sheet])))
    odd, long = (row[0].value for row in file["T"].iter_rows(min_row=2))
    assert odd == "a\ufffdb\ufffd" and len(long) == 32_767 and long.endswith("for a cell)")
    assert write.pdf("a\x07b").startswith(b"%PDF-")


# ---- making it ----


@pytest.mark.parametrize("paper", ["A4", "Letter", "../x"])
def test_a_pdf(editor, lab, paper):
    answer = editor.submit("/export", **ALL, format="pdf", paper=paper)
    assert answer.status_code == 200 and answer.content.startswith(b"%PDF-")
    assert answer.headers["content-type"] == "application/pdf"
    assert answer.headers["cache-control"] == "no-store"
    name = f"infraledger-everything-recorded-{dt.datetime.now(dt.UTC).date()}.pdf"
    assert answer.headers["content-disposition"] == f'attachment; filename="{name}"'


def test_the_report_has_all_of_an_asset(db, lab):
    text = report(db, Choice(what=f"asset:{lab['server']}", status="all", history=True))
    for words in ("disk a", "2024-02-01", "vm-1", "Purchase date", "Added as server-1"):
        assert words in text
    assert "Contents" not in text and "disk a" not in report(db, Choice())


def test_dates_and_words_are_not_cut_in_two():
    path = "Software\\Policies\\Example\\Certificates\\EnableSecuritySignature"
    rows = [["DnsUpdateProxy", "Universal, security", "2026-12-23"], [path, "", "2026-12-23 23:33"]]
    assert pdf._wraps(rows) == [["whole", "whole", "date"], ["", "whole", "date"]]
    # Too many columns for whole words.
    assert pdf._wraps([["x" * 20] * 8]) == [[""] * 8]


def test_a_long_word_has_a_line_of_its_own():
    policy, uuid = "{6AC1786C-016F-11D2-945F-00C04FB984F9}", "2f724b50-5b16-9975-839b-fd85dd8ed065"
    facts = [("Policy ID", policy), ("Version", "1"), ("UUID", uuid), ("Tags", "a")]
    assert [len(row) for row in pdf._pairs(facts)] == [1, 2, 1]


def test_names_of_files():
    assert making._slug("Café “9” / ../x") == "cafe-9-x" and making._slug("日本") == "export"


def test_two_sheets_never_have_one_name():
    from app.exports.excel import _sheet_name

    used = {"about"}
    long = "Records that devices registered by themselves"
    made = [_sheet_name(title, used) for title in (long, long, "About", "a/b:c", "''")]
    assert len({name.lower() for name in made}) == 5 and max(map(len, made)) <= 31
    assert made[2:] == ["About 2", "a b c", "Sheet"]


def test_too_much_is_said_before_it_is_made(editor, monkeypatch, db, lab):
    monkeypatch.setattr(pdf, "MOST_LINES", 5)
    with pytest.raises(ExportError, match="and 5 is the most"):
        report(db, Choice(status="active"))
    with pytest.raises(ExportError, match="9 changes are too many"):
        report(db, Choice(what="changes"))


def test_what_goes_wrong_while_making_it_is_told(editor, monkeypatch, caplog, lab):
    monkeypatch.setattr(making, "_SECONDS", 0.01)
    assert "too long" in refused(editor, what="all")
    monkeypatch.setattr(making, "_SECONDS", 60)
    monkeypatch.setattr(making.sys, "executable", "/bin/false")
    assert "could not be made" in refused(editor, what="all")
    assert "excel export failed" in caplog.text
    monkeypatch.setattr(making, "_WAIT_SECONDS", 0.01)
    with making._one_at_a_time:
        assert "Another export" in refused(editor, what="all")


@pytest.mark.parametrize("what", ["kind:nothing", "source:9", "source:x", "elsewhere", ""])
def test_a_choice_that_does_not_exist(editor, what):
    assert "Choose again" in refused(editor, what=what)
    assert editor.get(f"/export?what={what}").status_code == 200


def test_nothing_to_export_and_no_such_format(editor):
    assert "Nothing matches" in refused(editor, what="all")
    assert editor.submit("/export", what="all", format="zip").status_code == 400
    assert editor.submit("/export", what="asset:77", format="excel").status_code == 404


def test_what_discovery_found(editor, db):
    source = Source(
        name="Net", kind="discovery", settings={"ranges": "192.0.2.0/24", "interval_minutes": 60}
    )
    db.add(source)
    db.flush()
    raw = {"kind": "found", "name": "tv", "facts": [["Ports", "443 HTTPS"], ["Name", "tv"]]}
    db.add(SourceRecord(source_id=source.id, external_id="192.0.2.9", raw=raw))
    db.commit()
    assert sources.KINDS[source.kind].label == "Network discovery"
    (row,) = excel(editor, what=f"source:{source.id}")["Found in networks"]
    assert (row["Address"], row["Recorded as"]) == ("192.0.2.9", "Not recorded yet")
