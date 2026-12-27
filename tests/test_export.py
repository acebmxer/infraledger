"""Exports: what is in the file, for whom, and what it cannot be made to do."""

from __future__ import annotations

import datetime as dt
import io
import json
import re
import zlib
from zoneinfo import ZoneInfo

import openpyxl
import pytest
from sqlalchemy import func, select, update

from app import assets as ledger
from app import netmap, sources
from app.assets import Actor
from app.exports import excel as sheets_of
from app.exports import make as making
from app.exports import pdf, write
from app.exports.collect import Choice, read
from app.models import (
    Asset,
    AuditEvent,
    Component,
    Export,
    ExportPiece,
    Source,
    SourceRecord,
    User,
)
from app.routes import export as page_of
from tests.test_assets import add

TODAY = dt.date.today()
ALL = {"what": "all", "status": "all", "rest": "yes", "history": "yes"}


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


def parts(db, choice: Choice) -> list[str]:
    """The pages of HTML that the PDF is made of."""
    found = read(db, choice, made_by="editor", zone=ZoneInfo("UTC"))
    return [json.loads(line) for line in pdf.pieces(found, "A4")]


def report(db, choice: Choice) -> str:
    (text,) = parts(db, choice)
    return text


def made(make, *given) -> bytes:
    """The file that write.py makes of these lines."""
    file = io.BytesIO()
    make([json.dumps(one).encode() + b"\n" for one in given], file)
    return file.getvalue()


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
    sheets = excel(editor, what="all", status="active")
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
    assert {row["Asset or source"] for row in sheets["Changes"]} == {"server-1"}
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
    assert {row["Asset or source"] for row in sheets["Changes"]} == {"server-1"}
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
    sheets = excel(editor, what="all")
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
    sheets = excel(editor, what=f"source:{synced.id}", status="all")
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


def test_exports_say_that_it_was_removed(editor, synced, remove):
    remove(synced)
    sheets = excel(editor, what="all")
    (row,) = [row for row in sheets["About"] if row[0] == "Lab XO"]
    assert any("Removed on" in str(cell) for cell in row)
    assert "Backup jobs" not in sheets and sheets["Virtual machines"]


def test_lists_of_two_sources_are_one_sheet(editor, db, synced):
    one, two = db.scalars(select(SourceRecord).where(SourceRecord.asset_id.is_not(None))).all()[:2]
    ports = {"title": "Port status", "columns": ["Port", "State"], "rows": [["1", "Up"]]}
    named = {"title": "Port status", "columns": ["Port", "Speed"], "rows": [["2", "1 Gb/s"]]}
    one.raw, two.raw = one.raw | {"tables": [ports]}, two.raw | {"tables": [named]}
    db.commit()
    rows = excel(editor, what="all")["Port status"]
    assert {(row["Port"], row["State"], row["Speed"]) for row in rows} == {
        ("1", "Up", None),
        ("2", None, "1 Gb/s"),
    }


def test_a_report_leaves_out_what_everything_has(editor, db, synced):
    record = db.scalar(select(SourceRecord).where(SourceRecord.asset_id.is_not(None)))
    rows = [[f"package-{n}", "1"] for n in range(1200)]
    table = {"title": "Packages", "columns": ["Name", "Kind"], "rows": rows}
    record.raw = record.raw | {"tables": [table]}
    db.commit()
    text = report(db, Choice(status="all"))
    assert "Left out" in text and "package-7" not in text and "Reported by Lab XO," not in text
    # In full, however long it is.
    text = report(db, Choice(status="all", rest=True))
    assert "Left out" not in text and all(f">package-{n}<" in text for n in (0, 7, 1199))
    # A column of its own can be called like one that every sheet has.
    rows = excel(editor, what="all")["Packages"]
    assert len(rows) == 1200 and [*rows[0]][-1] == "ID"


def test_a_long_list_goes_on_in_the_next_sheet(editor, db, synced, monkeypatch):
    monkeypatch.setattr(sheets_of, "MOST_ROWS", 4)
    record = db.scalar(select(SourceRecord).where(SourceRecord.asset_id.is_not(None)))
    table = {"title": "Packages", "columns": ["Name"], "rows": [[f"p{n}"] for n in range(10)]}
    record.raw = record.raw | {"tables": [table]}
    db.commit()
    sheets = excel(editor, what="all")
    names_of = ["Packages", "Packages 2", "Packages 3"]
    assert [row["Name"] for name in names_of for row in sheets[name]] == [
        f"p{n}" for n in range(10)
    ]
    about = [row[:2] for row in sheets["About"]]
    assert [("Packages", 4), ("Packages 2", 4), ("Packages 3", 2)] == [
        row for row in about if row[0] in names_of
    ]


def test_cables_are_in_both(editor, db, lab):
    other = add(editor, "switch-2")
    link = {"kind": "connected_to", "other": str(other)}
    assert editor.submit(f"/assets/{lab['server']}/links/new", **link).status_code == 303
    (row,) = excel(editor, what="all")["Cabling"]
    assert {row["Device"], row["Connected to"]} == {"server-1", "switch-2"}
    assert row["Known by"] == netmap.HOW["typed"]
    assert "Cabling" in report(db, Choice()) and "Cabling" not in excel(editor, what="kind:vm")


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


def test_only_editors_and_admins_can_export(editor, viewer, db, lab, people):
    for form in ("excel", "pdf"):
        assert editor.submit("/export", **ALL, format=form).status_code == 200
        assert viewer.submit("/export", **ALL, format=form).status_code == 403
    made_before = db.scalar(select(Export.id))
    for url in ("/export", "/export?what=changes", "/export/files", f"/export/files/{made_before}"):
        assert viewer.get(url).status_code == 403
    assert viewer.submit(f"/export/files/{made_before}/delete").status_code == 403
    for url in ("/", "/assets", f"/assets/{lab['server']}", "/changes"):
        assert "/export" in editor.get(url).text and "/export" not in viewer.get(url).text
    whole = excel(editor, **ALL)
    assert "Alice" in str(whole) and "User accounts" in whole
    assert "Alice" in report(db, Choice(status="all"))


def test_who_is_in_the_groups_of_administrators(db, people):
    alice, group = people["ad_user"], people["ad_group"]
    text = report(db, Choice())
    assert "Groups of administrators" not in text and "1 group" in text
    names = {"S-1-5-21-1-2-3-512": "Domeinadministratoren", "S-1-5-21-1-2-3-1512": "Not one"}
    source = db.scalar(select(Source))
    for number, name in names.items():
        asset = Asset(kind="ad_group", name=name, shown={"name": name}, search_text=name.lower())
        db.add(asset)
        db.flush()
        asset.periods.append(ledger.LifecyclePeriod(installed_on=TODAY, installed_assumed=True))
        raw = {"kind": "ad_group", "name": name, "facts": [["Security ID", number]]}
        db.add(SourceRecord(source_id=source.id, asset_id=asset.id, external_id=name, raw=raw))
        link = ledger.Relationship(kind="member_of", source_id=source.id)
        link.from_id, link.to_id = group.id, asset.id
        db.add(link)
    db.commit()
    text = report(db, Choice())
    part = text[text.index("Groups of administrators <") :]
    # Alice is one by way of another group.
    rows = re.findall(r"<tr>(<td.*?)</tr>", part)
    cells = [re.findall(r">([^<>]+)</td>", row) for row in rows]
    assert cells[0][:2] == ["Domeinadministratoren", "Engineers"]
    assert cells[1][:2] == ["Domeinadministratoren", alice.name] and cells[1][-1] == "Engineers"
    assert "Not one" not in text and "3 groups" in text
    assert pdf._of_administrators("Domain Admins", "")
    assert not pdf._of_administrators("Domain Admins", "S-1-5-21-1-2-3-1104")
    assert pdf._of_administrators("Administratoren", "S-1-5-32-544")


def test_stored_logins_are_never_in_it(editor, synced):
    answer = editor.submit("/export", **ALL, format="excel")
    file = openpyxl.load_workbook(io.BytesIO(answer.content))
    text = str([[cell.value for cell in row] for sheet in file for row in sheet.iter_rows()])
    from tests.fake_xo import TOKEN

    assert "Lab XO" in text and TOKEN not in text


def test_each_export_is_in_the_activity_log(admin, db, lab):
    excel(admin, what="kind:device")
    refused(admin, what="all", q="nothing like it")
    once = ("admin", "Physical devices (Excel)")
    query = select(AuditEvent.username, AuditEvent.detail).where(AuditEvent.event == "exported")
    assert db.execute(query).all() == [once]
    # Each time that the file is taken out.
    assert admin.get(f"/export/files/{db.scalar(select(Export.id))}").status_code == 200
    assert db.execute(query).all() == [once, once]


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
    assert made(write.pdf, page).startswith(b"%PDF-")


def test_odd_and_long_text_still_makes_a_file():
    sheet = {"title": "T", "columns": ["A"], "widths": [9], "order": [0], "rows": 2, "size": 9}
    data = made(write.excel, sheet, ["a\x07b\uffff"], ["x" * 40_000])
    file = openpyxl.load_workbook(io.BytesIO(data))
    odd, long = (row[0].value for row in file["T"].iter_rows(min_row=2))
    assert odd == "a\ufffdb\ufffd" and len(long) == 32_767 and long.endswith("for a cell)")
    assert made(write.pdf, "a\x07b").startswith(b"%PDF-")


# ---- making it ----


@pytest.mark.parametrize("paper", ["A4", "Letter", "../x"])
def test_a_pdf(editor, lab, paper):
    answer = editor.submit("/export", **ALL, format="pdf", paper=paper)
    assert answer.status_code == 200 and answer.content.startswith(b"%PDF-")
    assert answer.headers["content-type"] == "application/pdf"
    assert answer.headers["cache-control"] == "no-store"
    name = f"infraledger-everything-recorded-{dt.datetime.now(dt.UTC).date()}.pdf"
    assert answer.headers["content-disposition"] == f'attachment; filename="{name}"'


def test_the_report_has_all_of_an_asset(editor, db, lab):
    text = report(db, Choice(what=f"asset:{lab['server']}", status="all", history=True))
    for words in ("disk a", "2024-02-01", "vm-1", "Purchase date", "Added as server-1"):
        assert words in text
    assert "Contents" not in text and "disk a" not in report(db, Choice())
    # The page of one asset has all of it, so that is what its export offers.
    ticked = 'name="rest" value="yes" checked'
    assert ticked in editor.get(f"/export?what=asset:{lab['server']}").text
    assert ticked not in editor.get(f"/export?what=asset:{lab['server']}&rest=no").text
    assert ticked not in editor.get("/export").text


def test_what_a_list_says_is_not_told_again(editor, db, lab):
    disks = add(editor, "pool-1", "storage")
    plain = add(editor, "vm-2", "vm")
    for asset, link, other in ((disks, "part_of", "server"), (plain, "runs_on", "server")):
        form = {"kind": link, "other": str(lab[other])}
        assert editor.submit(f"/assets/{asset}/links/new", **form).status_code == 303
    disk = {"kind": "disk", "name": "xvda", "added_on": "2024-01-05"}
    assert editor.submit(f"/assets/{plain}/parts/new", **disk).status_code == 303
    text = report(db, Choice())
    # Which machine each is on or in is in the lists. The notes of vm-1 are not.
    assert "<th>Runs on</th>" in text and "<th>Part of</th>" in text
    assert "<h3>vm-1" in text and "<h3>vm-2" not in text and "<h3>pool-1" not in text
    assert "xvda" not in text and "xvda" in report(db, Choice(rest=True))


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


def texts(data: bytes) -> tuple[dict[int, bytes], list[int]]:
    """The objects of a PDF, found by its own table, and its pages in their order."""
    begin = int(re.search(rb"startxref\n(\d+)\n%%EOF\n$", data)[1])
    head, table = re.match(
        rb"xref\n0 (\d+)\n((?:\d{10} \d{5} [nf] \n)+)trailer", data[begin:]
    ).groups()
    lines = table.splitlines()
    assert len(lines) == int(head)
    found = {}
    for number, line in enumerate(lines[1:], 1):
        one = data[int(line[:10]) :]
        assert one.startswith(b"%d 0 obj\n" % number), number
        found[number] = one[: one.index(b"\nendobj")]
    (root,) = re.findall(rb"/Root (\d+) 0 R", data[begin:])
    pages = found[int(re.search(rb"/Pages (\d+) 0 R", found[int(root)])[1])]
    kids = re.search(rb"/Kids \[([^]]*)\]", pages)[1]
    return found, [int(one) for one in re.findall(rb"(\d+) 0 R", kids)]


def test_a_long_report_is_made_in_parts(editor, db, monkeypatch):
    db.add(Source(name="Lab XO", kind="xo", settings={"interval_minutes": 5}))
    db.commit()
    for n in range(12):
        add(editor, f"server-{n:02}", notes=f"about {n}")
    whole = report(db, Choice())
    monkeypatch.setattr(pdf, "PART_LINES", 10)
    front, *rest = given = parts(db, Choice())
    assert len(rest) > 3 and "Contents" in front and "Contents" not in "".join(rest)
    # Nothing is lost or told twice at a joint.
    for n in range(12):
        assert "".join(rest).count(f"about {n}<") == whole.count(f"about {n}<") == 1

    laid_out = []
    monkeypatch.setattr(
        write, "_laid_out", lambda text, real=write._laid_out: laid_out.append(text) or real(text)
    )
    data = made(write.pdf, *given)
    objects, pages = texts(data)
    assert len(pages) == len(set(pages)) == len(given)
    for number, page in enumerate(pages, 1):
        assert b"/Type /Page" in objects[page]
        last = laid_out[len(given) + number - 1]
        assert (
            f"counter-reset: page {number};" in last and f'" of " "{number and len(pages)}"' in last
        )
        for one in re.findall(rb"(\d+) 0 R", objects[page]):
            assert int(one) in objects
    # The contents lead to the page where a section begins, and say which it is.
    assert 'data-page="2">Physical devices (12)' in laid_out[len(given)]
    assert 'data-page="1">Sources<' in laid_out[len(given)]
    (place,) = re.findall(rb"\(sources\) \[(\d+) 0 R /XYZ ([\d.]+) ([\d.]+)", data)
    assert int(place[0]) == pages[0] and float(place[2]) < 800
    (place,) = re.findall(rb"\(section-1\) \[(\d+) 0 R", data)
    assert int(place) == pages[1]
    outlines = [one for one in objects.values() if b"/Title" in one and b"/Dest" in one]
    assert sum(b"(server-" in one for one in outlines) == 12
    page = objects[int(re.search(rb"/Contents (\d+) 0 R", objects[pages[-1]])[1])]
    assert zlib.decompress(page.partition(b"stream\n")[2].removesuffix(b"\nendstream"))


def test_a_name_cannot_stand_in_for_a_page_number(editor, db, monkeypatch):
    monkeypatch.setattr(pdf, "PART_LINES", 1)
    name = 'page 0; counter-reset: page 0 "?" data-page="section-1"'
    asset = add(editor, name)
    given = parts(db, Choice(what=f"asset:{asset}", status="all", rest=True, history=True))
    for text in given:
        style = text.index("</style>")
        assert max(text.index("counter-reset: page 0"), text.index('"?"')) < style
        assert name not in text
    assert made(write.pdf, *given).startswith(b"%PDF-")


def test_what_goes_wrong_while_making_it_is_told(editor, monkeypatch, caplog, lab, db):
    monkeypatch.setattr(making.sys, "executable", "/bin/false")
    assert "could not be made" in refused(editor, what="all")
    assert "excel export failed" in caplog.text
    # It was told, so it is not in the list too.
    assert not db.scalar(select(func.count()).select_from(Export))


# ---- in the background ----


@pytest.fixture
def slow(monkeypatch):
    """Nothing is ready by the time that the browser gets its answer."""
    monkeypatch.setattr(making, "wait", lambda db, export_id, seconds: db.get(Export, export_id))


@pytest.fixture
def worker(engine, settings, monkeypatch):
    """The real thing, which makes each in a process of its own."""
    url = engine.url.render_as_string(hide_password=False)
    monkeypatch.setenv("INFRALEDGER_DATABASE_URL", url)
    return making.Exports(engine, settings)


def test_a_large_one_is_made_in_the_background(editor, admin, db, lab, slow, worker):
    form = {"what": "kind:device", "status": "all", "format": "excel", "rest": "yes"}
    answer = editor.submit("/export", **form)
    assert answer.status_code == 303
    # What was filled in is still there, with the list below it.
    page = editor.get(answer.headers["location"]).text
    assert 'value="kind:device" selected' in page and 'name="rest" value="yes" checked' in page
    assert "Waiting for another export" in page and "exports.js" in page
    export_id = db.scalar(select(Export.id))
    assert editor.get(f"/export/files/{export_id}").status_code == 404

    assert worker.look() and not worker.look()
    page = editor.get("/export/files").text
    assert "Ready" in page and "<html" not in page and 'data-busy="no"' in page
    assert "exports.js" not in editor.get("/export").text
    answer = editor.get(f"/export/files/{export_id}")
    assert int(answer.headers["content-length"]) == len(answer.content)
    assert names(book(answer)["Physical devices"]) == {"server-1", "old-switch"}

    # Nobody else gets it, an admin neither.
    assert admin.get(f"/export/files/{export_id}").status_code == 404
    assert "Physical devices" not in admin.get("/export/files").text
    admin.submit(f"/export/files/{export_id}/delete")
    assert editor.get(f"/export/files/{export_id}").status_code == 200
    editor.submit(f"/export/files/{export_id}/delete")
    assert editor.get(f"/export/files/{export_id}").status_code == 404
    assert not db.scalar(select(func.count()).select_from(ExportPiece))


def test_a_file_in_pieces_is_whole(editor, db, lab, monkeypatch):
    monkeypatch.setattr(making, "_PIECE", 1000)
    assert "Physical devices" in excel(editor, what="all")
    assert db.scalar(select(func.count()).select_from(ExportPiece)) > 3


def test_a_file_is_kept_for_a_day(editor, db, lab):
    excel(editor, what="all")
    export_id = db.scalar(select(Export.id))
    for hours, there in ((23, True), (25, False)):
        since = dt.datetime.now(dt.UTC) - dt.timedelta(hours=hours)
        db.execute(update(Export).values(finished_at=since))
        db.commit()
        assert (editor.get(f"/export/files/{export_id}").status_code == 200) is there
        assert ("Everything recorded" in editor.get("/export/files").text) is there
        making.forget_old(db)
        db.commit()
        assert bool(db.scalar(select(func.count()).select_from(ExportPiece))) is there


def test_files_go_with_the_account(editor, db, lab):
    excel(editor, what="all")
    db.delete(db.scalar(select(User)))
    db.commit()
    assert not db.scalar(select(func.count()).select_from(ExportPiece))


def test_a_few_at_a_time_for_each_person(editor, admin, db, lab, slow):
    for _ in range(making.MOST_WAITING):
        assert editor.submit("/export", what="all", format="pdf").status_code == 303
    assert "still being made" in refused(editor, what="all")
    assert admin.submit("/export", what="all", format="pdf").status_code == 303


def test_what_the_worker_says_when_it_goes_wrong(editor, db, lab, slow, worker, monkeypatch):
    def outcome() -> str:
        db.expire_all()
        return db.scalar(select(Export.error).order_by(Export.id.desc()))

    editor.submit("/export", what="changes", who="nobody", format="excel")
    worker.look()
    assert outcome() == "There are no changes like that."
    assert "Not made" in editor.get("/export/files").text
    # It ended without a word, as it does when the server has no memory left.
    monkeypatch.setattr(making.sys, "executable", "/bin/false")
    editor.submit("/export", what="all", format="excel")
    worker.look()
    assert "could not be made" in outcome()
    # The worker itself was stopped.
    editor.submit("/export", what="all", format="excel")
    making.claim(db)
    making.abandon_running(db)
    db.commit()
    assert "was stopped" in outcome()


def test_one_that_is_removed_or_hangs_is_stopped(editor, db, lab, slow, worker, monkeypatch):
    began = []

    def hang(command, **more):
        began.append(real(["/bin/sleep", "60"], **more))
        db.execute(update(Export).values(state="running"))
        if len(began) == 1:
            db.delete(db.scalar(select(Export)))
        db.commit()
        return began[-1]

    real = making.subprocess.Popen
    monkeypatch.setattr(making.subprocess, "Popen", hang)
    editor.submit("/export", what="all", format="excel")
    worker.look()
    monkeypatch.setattr(making, "_LONGEST", 0)
    editor.submit("/export", what="all", format="excel")
    worker.look()
    assert [process.returncode for process in began] == [-9, -9]
    assert "it was stopped" in db.scalar(select(Export.error))


def test_waiting_ends(db, editor, monkeypatch):
    monkeypatch.undo()
    export = Export(
        user_id=db.scalar(select(User.id)),
        made_by="x",
        form="pdf",
        paper="A4",
        choice={},
        title="x",
    )
    db.add(export)
    db.commit()
    assert making.wait(db, export.id, 0.3).state == "queued"
    assert making.wait(db, export.id + 1, 5) is None
    assert page_of.WAIT_SECONDS < 60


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
