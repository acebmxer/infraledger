"""Power, snapshots, templates and backup jobs in the history."""

from __future__ import annotations

import re

import pytest
from sqlalchemy import select, text

from app import assets as ledger
from app import sources, sync
from app.dependencies import change_words
from app.exports.collect import Choice
from app.models import Change, Source, SourceRecord, SyncRun
from tests.test_export import excel, report
from tests.test_sync import asset, go, history  # noqa: F401


def told(db) -> list[str]:
    """The history of the sources themselves, as people read it."""
    rows = db.scalars(select(Change).where(Change.source_id.is_not(None)).order_by(Change.id))
    return [change_words(row) for row in rows]


def words(db, name: str) -> list[str]:
    rows = select(Change).where(Change.asset_id == asset(db, name).id).order_by(Change.id)
    return [change_words(row) for row in db.scalars(rows)]


def beside(db, kind: str) -> list[str]:
    rows = db.scalars(select(SourceRecord).where(SourceRecord.asset_id.is_(None)))
    return sorted(row.raw["name"] for row in rows if row.raw["kind"] == kind)


def snapshot(xo, name: str, **more) -> dict:
    vm = xo.one("vms", "mail")["id"]
    row = {"id": f"snap-{name}", "$snapshot_of": vm, "snapshot_time": 1766350800}
    row |= {"name_label": name, "name_description": "", "other": {}} | more
    xo.data["vm-snapshots"].append(row)
    return row


def template(xo, name: str, **more) -> dict:
    row = xo.one("vm-templates", "debian-13-base") | {"id": f"tpl-{name}", "name_label": name}
    xo.data["vm-templates"].append(row | more)
    return row


# ---- a virtual machine or host ----


def test_switched_off_and_on(go, db, xo):  # noqa: F811
    go()
    for kind, name in (("vms", "mail"), ("hosts", "host-1")):
        for state in ("Halted", "Halted", "Running", "Suspended", "Unknown", "Running"):
            xo.one(kind, name)["power_state"] = state
            go()
        states = ["Switched off", "Switched on", "Power: Running → Suspended"]
        assert words(db, name)[1:4] == states
    # What cannot be told is no change.
    assert words(db, "host-1")[4:] == ["Power: Suspended → Running"]


def test_two_sources_tell_of_one_switch_once(db, go, source):  # noqa: F811
    go()
    mail, actor = asset(db, "mail"), ledger.Actor("Other")
    for old, new in (("Running", "Halted"), ("Running", "Halted"), ("Halted", "Running")):
        ledger.sync_happened(db, mail, actor, "changed", "Power", old, new)
        db.flush()
    assert words(db, "mail")[1:] == ["Switched off", "Switched on"]


def test_snapshots(go, db, xo):  # noqa: F811
    go()
    # The first reading writes nothing of what was there already.
    assert words(db, "mail") == ["Added as mail"]
    snapshot(xo, "before-move", name_description="Just in case")
    marks = {"xo:backup:job": "a job", "xo:backup:datetime": "20251221T21:00:00Z"}
    snapshot(xo, "[XO Backup nightly] mail 2", other=marks)
    go()
    assert words(db, "mail")[1:] == [
        "Snapshot before-move added (2025-12-21 21:00 UTC, Just in case)"
    ]
    xo.one("vm-snapshots", "before-move")["name_label"] = "before-the-move"
    xo.remove("vm-snapshots", "[XO Backup nightly] mail 2")
    go()
    assert words(db, "mail")[2:] == ["Snapshot before-move: name: before-move → before-the-move"]
    # Losing the right to see them removes none.
    xo.faults["vm-snapshots"] = 403
    go(), go()
    assert len(words(db, "mail")) == 3
    xo.faults.clear()
    xo.remove("vm-snapshots", "before-the-move")
    go()
    assert re.fullmatch(r"Snapshot before-the-move removed on [\d-]+", words(db, "mail")[-1])


def test_the_first_snapshots_after_an_update_are_no_news(go, db, xo):  # noqa: F811
    held = {name: xo.data.pop(name) for name in ("vm-snapshots", "vm-templates")}
    go()
    xo.data |= held
    go()
    assert words(db, "mail") == ["Added as mail"] and told(db) == []
    assert len(beside(db, "template")) == 2


# ---- templates and backup jobs ----


def test_the_first_reading_writes_nothing(go, db, source):  # noqa: F811
    run = go()
    assert told(db) == [] and run.counts["changed"] == 0
    assert (beside(db, "template"), beside(db, "backup_job")) == (
        ["Debian Bookworm 12", "debian-13-base"],
        ["nightly"],
    )
    # What an older version wrote down of a job says less.
    db.execute(text("UPDATE source_records SET raw = raw - 'noted' - 'noted_by'"))
    db.execute(text("UPDATE sources SET status = status - 'listed'"))
    db.commit()
    go()
    assert told(db) == []


def test_a_template_that_is_added_changed_and_deleted(go, db, xo):  # noqa: F811
    go()
    template(xo, "ubuntu-base", name_description="")
    assert go().counts["changed"] == 1
    row = xo.one("vm-templates", "ubuntu-base")
    row |= {"name_label": "ubuntu-26-base", "name_description": "Fresh"}
    go()
    assert told(db) == [
        "Template ubuntu-base added (pool-1)",
        "Template ubuntu-base: name: ubuntu-base → ubuntu-26-base",
        "Template ubuntu-base: description: empty → Fresh",
    ]
    xo.remove("vm-templates", "ubuntu-26-base")
    go()
    # Only one reading lacks it, so another one follows soon.
    assert len(told(db)) == 3 and "ubuntu-26-base" in beside(db, "template")
    source = db.scalar(select(Source))
    run = db.scalar(select(SyncRun).order_by(SyncRun.id.desc()).limit(1))
    now = run.finished_at + sync.SECOND_LOOK
    assert sync._why_due(db, source, now) == "check"
    go()
    assert told(db)[3:] == ["Template ubuntu-26-base deleted"]
    assert sync._why_due(db, source, now) is None
    assert "ubuntu-26-base" not in beside(db, "template")


def test_a_template_that_it_says_was_deleted(go, db, xo, source):  # noqa: F811
    go()
    row = xo.remove("vm-templates", "debian-13-base")
    sync.note_deleted(db, source.id, f"template:{row['id']}")
    db.commit()
    go()
    assert told(db) == ["Template debian-13-base deleted"]


def test_a_virtual_machine_that_is_made_a_template(go, db, xo):  # noqa: F811
    go()
    row = xo.remove("vms", "build")
    template(xo, "build", id=row["id"])
    go()
    assert told(db) == ["Template build added (With our own keys, pool-1)"]
    record = db.scalar(select(SourceRecord).where(SourceRecord.external_id == row["id"]))
    assert record.missing_since and record.asset_id == asset(db, "build").id


def test_the_templates_of_another_pool(go, db, xo, days_pass):  # noqa: F811
    """They were there before the pool was connected, and stay when it is not."""
    go()
    xo.data["pools"].append({"id": "pool-b", "name_label": "pool-b"})
    template(xo, "theirs", **{"$pool": "pool-b"})
    go()
    assert told(db) == [] and "theirs" in beside(db, "template")
    pool = xo.remove("pools", "pool-b")
    theirs = xo.remove("vm-templates", "theirs")
    go(), go(), go()
    assert told(db) == [] and "theirs" in beside(db, "template")
    days_pass(16)
    go()
    assert told(db) == [] and "theirs" not in beside(db, "template")
    xo.data["pools"].append(pool)
    xo.data["vm-templates"].append(theirs)
    go()
    assert told(db) == [] and "theirs" in beside(db, "template")


def test_many_that_are_gone_at_once_are_waited_for(go, db, xo, days_pass):  # noqa: F811
    for number in range(12):
        template(xo, f"base-{number:02}")
    go()
    kept = xo.data["vm-templates"]
    xo.data["vm-templates"] = []
    go(), go(), go()
    assert told(db) == [] and len(beside(db, "template")) == 14
    xo.data["vm-templates"] = kept
    go()
    row = db.scalar(select(SourceRecord).where(SourceRecord.external_id == "template:tpl-base-00"))
    assert row.missing_since is None
    xo.data["vm-templates"] = []
    go(), go()
    days_pass(16)
    go()
    assert len(told(db)) == 14 and beside(db, "template") == []


def test_a_list_that_may_not_be_read_any_more_deletes_nothing(go, db, xo):  # noqa: F811
    go()
    xo.faults |= {"vm-templates": 403, "backup-jobs": 403}
    go(), go()
    assert beside(db, "backup_job") == ["nightly"] and len(beside(db, "template")) == 2
    xo.faults = {"schedules": 403}
    go()
    (job,) = db.scalars(select(SourceRecord).where(SourceRecord.external_id.like("%073")))
    assert dict(job.raw["facts"])["Schedule"] == "0 13,22 * * * (Etc/UTC)"
    xo.faults.clear()
    go()
    assert told(db) == []


def test_a_backup_job(go, db, xo):  # noqa: F811
    job, plan = xo.data["backup-jobs"][0], xo.data["schedules"][0]
    ids = [xo.one("vms", name)["id"] for name in ("mail", "files")]
    job["vms"] = {"id": {"__or": ids}}
    go()
    # The order, and what a virtual machine is called, are no change of the job.
    job["vms"] = {"id": {"__or": ids[::-1]}}
    xo.one("vms", "mail")["name_label"] = "post"
    go()
    assert told(db) == []
    job["vms"] = {"id": {"__or": [*ids, xo.one("vms", "desk")["id"]]}}
    job["settings"][""]["reportRecipients"] = ["someone@example.com"]
    plan["enabled"] = False
    go()
    assert told(db) == [
        "Backup job nightly: virtual machines: files, post → desk, files, post",
        "Backup job nightly: schedule: 0 13,22 * * * (Etc/UTC) → 0 13,22 * * * (Etc/UTC, off)",
        "Backup job nightly: other settings changed",
    ]
    xo.data["backup-jobs"].append(job | {"id": "job-2", "name": "weekly", "vms": "vm:a"})
    go()
    assert told(db)[3:] == ["Backup job weekly added (delta, All that match vm:a)"]
    xo.data["backup-jobs"].clear()
    go(), go()
    assert sorted(told(db)[4:]) == ["Backup job nightly deleted", "Backup job weekly deleted"]


# ---- where it is shown ----


@pytest.fixture
def changed(go, db, xo, source):  # noqa: F811
    go()
    template(xo, "ubuntu-base")
    snapshot(xo, "before-move")
    xo.one("vms", "mail")["power_state"] = "Halted"
    go()
    return source


def test_the_pages(editor, viewer, db, changed, xo, go):  # noqa: F811
    page = editor.get(f"/sources/{changed.id}").text
    assert "Templates (2)" in page and "1 that come with the system" in page
    assert "With our own keys" in page and "Not listed since" not in page
    vm = editor.get(f"/assets/{asset(db, 'mail').id}").text
    assert "Snapshots (3)" in vm and "before-move" in vm and "Switched off" in vm
    for who in (editor, viewer):
        for path in ("/", "/changes", "/changes?asset=lab+xo", "/changes?kind=source"):
            shown = who.get(path).text
            assert f'<a href="/sources/{changed.id}">Lab XO</a>' in shown, path
            assert "Template ubuntu-base added" in shown
        assert '<option value="Lab XO">' in who.get("/changes").text
    only = editor.get("/changes?asset=mail").text
    assert "Switched off" in only and "Template" not in re.sub(
        "<select.*?</select>", "", only, flags=16
    )
    assert "Switched off" not in editor.get("/changes?kind=details").text
    xo.remove("vm-templates", "ubuntu-base")
    go()
    assert "Not listed since" in editor.get(f"/sources/{changed.id}").text


def test_the_exports(editor, db, changed):
    sheets = excel(editor, what=f"source:{changed.id}", history="yes")
    assert {row["Name"]: row["Comes with the system"] for row in sheets["Templates"]} == {
        "debian-13-base": None,
        "ubuntu-base": None,
        "Debian Bookworm 12": "Yes",
    }
    assert {row["Of"] for row in sheets["Snapshots"]} == {"mail"}
    (line,) = [row for row in sheets["Changes"] if row["Kind"] == "Source"]
    assert (line["Asset or source"], line["What happened"]) == ("Lab XO", "Added")
    assert line["About"] == "Template ubuntu-base"
    for what in ({"what": "all", "history": "yes"}, {"what": "changes", "kind": "source"}):
        rows = excel(editor, **what)["Changes"]
        assert [row for row in rows if row["Kind"] == "Source"], what
    # Of one kind of asset, a source is no part.
    rows = excel(editor, what="kind:vm", history="yes")["Changes"]
    assert not [row for row in rows if row["Kind"] == "Source"]
    page = report(db, Choice(what=f"source:{changed.id}", history=True))
    assert "ubuntu-base" in page and "Debian Bookworm 12" not in page
    assert "1 template that comes with the system" in page


def test_a_source_that_is_removed_keeps_its_history(editor, db, changed):
    sources.remove(db, changed, ledger.Actor("jan"))
    db.commit()
    page = editor.get("/changes?kind=source").text
    assert "Template ubuntu-base added" in page and '<span class="badge">Removed</span>' in page


def test_the_database_wants_one_of_both(db, changed):
    (one,) = db.scalars(select(Change).where(Change.source_id.is_not(None)))
    assert one.asset_id is None
    query = "INSERT INTO changes (action, actor, actor_kind) VALUES ('added', 'jan', 'user')"
    with pytest.raises(Exception, match="ck_changes_about"):
        db.execute(text(query))
    db.rollback()
