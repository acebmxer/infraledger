"""The pages for sources: setting one up, trusting it, syncing and confirming."""

from __future__ import annotations

import re

import pytest
from sqlalchemy import select

from app import sync
from app.models import Asset, AuditEvent, Credential, Source, SourceRecord, SyncRun
from app.sources import KINDS
from tests.fake_web import in_the_past
from tests.fake_xo import TOKEN, FakeXo


@pytest.fixture
def login(admin, db) -> str:
    admin.submit("/logins/new", kind="token", name="xo token", token=TOKEN)
    return str(db.scalar(select(Credential.id)))


@pytest.fixture
def synced(engine, settings, db, source):
    """Syncs the source once, and again each time it is called."""

    def run() -> None:
        sync.request(db, source.id, "schedule")
        db.commit()
        for run_id in sync.claim(db):
            sync.run(engine, settings, run_id)
        db.expire_all()

    run()
    return run


def form(url: str, login: str, **changes: str) -> dict[str, str]:
    given = {"kind": "xo", "name": "XO", "url": url, "credential_id": login}
    return given | {"interval_minutes": "60", "retire_devices_after_days": ""} | changes


def test_from_adding_to_the_first_sync(admin, db, engine, settings, login, tmp_path):
    fake = FakeXo(tmp_path / "xo")
    try:
        answer = admin.submit("/sources/new", **form(fake.url + "/", login))
        assert answer.headers["location"] == "/sources/1/test"
        # Its certificate is its own, so an admin has to look at it first.
        page = admin.get("/sources/1/test").text
        assert "Unknown certificate" in page and fake.asked == []
        shown = re.search(r'name="fingerprint" value="([0-9A-F:]{95})"', page)[1]
        assert admin.submit("/sources/1/trust", fingerprint="AA").status_code == 400
        assert admin.submit("/sources/1/trust", fingerprint=shown).status_code == 303
        page = admin.get("/sources/1/test").text
        assert "Everything can be read." in page and "The token works until" in page
        # Once trusted, another one is a warning.
        fake.new_certificate(tmp_path / "other")
        assert "The certificate has changed" in admin.get("/sources/1/test").text
        fake.new_certificate(tmp_path / "xo")

        assert admin.submit("/sources/1/sync").status_code == 303
        page = admin.get("/sources/1").text
        assert "Waiting to start" in page and 'http-equiv="refresh"' in page
        (run_id,) = sync.claim(db)
        sync.run(engine, settings, run_id)
        page = admin.get("/sources/1").text
        assert "Asked for by admin" in page and "nightly" in page and "refresh" not in page
        assert "mail" in admin.get("/assets?kind=vm").text
        assert TOKEN not in page
    finally:
        fake.close()
    events = db.scalars(select(AuditEvent.event).order_by(AuditEvent.id)).all()
    assert "source added" in events and "source certificate trusted" in events


def test_trusting_a_certificate_that_has_ended_helps(admin, login, tmp_path, monkeypatch):
    in_the_past(monkeypatch)
    fake = FakeXo(tmp_path / "xo")
    try:
        admin.submit("/sources/new", **form(fake.url, login))
        page = admin.get("/sources/1/test").text
        assert "Unknown certificate" in page and fake.asked == []
        shown = re.search(r'name="fingerprint" value="([0-9A-F:]{95})"', page)[1]
        assert admin.submit("/sources/1/trust", fingerprint=shown).status_code == 303
        assert "Everything can be read." in admin.get("/sources/1/test").text
    finally:
        fake.close()


@pytest.mark.parametrize(
    "changes",
    [
        {"name": " "},
        {"name": "x" * 101},
        {"url": ""},
        {"url": "ftp://xo.example.com"},
        {"url": "https://user:pw@xo.example.com"},
        {"url": "https://xo.example.com/v6?x=1"},
        {"url": "https://xo.example.com:port"},
        {"url": "https://xo example.com"},
        {"url": "https://[::1"},
        {"credential_id": ""},
        {"credential_id": "00000000-0000-0000-0000-000000000000"},
        {"interval_minutes": "1"},
        {"retire_devices_after_days": "0"},
        {"retire_devices_after_days": "soon"},
    ],
)
def test_wrong_settings_are_refused_and_kept_in_the_form(admin, db, login, changes):
    given = form("https://xo.example.com", login, name="typed name") | changes
    answer = admin.submit("/sources/new", **given)
    assert answer.status_code == 400 and 'role="alert"' in answer.text
    assert db.scalar(select(Source)) is None


@pytest.mark.parametrize("kind", list(KINDS))
def test_only_what_can_wait_has_a_number_of_days(admin, kind):
    """Containers, all that these programs tell of, do not: they are gone at once."""
    page = admin.get(f"/sources/new?kind={kind}").text
    found = re.search(r'name="retire_devices_after_days"[^>]* value="(\d+)"', page)
    assert (found and found[1]) == ("15" if KINDS[kind].retires else None)
    assert KINDS[kind].retires == (
        kind not in ("discovery", "portainer", "komodo", "dockhand", "arcane")
    )
    assert ("forget_people_after_days" in page) == (kind == "ad")


def test_an_empty_number_of_days_counts_as_fifteen(admin, db, login):
    admin.submit("/sources/new", **form("xo.example.com", login))
    source = db.scalar(select(Source))
    assert source.settings["retire_devices_after_days"] == 15
    given = form("https://xo.example.com", login, retire_devices_after_days="40")
    admin.submit("/sources/1/edit", **given)
    db.refresh(source)
    assert source.settings["retire_devices_after_days"] == 40
    assert 'value="40"' in admin.get("/sources/1/edit").text
    admin.submit("/sources/1/edit", **given | {"retire_devices_after_days": ""})
    db.refresh(source)
    assert source.settings["retire_devices_after_days"] == 15


def test_a_login_of_another_kind_is_refused(admin, db):
    admin.submit("/logins/new", kind="password", name="p", username="u", password="p")
    wrong = str(db.scalar(select(Credential.id)))
    assert admin.submit("/sources/new", **form("xo.example.com", wrong)).status_code == 400


def test_editing(admin, db, login):
    admin.submit("/sources/new", **form("xo.example.com:8443", login))
    source = db.scalar(select(Source))
    assert source.settings["url"] == "https://xo.example.com:8443"
    source.settings = source.settings | {"certificate": "PEM"}
    db.commit()
    same = form("https://xo.example.com:8443", login, name="New", interval_minutes="240")
    assert admin.submit("/sources/1/edit", **same).status_code == 303
    db.refresh(source)
    assert (source.name, source.settings["certificate"]) == ("New", "PEM")
    # Trust does not move along to another server.
    admin.submit("/sources/1/edit", **form("https://other.example.com", login))
    db.refresh(source)
    assert "certificate" not in source.settings
    second = form("https://third.example.com", login, name="xo")
    assert admin.submit("/sources/new", **second).status_code == 400  # the name is taken


def test_what_is_wrong_with_a_connection_is_shown(admin, xo, source):
    xo.faults["srs"] = 403
    page = admin.get(f"/sources/{source.id}/test").text
    assert "not everything can be read" in page and "this account may not read it" in page
    xo.token = "revoked"
    page = admin.get(f"/sources/{source.id}/test").text
    assert "does not accept the token" in page and TOKEN not in page


def test_problems_show_on_the_front_page(viewer, synced, xo, db, source):
    assert "Lab XO" not in viewer.get("/").text.split("Latest changes")[0]
    xo.token = "revoked"
    synced()
    front = viewer.get("/").text
    assert "The last sync failed." in front and "does not accept the token" in front
    assert "The last sync failed." in viewer.get("/sources").text
    source.enabled = False
    db.commit()
    assert "The last sync failed." not in viewer.get("/").text


def test_a_token_about_to_expire_is_announced(viewer, synced, xo):
    assert "Its token" not in viewer.get("/").text
    xo.expires = xo.expires.replace(year=2020)
    synced()
    assert "Its token expired on 2020-" in viewer.get("/").text


def test_confirming_what_is_gone(editor, synced, xo, db, source):
    xo.remove("hosts", "host-1")
    synced(), synced()
    url = f"/sources/{source.id}"
    page = editor.get(url).text
    assert "No longer listed" in page and "unless it comes back" in page
    assert "What does not come back is retired on " in editor.get("/").text
    row = db.scalar(select(SourceRecord).where(SourceRecord.missing_since.is_not(None)))
    assert "Missing there since" in editor.get(f"/assets/{row.asset_id}").text
    assert editor.submit(f"{url}/confirm").status_code == 400
    # Something that is not missing is left alone, whatever the form says.
    other = db.scalar(select(SourceRecord.id).where(SourceRecord.missing_since.is_(None)))
    answer = editor.submit(f"{url}/confirm", **{f"row_{row.id}": "yes", f"row_{other}": "yes"})
    assert answer.status_code == 303
    db.expire_all()
    retired = db.scalars(select(Asset).where(Asset.status == "retired")).all()
    assert [asset.name for asset in retired] == ["host-1"]
    page = editor.get(f"/assets/{row.asset_id}").text
    assert "No longer there." in page and "No longer listed" not in editor.get(url).text


def test_an_asset_shows_where_its_values_come_from(editor, synced, db):
    mail = db.scalar(select(Asset).where(Asset.name == "mail"))
    url = f"/assets/{mail.id}"
    page = editor.get(url).text
    assert "Reported by" in page and "Snapshots" in page and "(typed here)" not in page
    shown = mail.shown | {"revision": str(mail.revision), "memory": "16 GiB"}
    assert editor.submit(f"{url}/edit", **shown).status_code == 303
    page = editor.get(url).text
    assert "(typed here)" in page and "Lab XO says 8 GiB" in page
    assert editor.submit(f"{url}/fields/memory/drop").status_code == 303
    assert "Lab XO says" not in editor.get(url).text
    assert editor.submit(f"{url}/fields/nothing/drop").status_code == 400


def test_a_synced_parts_page_offers_only_the_date(editor, synced, db):
    mail = db.scalar(select(Asset).where(Asset.name == "mail"))
    page = editor.get(f"/assets/{mail.id}/parts/{mail.components[0].id}").text
    assert "only its dates can be corrected" in page and "Mark as removed" not in page
    assert page.count(" disabled>") == 4


def test_a_viewer_sees_sources_without_buttons(viewer, synced, source):
    page = viewer.get(f"/sources/{source.id}").text
    assert "Lab XO" in page
    for words in ("Sync now", "Test connection", "/edit", "Turn off", "/remove", "/logins"):
        assert words not in page
    assert "/sources/new" not in viewer.get("/sources").text


def test_turning_off_and_removing(admin, db, login, engine, settings, xo):
    admin.submit("/sources/new", **form(xo.url, login))
    admin.submit("/sources/1/enabled", enabled="no")
    assert "Turned off" in admin.get("/sources").text
    assert admin.submit("/sources/1/sync").status_code == 400
    admin.submit("/sources/1/enabled", enabled="yes")
    admin.submit("/sources/1/sync")
    # Nothing recorded yet, so it can go, and the login after it.
    assert admin.submit(f"/logins/{login}/delete").status_code == 400
    assert "it is deleted completely" in admin.get("/sources/1/remove").text
    assert admin.submit("/sources/1/remove").status_code == 303
    assert db.scalar(select(SyncRun)) is None and db.scalar(select(Source)) is None
    admin.submit("/sources/new", **form(xo.url, login))
    source_id = db.scalar(select(Source.id))
    sync.request(db, source_id, "schedule")
    db.commit()
    (run_id,) = sync.claim(db)
    answer = admin.submit(f"/sources/{source_id}/remove")  # it is running
    assert answer.status_code == 400 and "running" in answer.text
    sync.run(engine, settings, run_id)
    assert admin.submit(f"/sources/{source_id}/remove").status_code == 303
    db.expire_all()
    # Now it recorded something, so it is only taken off the list.
    assert db.get(Source, source_id).removed_at


def test_text_from_a_source_is_escaped(admin, engine, settings, xo, db, source):
    evil = "<script>alert(1)</script>"
    for rows, key in (("vms", "name_label"), ("backup-jobs", "name"), ("pools", "name_label")):
        xo.data[rows][0][key] = evil
    xo.data["servers"][1]["label"] = evil
    xo.data["vms"][0]["name_description"] = evil
    sync.request(db, source.id, "schedule")
    db.commit()
    for run_id in sync.claim(db):
        sync.run(engine, settings, run_id)
    asset_id = db.scalar(select(Asset.id).where(Asset.name == evil))
    for url in ("/", "/sources", f"/sources/{source.id}", f"/assets/{asset_id}", "/changes"):
        answer = admin.get(url)
        assert answer.status_code == 200 and "<script" not in answer.text, url


def test_only_a_page_of_infraledger_starts_a_test(admin, source, xo):
    before = len(xo.asked)
    here = "http://testserver"
    for site, came_from in (
        ("cross-site", ""),
        ("same-site", ""),
        ("none", ""),
        ("", f"{here}/sources/1"),  # over plain HTTP a browser does not tell
        ("cross-site", f"{here}/sources/1"),
        ("same-origin", ""),
        # A link from elsewhere that went by way of signing in.
        ("same-origin", f"{here}/login?next=/sources/1/test"),
        ("same-origin", f"{here}/login/second?next=/sources/1/test"),
    ):
        headers = {"Sec-Fetch-Site": site, "Referer": came_from}
        page = admin.get("/sources/1/test", headers=headers)
        assert page.status_code == 200 and "Everything can be read." not in page.text
        assert 'method="post" action="/sources/1/test"' in page.text
    assert len(xo.asked) == before
    for came_from in ("/sources/1", "/sources/1/test", "/sources/1/edit", "/sources/new?kind=xo"):
        page = admin.get("/sources/1/test", headers={"Referer": here + came_from})
        assert "Everything can be read." in page.text
    assert "Everything can be read." in admin.submit("/sources/1/test").text
    assert admin.post("/sources/1/test", data={"csrf": "x"}).status_code == 403
