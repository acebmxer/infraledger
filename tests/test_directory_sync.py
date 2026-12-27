"""Active Directory in the ledger: what is recorded, who may see it, how an account and
its machine become one, and how people are forgotten."""

from __future__ import annotations

import datetime as dt
import re

import pytest
from alembic.script import ScriptDirectory
from sqlalchemy import select, text, update
from sqlalchemy.exc import DBAPIError

from app import assets as ledger
from app import credentials, matching, sources, sync
from app.assets import Actor, AssetError
from app.collectors import ad, ad_policy
from app.db import alembic_config
from app.models import Asset, AssetPair, Change, Component, Join, SourceRecord, SyncRun
from app.security import utcnow
from tests.fake_ad import DN, FakeDirectory, example, registry

PERSON = Actor("someone")
TODAY = dt.date(2026, 12, 1)
STAFF = f"OU=Staff,{DN}"


@pytest.fixture
def domain(monkeypatch) -> FakeDirectory:
    one = example()
    monkeypatch.setattr(ad, "connect", lambda settings, login: one)
    return one


@pytest.fixture
def directory(db, settings, domain):
    """A source for the pretend domain."""
    login = credentials.create(
        db,
        "password",
        "reader",
        {"username": "reader@ad.example.test", "password": "not-real"},
        secret_key=settings.secret_key,
        by="admin",
    )
    form = {
        "name": "Domain",
        "address": "dc1.ad.example.test",
        "secure": "signed",
        "credential_id": str(login.id),
        "interval_minutes": "60",
    }
    found = sources.create(db, "ad", form)
    db.commit()
    return found


@pytest.fixture
def go(engine, settings, db, directory):
    def run(source=None) -> SyncRun:
        sync.request(db, (source or directory).id, "request", "someone")
        db.commit()
        (run_id,) = sync.claim(db)
        sync.run(engine, settings, run_id)
        db.expire_all()
        run = db.get(SyncRun, run_id)
        assert run.state != "failed", run.error
        return run

    return run


def asset(db, name: str, kind: str = "") -> Asset:
    query = select(Asset).where(Asset.name == name, Asset.status != "joined")
    return db.scalars(query.where(Asset.kind == kind) if kind else query).one()


def history(db, one: Asset) -> list[tuple[str, str, str, str]]:
    rows = db.scalars(select(Change).where(Change.asset_id == one.id).order_by(Change.id))
    return [(row.action, row.subject, row.old_value, row.new_value) for row in rows]


def links(db, one: Asset) -> set[tuple[str, str]]:
    return {(words, other.name) for _, words, other in ledger.links_of(db, one)}


def machine(db, name: str, kind: str = "device", **given: str) -> Asset:
    made = ledger.create(db, kind, {"name": name} | given, PERSON, installed_on="", today=TODAY)
    db.commit()
    return made


# ---- syncing ----


def test_the_domain_is_recorded_once(go, db):
    first = go()
    assert first.state == "ok" and first.counts["added"] == first.counts["listed"]
    assert ("Has member", "Alice") in links(db, asset(db, "Engineers"))
    assert ("Has policy", "Desktop") in links(db, asset(db, "Staff"))
    assert go().counts | {"listed": 0} == dict.fromkeys(first.counts, 0)


def test_what_changes_there_is_recorded(go, db, domain):
    go()
    alice, engineers = f"CN=Alice,{STAFF}", f"CN=Engineers,{STAFF}"
    domain.set(alice, userAccountControl=0x202, title="Manager", lastLogonTimestamp=1)
    domain.leave(engineers, f"CN=Bob,{STAFF}")
    guid = next(key for key, files in domain.shared.items() if files)
    domain.shared[guid] = {"machine/registry.pol": registry(("Soft\\Example", "Lock", 0))}
    domain.set(DN, minPwdLength=12)
    assert go().counts["changed"] == 5
    assert history(db, asset(db, "Alice"))[1:] == [
        ("changed", "Job title", "Engineer", "Manager"),
        ("changed", "Account", "Enabled", "Disabled"),
    ]
    assert history(db, asset(db, "Engineers"))[1:] == [("link removed", "Has member", "Bob", "")]
    assert history(db, asset(db, "Desktop"))[1:] == [
        ("changed", "Setting Soft\\Example\\Lock: value", "1", "0")
    ]
    assert history(db, asset(db, "ad.example.test", "ad_domain"))[1:] == [
        ("changed", "Setting Minimum length: value", "7", "12")
    ]


def test_a_change_to_a_drive_mapping_is_in_the_history(go, db, domain):
    guid = next(key for key, files in domain.shared.items() if files)

    def mapped(path):
        text = f"""<Drives><Drive name="H:"><Properties action="U" path="{path}" label=""
        persistent="1" useLetter="1" letter="H"/></Drive></Drives>"""
        domain.shared[guid] = {"user/preferences/drives/drives.xml": text.encode()}

    mapped("//files01/old")
    go()
    mapped("//files01/new")
    go()
    before, after = (f"Update; path: //files01/{one}; reconnect: yes" for one in ("old", "new"))
    assert history(db, asset(db, "Desktop"))[1:] == [
        ("changed", "Setting Drive H: value", before, after)
    ]


def test_a_policy_link_is_told_once_at_each_end(go, db, domain):
    go()
    domain.link(STAFF)
    go()
    assert history(db, asset(db, "Desktop"))[1:] == [("link removed", "Linked to", "Staff", "")]
    ((_, subject, before, _),) = history(db, asset(db, "Staff"))[1:]
    assert subject == "Linked group policies"
    policy = next(
        dn for dn, one in domain.entries.items() if one.get("displayname") == [b"Desktop"]
    )
    domain.link(STAFF, (policy, 2))
    go()
    assert history(db, asset(db, "Desktop"))[2:] == [("link added", "Linked to", "", "Staff")]
    ((_, subject, _, after),) = history(db, asset(db, "Staff"))[2:]
    assert subject == "Linked group policies" and after == before.split("\n")[0]


def test_a_deleted_account_is_retired_and_comes_back(go, db, domain, days_pass):
    go()
    bob = f"CN=Bob,{STAFF}"
    entry = domain.entries.pop(bob)
    go(), go(), days_pass(14)
    assert go().counts["retired"] == 0 and asset(db, "Bob").status == "active"
    days_pass(1)
    assert go().counts["retired"] == 1
    assert asset(db, "Bob").status == "retired" and asset(db, "Bob").periods[-1].removed_on
    domain.entries[bob] = entry
    assert go().counts["restored"] == 1 and asset(db, "Bob").status == "active"


def test_many_missing_at_once_wait_for_a_person(go, db, domain, days_pass):
    for number in range(20):
        domain.person(f"P{number}")
    go()
    for number in range(20):
        domain.drop(f"CN=P{number},{STAFF}")
    go(), days_pass()
    assert go().counts["held"] == 20 and asset(db, "P3").status == "active"


def test_an_address_of_another_domain_says_so(go, db, domain, directory):
    go()
    bob = asset(db, "Bob")
    db.execute(
        text('UPDATE source_records SET raw = raw || \'{"scope": "old.test"}\' WHERE asset_id=:i'),
        {"i": bob.id},
    )
    db.commit()
    domain.drop(f"CN=Bob,{STAFF}")
    go(), go()
    (row,) = sources.outlook(db, directory, dt.UTC)
    assert row.words.startswith("Another domain is read now") and not row.when


# ---- a computer account and its machine ----


@pytest.fixture
def joined(go, db, settings):
    """The machine files01, with its account joined to it."""
    made = machine(db, "files01", "vm")
    go()
    ledger.join(db, made, asset(db, "FILES01"), PERSON, reason="", today=TODAY)
    db.commit()
    db.expire_all()
    return made


@pytest.mark.parametrize(
    ("given", "why"),
    [
        ({"name": "files01.ad.example.test"}, "Same name"),
        ({"name": "File server", "ip_address": "192.0.2.20"}, "Same IP address"),
    ],
)
def test_an_account_and_its_machine_are_suggested_and_never_joined_by_themselves(
    go, db, given, why
):
    made = machine(db, **given)
    go()
    (pair,) = db.scalars(select(AssetPair))
    assert {pair.first_id, pair.second_id} == {made.id, asset(db, "FILES01").id}
    assert pair.reason == why and pair.state == "open"


def test_a_rejected_pair_is_not_suggested_again(go, db, settings):
    made = machine(db, "files01")
    go()
    ledger.reject(db, made, asset(db, "FILES01"), PERSON)
    matching.run(db, settings)
    assert matching.open_pairs(db) == []


def test_the_machine_stays_and_gets_what_the_directory_says(joined, go, db):
    account = db.scalar(select(Asset).where(Asset.name == "FILES01", Asset.kind == "ad_computer"))
    assert account.status == "joined" and joined.status == "active" and joined.kind == "vm"
    assert joined.name == "files01" and joined.shown["os"].startswith("Windows Server 2022")
    assert "login" not in joined.shown
    # The account is older than the machine, and says nothing about its age.
    assert joined.periods[0].installed_on == TODAY
    assert {("Member of", "Domain Computers"), ("Part of", "Servers")} <= links(db, joined)
    before = len(history(db, joined))
    assert go().counts["changed"] == 0 and len(history(db, joined)) == before
    found = db.scalars(select(Asset).where(ledger.of_kind("ad_computer"))).all()
    assert joined in found


def test_undoing_it_gives_both_back(joined, go, db):
    ledger.separate(db, db.scalar(select(Join)), PERSON)
    db.commit()
    db.expire_all()
    account = asset(db, "FILES01")
    assert account.kind == "ad_computer" and account.shown["login"] == "FILES01$"
    assert "os" not in joined.shown
    assert go().counts["changed"] == 0
    assert matching.open_pairs(db) == []


def test_a_machine_outlives_its_account_and_takes_the_next_one(
    joined, go, db, domain, directory, days_pass, settings
):
    old = f"CN=FILES01,OU=Servers,{DN}"
    domain.drop(old)
    go(), go()
    db.refresh(joined)
    assert "os" in joined.shown
    # Its page says what goes, and that the computer itself does not.
    (row,) = sources.outlook(db, directory, dt.UTC)
    assert row.account and row.when.startswith("on ")
    ((_, words),) = sources.problems(db, directory, dt.UTC)
    assert "1 computer account is" in words and "the computer stays in service" in words
    assert sync.confirm_gone(db, directory.id, [row.record.id], PERSON, settings) == 0
    days_pass()
    assert go().counts["retired"] == 0
    db.refresh(joined)
    assert joined.status == "active" and "os" not in joined.shown
    assert ("Part of", "Servers") not in links(db, joined)
    # Installed again and joined to the domain again: another account of the same name.
    domain.computer("FILES01", f"CN=Computers,{DN}", operatingSystem="Windows Server 2025")
    go()
    (pair,) = matching.open_pairs(db)
    ledger.join(db, pair.first, pair.second, PERSON, reason="", today=TODAY)
    db.commit()
    db.expire_all()
    assert joined.shown["os"] == "Windows Server 2025"
    assert go().counts["changed"] == 0


def test_the_next_account_is_suggested_while_the_old_one_is_only_missing(joined, go, db, domain):
    domain.drop(f"CN=FILES01,OU=Servers,{DN}")
    domain.computer("FILES01", f"CN=Computers,{DN}", operatingSystem="Windows Server 2025")
    go(), go()
    (pair,) = matching.open_pairs(db)
    assert {pair.first_id, pair.second_id} == {joined.id, asset(db, "FILES01").id}
    ledger.join(db, pair.first, pair.second, PERSON, reason="", today=TODAY)
    db.commit()
    db.expire_all()
    assert joined.shown["os"] == "Windows Server 2025"
    assert go().counts["changed"] == 0 and matching.open_pairs(db) == []


def test_a_new_account_takes_over_as_soon_as_the_old_one_is_not_listed(joined, go, db, domain):
    domain.drop(f"CN=FILES01,OU=Servers,{DN}")
    domain.computer("FILES01", f"CN=Computers,{DN}", operatingSystem="Windows Server 2025")
    go()
    ledger.join(db, joined, asset(db, "FILES01"), PERSON, reason="", today=TODAY)
    db.commit()
    db.expire_all()
    assert joined.shown["os"] == "Windows Server 2025"
    assert ("Part of", "Servers") not in links(db, joined)
    assert go().counts["changed"] == 0 and go().counts["retired"] == 0


def test_an_account_does_not_keep_a_machine_in_service(db, settings, joined, go):
    """A virtual machine that is gone from its pool is gone, whatever the directory says."""
    source = sources.Source(name="XO", kind="xo", rank=100, settings={}, status={})
    source.settings = {"interval_minutes": 60, "url": "https://xo.example.test"}
    db.add(source)
    db.flush()
    long_ago = utcnow() - dt.timedelta(days=1)
    record = SourceRecord(source_id=source.id, external_id="x", raw={}, asset_id=joined.id)
    record.first_seen_at = record.last_seen_at = record.missing_since = long_ago
    db.add(record)
    db.commit()
    go()
    seen = select(SourceRecord.id).where(sources.seen_elsewhere())
    assert record.id not in db.scalars(seen).all()


def test_a_retired_machine_can_give_its_account_to_the_next(joined, go, db):
    ledger.retire(db, joined, PERSON, removed_on=TODAY.isoformat(), today=TODAY)
    ledger.separate(db, db.scalar(select(Join)), PERSON)
    db.commit()
    new = machine(db, "files01", "vm")
    go()
    assert joined.status == "retired"
    (pair,) = matching.open_pairs(db)
    assert {pair.first_id, pair.second_id} == {new.id, asset(db, "FILES01").id}


def test_what_cannot_be_one_is_refused(go, db):
    made = machine(db, "files01")
    go()
    with pytest.raises(AssetError, match="same kind"):
        ledger.join(db, made, asset(db, "Alice"), PERSON, reason="", today=TODAY)
    ledger.join(db, made, asset(db, "FILES01"), PERSON, reason="", today=TODAY)
    db.expire_all()
    with pytest.raises(AssetError, match="another account"):
        ledger.join(db, made, asset(db, "DESK07"), PERSON, reason="", today=TODAY)


def test_two_controllers_of_one_domain_describe_the_same_accounts(joined, go, db, directory):
    form = {"name": "Domain, second", "address": "dc2.ad.example.test", "secure": "signed"}
    form |= {"credential_id": str(directory.credential_id), "interval_minutes": "60"}
    second = sources.create(db, "ad", form)
    db.commit()
    go(second)
    users = db.scalars(select(Asset).where(Asset.kind == "ad_user", Asset.status == "active"))
    assert sorted(one.name for one in users) == ["Alice", "Bob"]
    # Also of the machine that has its account already.
    assert db.scalar(select(Asset).where(Asset.name == "FILES01", Asset.status == "active")) is None
    assert go(second).counts["changed"] == 0


# ---- who sees what ----


def test_viewers_see_no_people(go, db, domain, directory, viewer, editor):
    go()
    domain.leave(f"CN=Engineers,{STAFF}", f"CN=Bob,{STAFF}")
    go()
    domain.drop(f"CN=Bob,{STAFF}")
    go()
    db.execute(update(SourceRecord).where(SourceRecord.missing_runs == 1).values(missing_runs=2))
    db.commit()
    alice, engineers = asset(db, "Alice"), asset(db, "Engineers")
    pages = [
        "/",
        "/changes",
        "/changes?who=Domain",
        "/assets",
        "/assets?q=alice&status=all",
        f"/assets/{engineers.id}",
        f"/assets/{engineers.id}/history",
        f"/assets/{asset(db, 'FILES01').id}",
        f"/assets/{asset(db, 'Staff').id}",
        f"/sources/{directory.id}",
        "/duplicates",
    ]
    for url in pages:
        answer = viewer.get(url)
        assert answer.status_code == 200, url
        assert "Alice" not in answer.text and "Bob" not in answer.text, url
        assert "kind=ad_user" not in answer.text, url
    assert "linked to user accounts too" in viewer.get(f"/assets/{engineers.id}").text
    assert "linked to user accounts too" not in editor.get(f"/assets/{engineers.id}").text
    for url in (f"/assets/{alice.id}", f"/assets/{alice.id}/history", "/assets?kind=ad_user"):
        answer = viewer.get(url)
        assert answer.status_code == 403 and "Alice" not in answer.text, url
        assert "Alice" in editor.get(url).text, url
    for url in ("/changes", f"/assets/{engineers.id}", f"/sources/{directory.id}"):
        assert "Bob" in editor.get(url).text, url


def test_the_menu_has_the_directory_only_once_there_is_one(db, editor, viewer):
    assert "ad_group" not in editor.get("/").text


def test_every_page_of_a_directory_opens(go, db, editor):
    go()
    kinds = ("ad_user", "ad_group", "ad_computer", "ad_ou", "ad_gpo", "dns_zone", "ad_site")
    for kind in (*kinds, "ad_domain"):
        page = editor.get(f"/assets?kind={kind}")
        assert page.status_code == 200 and "Nothing is recorded" not in page.text
        assert "/assets/new" not in page.text
        first = db.scalars(select(Asset).where(Asset.kind == kind)).first()
        assert editor.get(f"/assets/{first.id}").status_code == 200
        assert editor.get(f"/assets/{first.id}/edit").status_code == 200
    page = editor.get(f"/assets/{asset(db, 'Desktop').id}").text
    assert "Soft\\Example\\Lock" in page and "Computer, registry" in page
    assert "files01.ad.example.test." in editor.get(f"/assets/{asset(db, DOMAIN, ZONE).id}").text


DOMAIN, ZONE = "ad.example.test", "dns_zone"


def test_a_joined_machine_is_in_the_list_of_accounts(joined, editor):
    page = editor.get("/assets?kind=ad_computer").text
    assert f'href="/assets/{joined.id}"' in page and "Windows Server 2022" in page
    row = page.split(f'href="/assets/{joined.id}"')[1].split("</tr>")[0]
    assert "Enabled" in row


def test_people_only_add_what_is_theirs_to_add(go, db, editor):
    go()
    assert editor.get("/assets/new?kind=ad_user").status_code == 404
    assert editor.submit("/assets/new", kind="ad_user", name="X").status_code == 400
    engineers, desk = asset(db, "Engineers"), asset(db, "DESK07")
    answer = editor.submit(f"/assets/{desk.id}/links/new", kind="member_of", other=engineers.id)
    assert answer.status_code == 400
    assert editor.get(f"/assets/{engineers.id}/join").status_code == 404
    made = machine(db, "desk07")
    assert "DESK07" in editor.get(f"/assets/{made.id}/join").text
    pair = matching.open_pairs(db)
    assert pair == []  # until something looks again
    answer = editor.submit(f"/assets/{desk.id}/join", other=made.id)
    assert answer.headers["location"] == f"/assets/{made.id}"


def test_a_question_about_two_kinds_shows_what_they_share(go, db, viewer):
    machine(db, "files01", ip_address="192.0.2.20", model="R740")
    go()
    page = viewer.get("/duplicates").text
    assert "Same name, Same IP address" in page and "R740" in page and "Computer account" in page


# ---- setting it up ----


def test_a_source_is_added_and_changed_on_its_form(db, admin, directory):
    page = admin.get("/sources/new?kind=ad").text
    assert "Domain controller" in page and "LDAPS" in page
    # Filled in for a new one, and never for one that is there: what is deleted is gone for good.
    assert re.search(r'name="forget_people_after_days"[^>]* value="30"', page)
    assert re.search(r'name="retire_devices_after_days"[^>]* value="15"', page)
    page = admin.get(f"/sources/{directory.id}/edit").text
    assert re.search(r'name="forget_people_after_days"[^>]* value=""', page)
    assert re.search(r'name="retire_devices_after_days"[^>]* value="15"', page)
    form = {"name": "Domain", "address": "dc1.ad.example.test", "secure": "ldaps"}
    form |= {"credential_id": str(directory.credential_id), "interval_minutes": "60"}
    url = f"/sources/{directory.id}/edit"
    assert admin.submit(url, **form, forget_people_after_days="365").status_code == 303
    db.refresh(directory)
    assert directory.settings["port"] == 636 and directory.settings["secure"] == "ldaps"
    assert directory.settings["forget_people_after_days"] == 365
    assert directory.settings["retire_devices_after_days"] == 15
    assert 'value="365"' in admin.get(url).text and 'value="ldaps" selected' in admin.get(url).text
    for wrong in (
        {"secure": "plain"},
        {"forget_people_after_days": "0"},
        {"retire_devices_after_days": "x"},
    ):
        assert admin.submit(url, **form | wrong).status_code == 400
    # Only Kerberos. What an admin trusted stays, and a login that was refused can be tried again.
    directory.settings = directory.settings | {"certificate": "PEM"}
    directory.status = {"refused": {"times": 2, "at": "2026-12-27T10:00:00+00:00", "error": "No."}}
    db.commit()
    assert admin.submit(url, **form, sign_in="kerberos").status_code == 303
    db.refresh(directory)
    assert directory.settings["only_kerberos"] and directory.settings["certificate"] == "PEM"
    assert "refused" not in directory.status
    assert '<option value="kerberos" selected>' in admin.get(url).text
    assert admin.submit(url, **form, sign_in="ntlm").status_code == 400
    admin.submit(url, **form)
    db.refresh(directory)
    assert "only_kerberos" not in directory.settings
    # An empty one means that all is kept.
    assert admin.submit(url, **form, forget_people_after_days="").status_code == 303
    db.refresh(directory)
    assert directory.settings["forget_people_after_days"] is None


# ---- forgetting people ----


@pytest.fixture
def aged(go, db, domain, directory, owner, days_pass):
    """Bob was deleted, and all that happened so far is more than 100 days old."""
    domain.leave(f"CN=Engineers,{STAFF}", f"CN=Alice,{STAFF}")
    go()
    domain.join(f"CN=Engineers,{STAFF}", f"CN=Alice,{STAFF}")
    domain.drop(f"CN=Bob,{STAFF}")
    go(), days_pass(), go()
    db.commit()
    with owner.begin() as conn:
        conn.execute(text("ALTER TABLE changes DISABLE TRIGGER changes_append_only"))
        conn.execute(text("UPDATE changes SET at = at - interval '100 days'"))
        conn.execute(text("ALTER TABLE changes ENABLE TRIGGER changes_append_only"))
        conn.execute(text("UPDATE lifecycle_periods SET installed_on = installed_on - 400"))
        conn.execute(text("UPDATE lifecycle_periods SET removed_on = removed_on - 100"))
    db.expire_all()
    domain.set(f"CN=Alice,{STAFF}", title="Manager")
    go()


def forget(db, settings, directory, days):
    directory.settings = directory.settings | {"forget_people_after_days": days}
    db.commit()
    sync.forget_people(db, settings)
    db.commit()
    db.expire_all()


def test_people_are_forgotten_only_when_an_admin_said_so(aged, db, settings, directory):
    before = db.scalars(select(Change.id)).all()
    forget(db, settings, directory, None)
    forget(db, settings, directory, 200)
    assert db.scalars(select(Change.id)).all() == before and asset(db, "Bob")


def test_old_history_of_people_goes_and_all_else_stays(aged, go, db, settings, directory):
    others = select(Change.id).join(Asset).where(Asset.kind != "ad_user")
    rest = others.where(Change.subject != "Has member")
    before = db.scalars(rest).all()
    forget(db, settings, directory, 30)
    assert db.scalar(select(Asset).where(Asset.name == "Bob")) is None
    assert history(db, asset(db, "Alice")) == [("changed", "Job title", "Engineer", "Manager")]
    assert [row[0] for row in history(db, asset(db, "Engineers"))] == ["created"]
    assert db.scalars(rest).all() == before
    assert go().counts["added"] == 0


def test_the_history_itself_still_refuses(aged, db, owner):
    alice = asset(db, "Alice").id
    group = asset(db, "Engineers").id
    for allowed, statement in (
        (False, f"DELETE FROM changes WHERE asset_id = {alice}"),
        (True, f"UPDATE changes SET actor = 'x' WHERE asset_id = {alice}"),
        (True, f"DELETE FROM changes WHERE asset_id = {group} AND action = 'created'"),
    ):
        with pytest.raises(DBAPIError, match="cannot be altered"), owner.begin() as conn:
            if allowed:
                conn.execute(text("SELECT set_config('infraledger.forget', 'on', true)"))
            conn.execute(text(statement))


def test_a_group_policy_part_reads_as_a_setting(go, db):
    go()
    part = db.scalar(select(Component).where(Component.kind == "record"))
    assert ledger.component_words(part).startswith("DNS record ")


# ---- what earlier versions let through ----


def test_an_update_takes_stored_passwords_out_of_policies(db, owner, make):
    source = make("ad.example.test", "ad")
    policy = Asset(kind="ad_gpo", name="P", shown={"name": "P"}, search_text="p")
    db.add(policy)
    db.flush()
    snmp = "Services\\SNMP\\Parameters\\ValidCommunities\\"
    area = "Computer, registry"
    stored = [
        ("Soft\\DefaultPassword", "48151623"),
        ("Soft\\PasswordLength", "14"),
        ("Soft\\Level", "48151623"),
        ("Minimum password length", "1000"),
        ("Policies\\SNMP\\Parameters\\ValidCommunities\\1", "Geheim"),
        (f"{snmp}Geheim", "4"),
        (f"{snmp}Geheim2", "8"),
        (f"{snmp}90210777", "4"),
        (f"{snmp}Geheim3", "Removed from the registry"),
        (f"{snmp}*", "Everything else in this key is removed"),
        ("Soft\\Secret", "48,15,16,23,"),
    ]
    for name, value in stored:
        db.add(
            Component(
                asset_id=policy.id,
                source_id=source.id,
                external_id=f"{area}|{name}",
                kind="setting",
                name=name,
                model=area,
                details=value,
                added_on=dt.date(2026, 1, 1),
                added_assumed=True,
            )
        )
        for action, subject, old, new in (
            ("part added", f"Setting {name}", "", f"{area}, {value}"),
            ("changed", f"Setting {name}: value", value, "other"),
        ):
            db.add(
                Change(
                    asset_id=policy.id,
                    action=action,
                    subject=subject,
                    old_value=old,
                    new_value=new,
                    actor_kind="source",
                    actor="ad",
                )
            )
    db.commit()
    revision = ScriptDirectory.from_config(alembic_config()).get_revision("0013")
    with owner.begin() as conn:
        revision.module.clean(conn)
    db.expire_all()
    parts = {part.name: part.details for part in db.scalars(select(Component))}
    assert parts["Soft\\DefaultPassword"] == ad_policy.HIDDEN and parts["Soft\\Level"] == "48151623"
    assert parts["Soft\\PasswordLength"] == "14" and parts["Minimum password length"] == "1000"
    assert len({part.external_id for part in db.scalars(select(Component))}) == len(stored)
    assert parts["Soft\\Secret"] == ad_policy.HIDDEN
    assert parts[f"{snmp}*"] == "Everything else in this key is removed"
    assert parts[f"{snmp}(not shown) (4)"] == "Removed from the registry"
    changes = db.scalars(select(Change)).all()
    told = str([(one.subject, one.old_value, one.new_value) for one in changes])
    assert "Geheim" not in told + str(parts) and told.count("48151623") == 2
    assert "90210777" not in told + str(parts) and "48,15" not in told
    # And nothing else can alter them again.
    with pytest.raises(DBAPIError), owner.begin() as conn:
        conn.execute(text("UPDATE changes SET new_value = 'x'"))
