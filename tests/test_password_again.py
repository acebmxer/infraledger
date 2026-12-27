"""What an admin's open browser cannot do without the password: send a stored login to another
address, give someone else an account that can, or shut out another admin."""

from __future__ import annotations

import datetime as dt

import pytest
from sqlalchemy import func, select, update

from app.models import Credential, LoginAttempt, SecondFactor, Source, User, UserSession
from app.security import CONFIRMED_MINUTES, utcnow, verify_password
from tests.conftest import PASSWORD

ASKED = 'name="current"'
FIRST = "Type your current password as well."
WRONG = "Your current password is not right."
NEW = "another-long-password"


@pytest.fixture
def store(new_admin, db):
    """Stores a login and returns its ID."""

    def add(name: str, kind: str = "token") -> str:
        secret = {"token": "t"} if kind == "token" else {"username": "u", "password": "p"}
        assert new_admin.submit("/logins/new", kind=kind, name=name, **secret).status_code == 303
        return str(db.scalar(select(Credential.id).where(Credential.name == name)))

    return add


def xo(login: str, url: str = "https://xo.example.com", **changes: str) -> dict[str, str]:
    given = {"kind": "xo", "name": "XO", "url": url, "credential_id": login}
    return given | {"interval_minutes": "60"} | changes


def server(address: str = "192.0.2.10", **changes: str) -> dict[str, str]:
    given = {"kind": "device", "name": "db01", "address": address, "interval_minutes": "1440"}
    return given | changes


def given_at(db, moment: dt.datetime | None) -> None:
    """As if the password had been given again then, or never."""
    db.execute(update(UserSession).values(confirmed_at=moment))
    db.commit()


def add(admin, db, given: dict[str, str]) -> None:
    given_at(db, utcnow())
    assert admin.submit("/sources/new", **given).status_code == 303
    given_at(db, None)


def kept(db) -> list[tuple]:
    """Everything that is stored about the sources."""
    db.expire_all()
    return [
        (
            source.name,
            source.settings,
            source.credential_id,
            {way.way: (way.credential_id, way.settings) for way in source.ways},
        )
        for source in db.scalars(select(Source).order_by(Source.id))
    ]


def asks(admin, db, url: str, given: dict[str, str]) -> None:
    """Nothing is saved without the password or with a wrong one, and it is with the right one."""
    before = kept(db)
    for current, words in ((None, FIRST), ("wrong", WRONG)):
        answer = admin.submit(url, **given, **({} if current is None else {"current": current}))
        assert answer.status_code == 400 and words in answer.text and ASKED in answer.text
        assert "wrong" not in answer.text
        assert kept(db) == before
    assert admin.submit(url, **given, current=PASSWORD).status_code == 303
    assert kept(db) != before


# ---- where a stored login goes ----


def test_a_new_source_with_a_stored_login(new_admin, db, store):
    login = store("a")
    page = new_admin.submit("/sources/new", **xo(login, name="typed name")).text
    # What was typed is still there.
    assert 'value="typed name"' in page and f'value="{login}" selected' in page
    asks(new_admin, db, "/sources/new", xo(login))


def test_a_new_device_with_a_stored_login(new_admin, db, store):
    asks(new_admin, db, "/sources/new", server(ssh_credential_id=store("a", "password")))


def test_the_form_only_asks_when_it_has_to(new_admin):
    assert ASKED not in new_admin.get("/sources/new?kind=xo").text


@pytest.mark.parametrize(
    "given",
    [
        {"kind": "discovery", "ranges": "192.0.2.0/24", "look": "quiet"},
        {"kind": "device", "address": "192.0.2.10", "ipp_credential_id": "none"},
    ],
)
def test_a_source_without_a_login_asks_nothing(new_admin, given):
    given |= {"name": "x", "interval_minutes": "1440"}
    assert new_admin.submit("/sources/new", **given).status_code == 303


@pytest.mark.parametrize(
    "url", ["https://other.example.com", "http://xo.example.com", "https://xo.example.com:8443"]
)
def test_another_address(new_admin, db, store, url):
    login = store("a")
    add(new_admin, db, xo(login))
    asks(new_admin, db, "/sources/1/edit", xo(login, url))


def test_another_login(new_admin, db, store):
    add(new_admin, db, xo(store("a")))
    asks(new_admin, db, "/sources/1/edit", xo(store("b")))


@pytest.mark.parametrize(
    "changes",
    [
        {"address": "192.0.2.11"},
        {"ssh_port": "2222"},
        {"redfish_address": "192.0.2.61"},
        {"redfish_port": "8443"},
        {"winrm_credential_id": "the same"},
        {"ssh_credential_id": "other"},
    ],
)
def test_a_change_of_a_device(new_admin, db, store, changes):
    login, other = store("a", "password"), store("b", "password")
    given = server(
        ssh_credential_id=login, redfish_credential_id=login, redfish_address="192.0.2.60"
    )
    add(new_admin, db, given)
    names = {"the same": login, "other": other}
    changes = {key: names.get(value, value) for key, value in changes.items()}
    asks(new_admin, db, "/sources/1/edit", given | changes)


def test_other_changes_ask_nothing(new_admin, db, store):
    login = store("a", "password")
    given = server(ssh_credential_id=login, redfish_credential_id=login)
    add(new_admin, db, given)
    without = {key: value for key, value in given.items() if key != "redfish_credential_id"}
    for form in (given, given | {"name": "new", "interval_minutes": "60"}, without):
        assert new_admin.submit("/sources/1/edit", **form).status_code == 303
    # The board's login was taken away: giving it back is a new use of it.
    assert new_admin.submit("/sources/1/edit", **given).status_code == 400


def test_the_address_first_and_the_login_later_asks_too(new_admin, db, store):
    login = store("a", "password")
    add(new_admin, db, server(ssh_credential_id=login))
    moved = server("192.0.2.66", ipp_credential_id="none")
    assert new_admin.submit("/sources/1/edit", **moved).status_code == 303
    assert new_admin.submit("/sources/1/edit", **moved, ssh_credential_id=login).status_code == 400
    assert kept(db)[0][3].keys() == {"ipp"}


def test_what_is_wrong_in_the_form_is_said_before_asking(new_admin, store):
    answer = new_admin.submit("/sources/new", **xo(store("a"), "ftp://xo.example.com"))
    assert answer.status_code == 400 and "must look like" in answer.text
    assert ASKED not in answer.text


# ---- other people's accounts ----


@pytest.fixture
def someone(viewer, db) -> int:
    return db.scalar(select(User.id).where(User.username == "viewer"))


def _role(db, user_id: int) -> str:
    return db.scalar(select(User.role).where(User.id == user_id))


def test_a_new_admin(new_admin, db):
    form = {"username": "pat", "role": "admin", "password": NEW, "password_again": NEW}
    for more, words in (({}, FIRST), ({"current": "wrong"}, WRONG)):
        answer = new_admin.submit("/users", **form, **more)
        assert answer.status_code == 400 and words in answer.text
        assert 'value="pat"' in answer.text and NEW not in answer.text
    assert db.scalar(select(func.count()).select_from(User)) == 1
    assert new_admin.submit("/users", **form, current=PASSWORD).status_code == 303
    assert db.scalar(select(User.role).where(User.username == "pat")) == "admin"


def test_a_new_viewer_or_editor_asks_nothing(new_admin):
    for role in ("viewer", "editor"):
        form = {"username": role, "role": role, "password": NEW, "password_again": NEW}
        assert new_admin.submit("/users", **form).status_code == 303


@pytest.mark.parametrize("role", ["editor", "admin"])
def test_a_changed_role(new_admin, db, someone, role):
    url = f"/users/{someone}/role"
    page = new_admin.submit(url, role=role)
    assert page.status_code == 400 and f"Change the role of viewer to {role}?" in page.text
    assert f'name="role" value="{role}"' in page.text and ASKED in page.text
    assert WRONG in new_admin.submit(url, role=role, current="wrong").text
    assert _role(db, someone) == "viewer"
    assert new_admin.submit(url, role=role, current=PASSWORD).status_code == 303
    assert _role(db, someone) == role


def test_the_same_role_asks_nothing(new_admin, someone):
    assert new_admin.submit(f"/users/{someone}/role", role="viewer").status_code == 303


def test_the_password_of_someone_else(new_admin, db, someone):
    url, form = f"/users/{someone}/password", {"password": NEW, "password_again": NEW}

    def changed() -> bool:
        return verify_password(NEW, db.scalar(select(User.password_hash).where(User.id == someone)))

    assert new_admin.get("/users").text.count(ASKED) == 2  # of the viewer, and of a new admin
    for more, words in (({}, FIRST), ({"current": "wrong"}, WRONG)):
        answer = new_admin.submit(url, **form, **more)
        assert answer.status_code == 400 and words in answer.text and NEW not in answer.text
        assert not changed()
    assert new_admin.submit(url, **form, current=PASSWORD).status_code == 303
    assert changed()
    assert ASKED not in new_admin.get("/users").text


def test_the_mfa_of_someone_else(new_admin, db, someone):
    db.add(SecondFactor(user_id=someone, kind="app", name="Phone", secret="x"))
    db.commit()
    count, url = select(func.count()).select_from(SecondFactor), f"/users/{someone}/mfa"
    page = new_admin.submit(url)
    assert page.status_code == 400 and "Turn off MFA for viewer?" in page.text
    assert WRONG in new_admin.submit(url, current="wrong").text
    assert db.scalar(count) == 1
    assert new_admin.submit(url, current=PASSWORD).status_code == 303
    assert db.scalar(count) == 0


@pytest.fixture
def other_admin(db) -> int:
    other = User(username="pat", password_hash="x", role="admin")
    db.add(other)
    db.commit()
    return other.id


@pytest.mark.parametrize(("sent", "words"), [("yes", "Disable pat?"), ("no", "Enable pat?")])
def test_an_admin_is_disabled_or_enabled(new_admin, db, other_admin, sent, words):
    url, off = f"/users/{other_admin}/disabled", select(User.disabled).where(User.id == other_admin)
    db.execute(update(User).where(User.id == other_admin).values(disabled=sent == "no"))
    db.commit()
    page = new_admin.submit(url, disabled=sent)
    assert page.status_code == 400 and words in page.text
    assert f'name="disabled" value="{sent}"' in page.text and ASKED in page.text
    assert WRONG in new_admin.submit(url, disabled=sent, current="wrong").text
    assert db.scalar(off) is (sent == "no")
    assert new_admin.submit(url, disabled=sent, current=PASSWORD).status_code == 303
    assert db.scalar(off) is (sent == "yes")


def test_an_admin_is_deleted(new_admin, db, other_admin):
    url, there = f"/users/{other_admin}/delete", select(User.id).where(User.id == other_admin)
    assert ASKED in new_admin.get(url).text
    for more, words in (({}, FIRST), ({"current": "wrong"}, WRONG)):
        answer = new_admin.submit(url, **more)
        assert answer.status_code == 400 and words in answer.text and ASKED in answer.text
        assert "Delete pat?" in answer.text and db.scalar(there)
    assert new_admin.submit(url, current=PASSWORD).status_code == 303
    assert db.scalar(there) is None


def test_the_password_given_for_one_admin_counts_for_the_next(new_admin, db, other_admin):
    url = f"/users/{other_admin}"
    assert new_admin.submit(f"{url}/disabled", disabled="yes", current=PASSWORD).status_code == 303
    assert ASKED not in new_admin.get(f"{url}/delete").text
    assert new_admin.submit(f"{url}/delete").status_code == 303


@pytest.mark.parametrize("role", ["viewer", "editor"])
def test_disabling_enabling_or_deleting_anyone_else_asks_nothing(new_admin, db, someone, role):
    db.execute(update(User).where(User.id == someone).values(role=role))
    db.commit()
    url = f"/users/{someone}"
    for off in ("yes", "no"):
        assert new_admin.submit(f"{url}/disabled", disabled=off).status_code == 303
    assert ASKED not in new_admin.get(f"{url}/delete").text
    assert new_admin.submit(f"{url}/delete").status_code == 303


def test_your_own_account_is_refused_without_asking(new_admin, db):
    own = db.scalar(select(User.id).where(User.username == "admin"))
    for what, form in (("disabled", {"disabled": "yes"}), ("delete", {})):
        answer = new_admin.submit(f"/users/{own}/{what}", **form)
        assert answer.status_code == 400 and "Another admin has to do that" in answer.text


# ---- how often ----


def test_it_counts_for_ten_minutes(new_admin, db, someone):
    url = f"/users/{someone}/role"
    assert new_admin.submit(url, role="editor", current=PASSWORD).status_code == 303
    for minutes, status in ((CONFIRMED_MINUTES - 1, 303), (CONFIRMED_MINUTES + 1, 400)):
        given_at(db, utcnow() - dt.timedelta(minutes=minutes))
        role = "viewer" if _role(db, someone) == "editor" else "editor"
        assert new_admin.submit(url, role=role).status_code == status


def test_it_counts_in_that_browser_only(new_admin, open_browser, someone):
    other = open_browser()
    other.post("/login", data={"username": "admin", "password": PASSWORD})
    url = f"/users/{someone}/role"
    assert new_admin.submit(url, role="editor", current=PASSWORD).status_code == 303
    assert other.submit(url, role="viewer").status_code == 400
    assert new_admin.submit(url, role="viewer").status_code == 303


def test_wrong_ones_are_limited_like_sign_ins(new_admin, db, settings, store):
    given = xo(store("a"))
    for _ in range(settings.login_max_attempts + 3):
        new_admin.submit("/sources/new", **given)  # without one is not a try
    assert db.scalar(select(func.count()).select_from(LoginAttempt)) == 0
    for _ in range(settings.login_max_attempts):
        assert new_admin.submit("/sources/new", **given, current="wrong").status_code == 400
    answer = new_admin.submit("/sources/new", **given, current=PASSWORD)
    assert answer.status_code == 429 and "Too many failed tries" in answer.text
    assert kept(db) == []
