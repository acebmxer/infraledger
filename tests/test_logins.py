"""Stored logins: encrypted, and never shown, logged or readable in the database."""

from __future__ import annotations

import logging
from dataclasses import replace

import pytest
from sqlalchemy import select, text

from app.credentials import KINDS, read_secrets
from app.crypto import DecryptionError, decrypt, encrypt
from app.models import AuditEvent, Base, Credential, Source

SECRETS = {
    "password": {"username": "reader", "password": "S3cret-password"},
    "token": {"token": "S3cret-token"},
    "ssh_key": {
        "username": "reader",
        "private_key": "S3cret-line-1\r\nS3cret-line-2",
        "passphrase": "S3cret-phrase",
    },
    "snmp_v3": {
        "username": "reader",
        "auth_protocol": "MD5",
        "auth_password": "S3cret-auth",
        "privacy_protocol": "DES",
        "privacy_password": "S3cret-privacy",
    },
    "snmp_v2c": {"community": "S3cret-community"},
}


def everything_in(engine) -> str:
    """Every row of every table, as text."""
    with engine.connect() as conn:
        rows = [
            str(row[0])
            for table in Base.metadata.sorted_tables
            for row in conn.execute(text(f"SELECT t::text FROM {table.name} t"))
        ]
    return "\n".join(rows)


@pytest.mark.parametrize("kind", KINDS)
def test_a_secret_appears_nowhere_once_saved(admin, engine, db, settings, caplog, kind):
    with caplog.at_level(logging.DEBUG):
        form = {"kind": kind, "name": "mine", **SECRETS[kind]}
        # Refused first (no name), so the page that shows a mistake is covered too.
        refused = admin.submit("/logins/new", **form | {"name": ""})
        assert refused.status_code == 400 and "S3cret" not in refused.text
        assert admin.submit("/logins/new", **form).status_code == 303
        row = db.scalar(select(Credential))
        urls = ["/logins", f"/logins/{row.id}", f"/logins/{row.id}/delete", "/activity", "/changes"]
        pages = [admin.get(url) for url in urls]
        assert admin.submit(f"/logins/{row.id}", **form | {"name": ""}).status_code == 400
    assert all(page.status_code == 200 for page in pages)
    assert not any("S3cret" in page.text for page in pages)
    assert "S3cret" not in caplog.text
    stored = everything_in(engine)
    assert "mine" in stored and "S3cret" not in stored
    # And yet a collector can use it.
    kept = read_secrets(row, settings.secret_key)
    expected = {k: v for k, v in SECRETS[kind].items() if v.startswith("S3cret")}
    if kind == "ssh_key":
        expected["private_key"] = "S3cret-line-1\nS3cret-line-2\n"
    assert kept == expected


def test_a_failed_save_does_not_log_the_values(settings, engine, caplog):
    """An unexpected database error carries the statement, but not what was in it."""
    with pytest.raises(Exception, match="nowhere") as caught, engine.connect() as conn:
        conn.execute(text("INSERT INTO nowhere VALUES (:v)"), {"v": "S3cret"})
    assert "S3cret" not in str(caught.value)
    assert settings.secret_key not in repr(settings)


def test_leaving_a_secret_empty_keeps_it(admin, db, settings):
    admin.submit("/logins/new", kind="password", name="one", **SECRETS["password"])
    row = db.scalar(select(Credential))
    admin.submit(f"/logins/{row.id}", name="two", username="other", password="")
    db.refresh(row)
    assert (row.name, row.public) == ("two", {"username": "other"})
    assert read_secrets(row, settings.secret_key) == {"password": "S3cret-password"}
    admin.submit(f"/logins/{row.id}", name="two", username="other", password="changed")
    db.refresh(row)
    assert read_secrets(row, settings.secret_key) == {"password": "changed"}


@pytest.mark.parametrize(
    "form",
    [
        {"kind": "password", "name": "x", "username": "u", "password": ""},
        {"kind": "password", "name": "Taken", "username": "u", "password": "p"},
        {"kind": "snmp_v3", "name": "x", **SECRETS["snmp_v3"], "auth_protocol": "ROT13"},
        {"kind": "nonsense", "name": "x"},
    ],
)
def test_an_incomplete_login_is_refused(admin, db, form):
    admin.submit("/logins/new", kind="token", name="taken", token="t")
    assert admin.submit("/logins/new", **form).status_code == 400
    assert len(db.scalars(select(Credential)).all()) == 1


def test_another_key_file_is_noticed_and_the_login_can_be_typed_again(
    admin, open_browser, db, settings
):
    admin.submit("/logins/new", kind="token", name="one", token="t")
    row = db.scalar(select(Credential))
    assert "Cannot be opened" not in admin.get("/logins").text
    # The same database after the key file was lost.
    admin.app.state.settings = replace(settings, secret_key="a-different-key")
    answer = admin.get("/logins").text
    assert "Cannot be opened" in answer
    assert admin.submit(f"/logins/{row.id}", name="one", token="").status_code == 400
    assert admin.submit(f"/logins/{row.id}", name="one", token="again").status_code == 303
    assert "Cannot be opened" not in admin.get("/logins").text


def test_a_login_in_use_cannot_be_deleted(admin, db):
    admin.submit("/logins/new", kind="token", name="one", token="t")
    row = db.scalar(select(Credential))
    source = Source(name="xo", kind="xo", credential_id=row.id)
    db.add(source)
    db.commit()
    assert admin.submit(f"/logins/{row.id}/delete").status_code == 400
    db.delete(source)
    db.commit()
    assert admin.submit(f"/logins/{row.id}/delete").status_code == 303
    assert db.scalar(select(Credential)) is None or not db.scalars(select(Credential)).all()
    assert "stored login deleted" in db.scalars(select(AuditEvent.event)).all()


def test_encryption_notices_tampering_another_key_and_another_row():
    sealed = encrypt("value", "key", owner="a")
    assert sealed != encrypt("value", "key", owner="a")
    assert decrypt(sealed, "key", owner="a") == "value"
    changed = ("A" if sealed[20] != "A" else "B").join((sealed[:20], sealed[21:]))
    cases = [(sealed, "other", "a"), (sealed, "key", "b"), (changed, "key", "a")]
    for stored, key, owner in [*cases, ("", "key", "a"), ("%%%", "key", "a")]:
        with pytest.raises(DecryptionError):
            decrypt(stored, key, owner=owner)
