"""Starting up: settings, secrets, certificate, database upgrades, health."""

from __future__ import annotations

import datetime as dt
import secrets
import stat

import pytest
from alembic.autogenerate import compare_metadata
from alembic.runtime.migration import MigrationContext
from alembic.script import ScriptDirectory
from cryptography import x509
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError, OperationalError

from app import upgrade
from app.config import APP_ACCOUNT, ConfigError, database_url, load_settings
from app.db import (
    SchemaError,
    alembic_config,
    allow_app,
    check_schema,
    current_revision,
    make_engine,
    upgrade_schema,
)
from app.models import Base
from app.serve import server_options
from app.setup_secrets import main as make_secrets
from app.tls import certificate
from app.worker import one_round

# ---- database upgrades ----

REVISIONS = [r.revision for r in ScriptDirectory.from_config(alembic_config()).walk_revisions()]


def test_an_upgraded_database_matches_the_tables_in_the_code(engine):
    with engine.connect() as conn:
        assert compare_metadata(MigrationContext.configure(conn), Base.metadata) == []


@pytest.mark.parametrize("revision", REVISIONS)
def test_upgrading_from_each_version_keeps_the_data(make_database, revision):
    engine = make_engine(make_database())
    upgrade_schema(engine, revision)
    with engine.begin() as conn:
        conn.execute(
            text("INSERT INTO users (username, password_hash, role) VALUES ('old', 'h', 'admin')")
        )
        asset = conn.scalar(
            text(
                "INSERT INTO assets (kind, name, shown, search_text) "
                "VALUES ('device', 'old box', '{\"name\": \"old box\"}', 'old box') RETURNING id"
            )
        )
        conn.execute(
            text(
                "INSERT INTO changes (asset_id, action, actor_kind, actor) "
                "VALUES (:asset, 'created', 'user', 'old')"
            ),
            {"asset": asset},
        )
    upgrade_schema(engine)
    upgrade_schema(engine)  # a second start changes nothing
    with engine.connect() as conn:
        assert current_revision(engine) == REVISIONS[0]
        assert conn.scalar(text("SELECT username FROM users")) == "old"
        assert conn.scalar(text("SELECT name FROM assets")) == "old box"
        assert conn.scalar(text("SELECT actor FROM changes")) == "old"
    engine.dispose()


def test_a_device_that_was_in_a_rack_before_is_on_its_front(make_database):
    engine = make_engine(make_database())
    upgrade_schema(engine, "0007")
    with engine.begin() as conn:
        conn.execute(
            text(
                "INSERT INTO assets (kind, name, shown, search_text) "
                "VALUES ('rack', 'a', '{}', ''), ('device', 'b', '{}', '')"
            )
        )
        conn.execute(
            text("INSERT INTO rack_places (rack_id, asset_id, unit, height) VALUES (1, 2, 3, 1)")
        )
    upgrade_schema(engine)
    with engine.connect() as conn:
        assert conn.scalar(text("SELECT side FROM rack_places")) == "front"
    engine.dispose()


def test_a_database_from_a_newer_version_is_left_alone(make_database):
    engine = make_engine(make_database())
    upgrade_schema(engine)
    with engine.begin() as conn:
        conn.execute(text("UPDATE alembic_version SET version_num = '9999'"))
    with pytest.raises(SchemaError, match="newer InfraLedger"):
        upgrade_schema(engine)
    engine.dispose()


def test_the_worker_waits_for_the_upgrade(make_database, settings):
    engine = make_engine(make_database())
    assert one_round(engine, settings) is False
    upgrade_schema(engine)
    assert one_round(engine, settings) is True
    engine.dispose()


def test_who_may_not_upgrade_only_starts_on_the_right_database(make_database):
    engine = make_engine(make_database())
    for revision in (None, REVISIONS[1]):
        if revision:
            upgrade_schema(engine, revision)
        with pytest.raises(SchemaError, match="docker compose up -d --wait"):
            check_schema(engine)
    upgrade_schema(engine)
    check_schema(engine)
    with engine.begin() as conn:
        conn.execute(text("UPDATE alembic_version SET version_num = '9999'"))
    with pytest.raises(SchemaError, match="newer InfraLedger"):
        check_schema(engine)
    engine.dispose()


# ---- the database account of the app ----


@pytest.mark.parametrize(
    "statements",
    [
        ["UPDATE changes SET actor = 'x'"],
        ["DELETE FROM changes"],
        ["SET LOCAL infraledger.forget = 'on'", "DELETE FROM changes"],
        ["TRUNCATE changes"],
        # What counts as a person, whose history may be deleted.
        ["UPDATE assets SET kind = 'ad_user'"],
        ["CREATE TEMPORARY TABLE assets (id bigint, kind text)"],
        ["CREATE TABLE assets2 (id bigint)"],
        # The protection itself.
        ["ALTER TABLE changes DISABLE TRIGGER changes_append_only"],
        ["DROP TRIGGER changes_append_only ON changes"],
        ["DROP FUNCTION refuse_history_edit() CASCADE"],
        [
            "CREATE OR REPLACE FUNCTION refuse_history_edit() RETURNS trigger LANGUAGE plpgsql "
            "AS $$ BEGIN RETURN OLD; END $$"
        ],
        ["SET session_replication_role = 'replica'"],
        ["DROP TABLE changes"],
        ["UPDATE alembic_version SET version_num = '0001'"],
        # The rest of the server.
        ["CREATE ROLE other SUPERUSER"],
        ["COPY changes TO PROGRAM 'true'"],
        ["SELECT pg_read_file('postgresql.conf')"],
    ],
)
def test_the_app_cannot_touch_the_history_or_its_protection(engine, owner, statements):
    count = text("SELECT count(*) FROM changes WHERE actor = 'a'")
    with engine.begin() as conn:
        conn.execute(
            text("INSERT INTO assets (kind, name, shown, search_text) VALUES ('vm', 'a', '{}', '')")
        )
        conn.execute(
            text(
                "INSERT INTO changes (asset_id, action, actor_kind, actor) "
                "SELECT id, 'created', 'user', 'a' FROM assets"
            )
        )
    refused = "permission denied|must be owner|cannot be altered|must be superuser"
    with pytest.raises(DBAPIError, match=refused), engine.connect() as conn, conn.begin():
        for statement in statements:
            conn.exec_driver_sql(statement)
    with owner.connect() as conn:
        assert conn.scalar(count) == 1


def test_its_password_and_rights_are_put_right_at_every_start(make_database):
    owner = make_engine(make_database())
    upgrade_schema(owner)
    name = f"infraledger_app_{secrets.token_hex(6)}"

    def app(password: str) -> str:
        engine = make_engine(owner.url.set(username=name, password=password))
        try:
            with engine.connect() as conn:
                return conn.scalar(text("SELECT count(*) FROM assets"))
        finally:
            engine.dispose()

    try:
        allow_app(owner, "first", name)
        assert app("first") == 0
        with owner.begin() as conn:
            conn.execute(text(f"GRANT UPDATE ON changes TO {name}"))
            conn.execute(text(f"ALTER ROLE {name} SUPERUSER"))
        allow_app(owner, "second", name)
        assert app("second") == 0
        with pytest.raises(OperationalError):
            app("first")
        with owner.connect() as conn:
            given = "SELECT has_table_privilege(:name, 'changes', 'UPDATE') OR rolsuper "
            given += "FROM pg_roles WHERE rolname = :name"
            assert conn.scalar(text(given), {"name": name}) is False
    finally:
        with owner.begin() as conn:
            conn.execute(text(f"DROP OWNED BY {name}"))
            conn.execute(text(f"DROP ROLE {name}"))
        owner.dispose()


# ---- settings and secrets ----


@pytest.fixture
def env(tmp_path, monkeypatch) -> dict[str, str]:
    """The settings of a fresh install, its secrets made by the setup container's code."""
    values = {}
    for name in ("KEYS_DIR", "DB_PASSWORD_DIR"):
        folder = tmp_path / name
        folder.mkdir()
        values[f"INFRALEDGER_{name}"] = str(folder)
        monkeypatch.setenv(f"INFRALEDGER_{name}", str(folder))
    make_secrets()
    return values


def test_secrets_are_random_private_and_made_once(env, tmp_path):
    key, password = tmp_path / "KEYS_DIR/secret.key", tmp_path / "DB_PASSWORD_DIR/password"
    before = key.read_text(), password.read_text()
    assert len(before[0]) >= 64 and before[0] != before[1]
    assert stat.S_IMODE(key.stat().st_mode) == 0o400
    make_secrets()
    assert (key.read_text(), password.read_text()) == before
    settings = load_settings(env)
    assert settings.secret_key == before[0] and settings.database_url.password == before[1]


@pytest.fixture
def new_env(env, tmp_path, monkeypatch) -> dict[str, str]:
    """The same with the volumes that docker-compose.yml has since 0.2.0."""
    for name in ("APP_PASSWORD_DIR", "CERT_DIR"):
        folder = tmp_path / name
        folder.mkdir()
        env[f"INFRALEDGER_{name}"] = str(folder)
        monkeypatch.setenv(f"INFRALEDGER_{name}", str(folder))
    return env


def test_the_app_gets_an_account_of_its_own(new_env, tmp_path):
    assert load_settings(new_env).database_url.username == "infraledger"
    make_secrets()
    file = tmp_path / "APP_PASSWORD_DIR/password"
    url = load_settings(new_env).database_url
    assert (url.username, url.password) == (APP_ACCOUNT, file.read_text())
    assert stat.S_IMODE(file.stat().st_mode) == 0o400
    main = database_url(new_env, main=True)
    assert main.username == "infraledger" and main.password != url.password
    # Nothing else needs the main password.
    (tmp_path / "DB_PASSWORD_DIR/password").unlink()
    assert load_settings(new_env).database_url == url
    own = new_env | {"INFRALEDGER_DATABASE_URL": "postgresql://me:pw@db.example.com/x"}
    assert database_url(own).username == database_url(own, main=True).username == "me"


def test_without_the_new_volumes_all_stays_as_it_was(new_env, tmp_path):
    folders = [tmp_path / name for name in ("APP_PASSWORD_DIR", "CERT_DIR")]
    for folder in folders:
        folder.chmod(0o500)  # as on the read-only file system of the container
    make_secrets()
    assert not any(list(folder.iterdir()) for folder in folders)
    assert load_settings(new_env).database_url.username == "infraledger"


def test_the_upgrade_makes_no_account_that_is_not_used(env, make_database, monkeypatch):
    url = make_database()
    monkeypatch.setattr(upgrade, "database_url", lambda env, main: url)
    monkeypatch.setattr(upgrade, "allow_app", None)
    upgrade.main()
    engine = make_engine(url)
    check_schema(engine)
    engine.dispose()


@pytest.mark.parametrize(
    ("name", "value"),
    [
        ("INFRALEDGER_TLS", "maybe"),
        ("INFRALEDGER_TLS_CERT", "/only/one.pem"),
        ("INFRALEDGER_TIMEZONE", "Mars/Base"),
        ("INFRALEDGER_TIMEZONE", "../etc/passwd"),
        ("INFRALEDGER_SESSION_HOURS", "0"),
        ("INFRALEDGER_LOGIN_MAX_ATTEMPTS", "many"),
        ("INFRALEDGER_LOG_LEVEL", "loud"),
        ("INFRALEDGER_KEYS_DIR", "/nowhere"),
    ],
)
def test_a_wrong_setting_stops_the_start_and_is_named(env, name, value):
    with pytest.raises(ConfigError, match=name if name != "INFRALEDGER_KEYS_DIR" else "/nowhere"):
        load_settings(env | {name: value})


# ---- HTTPS ----


def test_a_certificate_is_made_kept_and_replaced_when_names_change(env):
    settings = load_settings(env | {"INFRALEDGER_HOSTNAME": "ledger.example.com, 192.0.2.10"})
    cert_file, key_file = certificate(settings)
    first = cert_file.read_bytes()
    cert = x509.load_pem_x509_certificate(first)
    names = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    assert {str(name.value) for name in names} == {"localhost", "ledger.example.com", "192.0.2.10"}
    assert cert.not_valid_after_utc > dt.datetime.now(dt.UTC) + dt.timedelta(days=800)
    assert stat.S_IMODE(key_file.stat().st_mode) == 0o600
    certificate(settings)
    assert cert_file.read_bytes() == first
    certificate(load_settings(env))
    assert cert_file.read_bytes() != first


def test_the_certificate_moves_to_its_own_volume_once(new_env, tmp_path):
    before = {name: value for name, value in new_env.items() if name != "INFRALEDGER_CERT_DIR"}
    old = [path.read_bytes() for path in certificate(load_settings(before))]
    make_secrets()
    moved = certificate(load_settings(new_env))
    assert {path.parent for path in moved} == {tmp_path / "CERT_DIR"}
    assert [path.read_bytes() for path in moved] == old
    assert stat.S_IMODE(moved[1].stat().st_mode) == 0o600
    # A later one is not put back.
    certificate(load_settings(new_env | {"INFRALEDGER_HOSTNAME": "ledger.example.com"}))
    newer = moved[0].read_bytes()
    make_secrets()
    assert moved[0].read_bytes() == newer != old[0]


def test_a_given_certificate_that_is_missing_is_named(env):
    given = {"INFRALEDGER_TLS_CERT": "/no/cert.pem", "INFRALEDGER_TLS_KEY": "/no/key.pem"}
    with pytest.raises(ConfigError, match="/no/cert.pem"):
        certificate(load_settings(env | given))


def test_a_visitors_claimed_address_counts_only_through_a_named_proxy(env):
    plain = server_options(load_settings(env | {"INFRALEDGER_TLS": "proxy"}))
    assert plain["proxy_headers"] is False and "ssl_certfile" not in plain
    named = {"INFRALEDGER_TLS": "proxy", "INFRALEDGER_TRUSTED_PROXIES": "192.0.2.5"}
    options = server_options(load_settings(env | named))
    assert options["proxy_headers"] is True and options["forwarded_allow_ips"] == "192.0.2.5"


# ---- health ----


def test_health_follows_the_database(open_browser, settings):
    assert open_browser().get("/healthz").text == "ok"
    browser = open_browser()
    broken = make_engine(settings.database_url.set(database="nowhere"))
    browser.app.state.sessions.configure(bind=broken)
    assert browser.get("/healthz").status_code == 503
