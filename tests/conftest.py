"""Shared test fixtures.

The tests need a PostgreSQL server, named in INFRALEDGER_TEST_DATABASE_URL.
They make a database of their own on it and drop it at the end, so several
runs can share one server and nothing already there is touched.
"""

from __future__ import annotations

import datetime as dt
import os
import pickle
import re
import secrets
from collections.abc import Callable, Iterator
from contextlib import nullcontext
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace
from zoneinfo import ZoneInfo

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import Engine, create_engine, text, update
from sqlalchemy.engine import URL
from sqlalchemy.orm import Session

from app import credentials, reading, sources, sync, zone
from app.assets import Actor
from app.collectors.base import Listing, Observed
from app.config import Settings, database_url
from app.db import allow_app, make_engine, upgrade_schema
from app.exports import make as making
from app.main import create_app
from app.models import Base, Source, SourceRecord, SyncRun, User, UserSession
from app.security import hash_password, utcnow
from tests.fake_xo import TOKEN, FakeXo

PASSWORD = "correct-horse-battery"
_HASH = hash_password(PASSWORD)  # once: hashing is slow on purpose


@pytest.fixture(scope="session")
def make_database() -> Iterator[Callable[[], URL]]:
    """Makes empty databases, all dropped at the end of the run."""
    given = os.environ.get("INFRALEDGER_TEST_DATABASE_URL")
    if not given:
        pytest.exit("Set INFRALEDGER_TEST_DATABASE_URL to a PostgreSQL server for the tests.", 2)
    server = database_url({"INFRALEDGER_DATABASE_URL": given})
    admin = create_engine(server, isolation_level="AUTOCOMMIT")
    made: list[str] = []

    def make() -> URL:
        name = f"infraledger_test_{secrets.token_hex(6)}"
        with admin.connect() as conn:
            conn.execute(text(f'CREATE DATABASE "{name}"'))
        made.append(name)
        return server.set(database=name)

    yield make
    with admin.connect() as conn:
        for name in made:
            conn.execute(text(f'DROP DATABASE "{name}" WITH (FORCE)'))
    admin.dispose()


@pytest.fixture(scope="session")
def _engines(make_database: Callable[[], URL]) -> Iterator[tuple[Engine, Engine]]:
    """The test database as its owner, and as the account that the app gets in an install."""
    owner = make_engine(make_database())
    upgrade_schema(owner)
    # An account belongs to the whole server: one of its own for every run.
    name, password = f"infraledger_app_{secrets.token_hex(6)}", secrets.token_hex(16)
    allow_app(owner, password, name)
    app = make_engine(owner.url.set(username=name, password=password))
    yield owner, app
    app.dispose()
    with owner.begin() as conn:
        conn.execute(text(f"DROP OWNED BY {name}"))
        conn.execute(text(f"DROP ROLE {name}"))
    owner.dispose()


@pytest.fixture
def owner(_engines: tuple[Engine, Engine], engine: Engine) -> Engine:
    """The same database for who may do everything there, as an upgrade does."""
    return _engines[0]


@pytest.fixture
def engine(_engines: tuple[Engine, Engine]) -> Engine:
    """The test database, upgraded and empty, with the rights that the app has."""
    owner, app = _engines
    tables = ", ".join(table.name for table in Base.metadata.sorted_tables)
    with owner.begin() as conn:
        conn.execute(text(f"TRUNCATE {tables} RESTART IDENTITY CASCADE"))
    return app


@pytest.fixture
def db(engine: Engine) -> Iterator[Session]:
    with Session(engine, expire_on_commit=False) as session:
        yield session


@pytest.fixture
def settings(engine: Engine, tmp_path: Path) -> Settings:
    return Settings(
        database_url=engine.url,
        secret_key="test-secret-key-not-for-production",
        cert_dir=tmp_path,
        tls="off",
    )


class Browser(TestClient):
    """A test client that fills in the form token, as a page's own form does, and tells that it
    came from the page of a source, as a browser does over HTTPS."""

    def __init__(self, *given: object, **more: object) -> None:
        came = {"Sec-Fetch-Site": "same-origin", "Referer": "http://testserver/sources/1"}
        super().__init__(*given, headers=came, **more)

    def token(self) -> str:
        found = re.search(r'name="csrf" value="([0-9a-f]+)"', self.get("/account").text)
        assert found, "no form token: not signed in"
        return found[1]

    def submit(self, url: str, /, **form: str):
        return self.post(url, data={"csrf": self.token(), **form})


@pytest.fixture
def open_browser(settings: Settings) -> Iterator[Callable[..., Browser]]:
    """Opens browsers on one running app; with settings, on an app of their own."""
    opened: list[Browser] = []
    shared = create_app(settings)

    def make(**changes: object) -> Browser:
        app = create_app(replace(settings, **changes)) if changes else shared
        browser = Browser(app, follow_redirects=False)
        browser.__enter__()
        opened.append(browser)
        return browser

    yield make
    for browser in opened:
        browser.__exit__(None, None, None)


@pytest.fixture
def sign_in(db: Session, open_browser: Callable[..., Browser]) -> Callable[[str], Browser]:
    """A browser signed in with a new account of the given role, named after it."""

    def make(role: str) -> Browser:
        db.add(User(username=role, password_hash=_HASH, role=role))
        db.commit()
        browser = open_browser()
        answer = browser.post("/login", data={"username": role, "password": PASSWORD})
        assert answer.status_code == 303, "fixture could not sign in"
        return browser

    return make


@pytest.fixture
def new_admin(sign_in: Callable[[str], Browser]) -> Browser:
    """An admin who has only signed in."""
    return sign_in("admin")


@pytest.fixture
def admin(db: Session, new_admin: Browser) -> Browser:
    """An admin who also gave the password again a moment ago, so that is not asked for."""
    db.execute(update(UserSession).values(confirmed_at=utcnow()))
    db.commit()
    return new_admin


@pytest.fixture
def editor(sign_in: Callable[[str], Browser]) -> Browser:
    return sign_in("editor")


@pytest.fixture
def viewer(sign_in: Callable[[str], Browser]) -> Browser:
    return sign_in("viewer")


@pytest.fixture
def xo() -> Iterator[FakeXo]:
    """A pretend Xen Orchestra over plain HTTP."""
    fake = FakeXo()
    yield fake
    fake.close()


@pytest.fixture
def source(db: Session, settings: Settings, xo: FakeXo) -> Source:
    """That Xen Orchestra, set up as a source."""
    login = credentials.create(
        db, "token", "xo", {"token": TOKEN}, secret_key=settings.secret_key, by="admin"
    )
    form = {
        "name": "Lab XO",
        "url": xo.url,
        "credential_id": str(login.id),
        "interval_minutes": "60",
    }
    found = sources.create(db, "xo", form)
    db.commit()
    return found


@pytest.fixture(autouse=True)
def read_here(monkeypatch) -> None:
    """Reads in this process, where a test can replace parts of it, and packs what was found as
    for the way back from another one. tests/test_reading.py uses the real thing."""

    def read(opening, reader) -> Listing:
        with opening() as client:
            return pickle.loads(pickle.dumps(reader(client)))

    monkeypatch.setattr(reading, "read", read)


@pytest.fixture(autouse=True)
def export_here(monkeypatch) -> None:
    """There is no worker, so whoever waits for an export makes it, in this process."""
    wait = making.wait

    def make(db: Session, export_id: int, seconds: float) -> object:
        assert making.claim(db) == export_id
        db.commit()
        making.make(db.get_bind(), export_id, ZoneInfo(zone.chosen(db) or "UTC"))
        return wait(db, export_id, 0)

    monkeypatch.setattr(making, "wait", make)


@pytest.fixture
def reads(monkeypatch) -> dict[int, Listing]:
    """What each source reports, by its ID, in place of a real connection."""
    said: dict[int, Listing] = {}
    monkeypatch.setattr(sources, "opening", lambda db, source, _: lambda: nullcontext(source.id))
    fake = SimpleNamespace(read=lambda source_id: said[source_id])
    monkeypatch.setattr(sources, "collector", lambda source: fake)
    return said


@pytest.fixture
def days_pass(db) -> Callable[..., None]:
    """Makes everything that is missing now be so for this many days longer."""

    def run(days: int = sources.RETIRE_DAYS) -> None:
        since = SourceRecord.missing_since - dt.timedelta(days=days)
        db.execute(update(SourceRecord).values(missing_since=since))
        db.commit()
        db.expire_all()

    return run


@pytest.fixture
def make(db):
    def add(name: str, kind: str = "device", **settings: object) -> Source:
        settings = {"interval_minutes": 60, "host": name} | settings
        source = Source(
            name=name, kind=kind, rank=sources.KINDS[kind].rank, settings=settings, status={}
        )
        db.add(source)
        db.commit()
        return source

    return add


@pytest.fixture
def say(engine, settings, db, reads):
    """One sync in which this source reports exactly these."""

    def run(source: Source, *objects: Observed, complete: bool = True) -> SyncRun:
        reads[source.id] = Listing(list(objects), complete=complete, scopes={""})
        sync.request(db, source.id, "request", "someone")
        db.commit()
        (run_id,) = sync.claim(db)
        sync.run(engine, settings, run_id)
        db.expire_all()
        run = db.get(SyncRun, run_id)
        assert run.state != "failed", run.error
        return run

    return run


@pytest.fixture
def remove(db):
    """Takes a source off the list, as an admin does. Returns whether something stays."""

    def run(source: Source) -> bool:
        stays = sources.remove(db, source, Actor("someone"))
        db.commit()
        db.expire_all()
        return stays

    return run
