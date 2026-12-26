"""Whether a newer InfraLedger is out: the daily question to GitHub, the badge and the page."""

from __future__ import annotations

import datetime as dt
import json
import time

import pytest
from sqlalchemy import select

from app import notes, updates
from app.models import AuditEvent, UpdateCheck
from app.security import utcnow
from tests.fake_web import FakeWeb

FILES = "https://example.com/blob/v1"


class GitHub(FakeWeb):
    status = 200
    answer: object = ()

    def _get(self, request) -> None:
        self.asked.append(("GET", request.path))
        body = self.answer if isinstance(self.answer, bytes) else json.dumps(self.answer).encode()
        request.send_response(self.status)
        request.send_header("Content-Length", str(len(body)))
        request.end_headers()
        request.wfile.write(body)


def release(tag: str, **more: object) -> dict:
    return {"tag_name": tag, "body": f"Notes of {tag}", "published_at": "2030-01-02T03:04:05Z"} | (
        more
    )


@pytest.fixture
def github(monkeypatch):
    fake = GitHub()
    monkeypatch.setattr(updates, "RELEASES", f"http://127.0.0.1:{fake.server.server_port}/list")
    yield fake
    fake.close()


@pytest.fixture
def running(monkeypatch):
    return lambda version: monkeypatch.setattr(updates, "__version__", version)


@pytest.fixture
def ask(db, engine, github):
    """One check, as if a day had passed, with these releases on GitHub."""

    def run(*tags: str) -> UpdateCheck:
        github.answer = [release(tag) for tag in tags]
        updates.check(engine)
        db.expire_all()
        return updates.state(db)

    updates.claim(db)
    db.commit()
    return run


def test_the_order_of_versions():
    right = ["0.1.0-beta.2", "0.1.0-beta.10", "0.1.0", "0.1.1-beta.1", "0.2.0", "0.10.0", "1.0.0"]
    assert sorted(reversed(right), key=updates.order) == right
    for odd in ("", "0.1", "nightly", "0.1.0-rc.1", "0.1.0-beta", "1.2.3.4", "0.1.0\n", "٠.١.٢"):
        assert updates.order(odd) is None


@pytest.mark.parametrize(
    ("version", "betas", "offered"),
    [
        ("0.1.0", None, "0.2.0"),
        ("0.1.0", True, "0.3.0-beta.10"),
        ("0.2.0", None, None),
        ("0.2.0", True, "0.3.0-beta.10"),
        # Who runs a beta hears of betas, until told otherwise.
        ("0.2.0-beta.1", None, "0.3.0-beta.10"),
        ("0.2.0-beta.1", False, "0.2.0"),
        ("0.3.0-beta.10", None, None),
        ("0.3.0", True, None),
        ("0.0.0", None, "0.2.0"),
        ("something else", True, None),
    ],
)
def test_which_version_is_offered(ask, running, version, betas, offered):
    now = ask("v0.3.0-beta.9", "v0.2.0", "v0.3.0-beta.10", "v0.1.0", "other")
    now.betas = betas
    running(version)
    offer = updates.on_offer(now)
    assert (offer.version if offer else None) == offered


def test_a_release_after_its_betas_reaches_who_runs_one(ask, running):
    running("0.1.0-beta.2")
    assert updates.on_offer(ask("v0.1.0", "v0.1.0-beta.2")).version == "0.1.0"


def test_what_is_no_release_is_passed_over(ask, github, engine, db):
    github.answer = [
        release("v9.0.0", draft=True),
        release("v0.2.0", body=None, published_at=None),
        {"tag_name": None},
        "text",
    ]
    updates.check(engine)
    db.expire_all()
    now = updates.state(db)
    assert now.found == {"release": {"version": "0.2.0", "notes": "", "published": ""}}


def test_github_is_asked_once_a_day(db):
    def due() -> bool:
        found = updates.claim(db)
        db.commit()
        return found

    assert [due(), due()] == [True, False]
    db.get(UpdateCheck, 1).checked_at = utcnow() - dt.timedelta(hours=23)
    assert not due()
    db.get(UpdateCheck, 1).checked_at = utcnow() - dt.timedelta(hours=25)
    assert [due(), due()] == [True, False]


def test_the_worker_asks_by_itself(db, engine, github):
    github.answer = [release("v0.2.0")]
    updates.start_if_due(engine)
    updates.start_if_due(engine)
    until = time.monotonic() + 10
    while not updates.state(db).found and time.monotonic() < until:
        time.sleep(0.05)
        db.rollback()
    assert updates.state(db).found["release"]["version"] == "0.2.0"
    assert github.asked == [("GET", "/list")]


@pytest.mark.parametrize(
    ("status", "answer", "words"),
    [
        (403, [], "no more questions"),
        (500, [], "error 500"),
        (302, [], "error 302"),
        (200, b"<html>", "could not be read"),
        (200, {"message": "x"}, "could not be read"),
        (200, b"[" * 200_000, "could not be read"),
    ],
)
def test_a_check_that_fails_keeps_what_was_known(
    ask, github, engine, db, running, admin, status, answer, words
):
    running("0.1.0")
    ask("v0.2.0")
    github.status, github.answer = status, answer
    updates.check(engine)
    db.expire_all()
    now = updates.state(db)
    assert words in now.error and updates.on_offer(now).version == "0.2.0"
    page = admin.get("/updates").text
    assert words in page and "Update to 0.2.0" in page
    # The next one that works takes the message away.
    github.status = 200
    assert ask("v0.2.0").error == ""


def test_an_answer_without_end_and_nobody_there(ask, github, engine, db, monkeypatch):
    monkeypatch.setattr(updates, "_MOST_BYTES", 10)
    assert "too long" in ask("v0.2.0").error
    github.close()
    updates.check(engine)
    db.expire_all()
    assert "could not be reached" in updates.state(db).error
    # Closed again by the fixture.
    github.close = lambda: None


def test_only_admins_see_the_badge(ask, running, sign_in):
    running("0.1.0")
    ask("v0.2.0")
    for role in ("viewer", "editor", "admin"):
        browser = sign_in(role)
        assert ("Version 0.2.0 is out" in browser.get("/").text) == (role == "admin")
    running("0.2.0")
    assert "is out" not in browser.get("/").text


def test_the_page_says_how_to_update(ask, running, admin, monkeypatch):
    monkeypatch.setattr("app.routes.updates.PUBLISHED", "0.1.0")
    monkeypatch.setattr("app.routes.updates.__version__", "0.1.0")
    running("0.1.0")
    ask("v0.2.0", "v0.3.0-beta.1")
    page = admin.get("/updates").text
    for words in ("docker compose pull\ndocker compose up -d --wait", "backup.md", "2030-01-02"):
        assert words in page
    assert "Notes of v0.2.0" in page and "INFRALEDGER_TAG" not in page
    # The commands alone do not lead from the releases to the betas, nor back.
    admin.submit("/updates", enabled="yes", betas="yes")
    page = admin.get("/updates").text
    assert "Update to 0.3.0-beta.1" in page and "INFRALEDGER_TAG=beta" in page
    monkeypatch.setattr("app.routes.updates.__version__", "0.2.0-beta.1")
    running("0.2.0-beta.1")
    admin.submit("/updates", enabled="yes")
    page = admin.get("/updates").text
    assert "Update to 0.2.0" in page and "INFRALEDGER_TAG=latest" in page
    # Who follows the betas gets the release without a change.
    assert "INFRALEDGER_TAG=beta" in page and "newest version, betas included" in page


def test_a_copy_from_the_source_gets_its_own_commands(ask, running, admin, monkeypatch):
    monkeypatch.setattr("app.routes.updates.PUBLISHED", "")
    running("0.1.0")
    ask("v0.2.0")
    page = admin.get("/updates").text
    assert "git pull" in page and "docker compose pull" not in page


def test_turned_off_nothing_is_asked_or_shown(ask, running, admin, db, engine, github):
    running("0.1.0")
    ask("v0.2.0")
    assert admin.submit("/updates").status_code == 303
    asked = len(github.asked)
    db.expire_all()
    assert not updates.claim(db)
    db.commit()
    updates.start_if_due(engine)
    assert len(github.asked) == asked
    page = admin.get("/updates").text
    assert "is out" not in page and "Update to" not in page and "the daily check is off" in page
    # An answer that was still on its way is not kept.
    updates.check(engine)
    db.expire_all()
    assert updates.state(db).found == {}
    # On again: at once, not a day later.
    admin.submit("/updates", enabled="yes")
    admin.submit("/updates", enabled="yes")
    db.expire_all()
    assert updates.claim(db)
    db.commit()
    log = db.scalars(select(AuditEvent.detail).where(AuditEvent.event == "update check changed"))
    assert list(log) == ["off, without betas", "on, without betas"]


# ---- release notes ----


def test_notes_become_a_page():
    text = """Beta build, `:beta` or
so: https://example.com/a.

### Added

- **Thing (`x`).** First line
  and the second. See [the guide](docs/a-b.md#c).
- Two

After
<!-- not
shown -->
```
a < b
- c
```
| a | b |
| - | - |
"""
    assert str(notes.html(text, FILES)).split("\n") == [
        '<p>Beta build, <code>:beta</code> or so: <a href="https://example.com/a">'
        "https://example.com/a</a>.</p>",
        "<h3>Added</h3>",
        "<ul>",
        "<li><strong>Thing (<code>x</code>).</strong> First line and the second. "
        f'See <a href="{FILES}/docs/a-b.md#c">the guide</a>.</li>',
        "<li>Two</li>",
        "</ul>",
        "<p>After</p>",
        "<pre>a &lt; b",
        "- c</pre>",
        "<pre>| a | b |",
        "| - | - |</pre>",
    ]


@pytest.mark.parametrize(
    "text",
    [
        "<script>alert(1)</script>",
        "[x](javascript:alert(1))",
        "[x](//evil.example)",
        "[x](../../../other)",
        "[x](http://example.com)",
        '[x](https://a"onclick="b)',
        '**<img src=x>** `<b>` ```\n<i>\n# <a href="x">',
    ],
)
def test_notes_cannot_bring_anything_along(text):
    found = str(notes.html(text, FILES))
    for bad in ("<script", 'javascript:alert(1)"', 'href="//', "..", "<img", "<b>", "<i>", '"onc'):
        assert bad not in found.replace("&#34;", "'")
    assert 'href="http:' not in found and 'href="x"' not in found


def test_a_comment_that_is_never_closed_is_shown():
    text = "a <!-- b --> c <!-- d"
    assert str(notes.html(text, FILES)) == "<p>a  c &lt;!-- d</p>"
    assert str(notes.html("a <!-- d", FILES)) == "<p>a &lt;!-- d</p>"


@pytest.mark.parametrize("text", ["**" * 50_000, "[" * 99_999, "`[a](" * 20_000, "<!--" * 25_000])
def test_odd_notes_take_no_time(text):
    began = time.monotonic()
    notes.html(text, FILES)
    assert time.monotonic() - began < 5
