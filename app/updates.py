"""Whether a newer InfraLedger is out.

The worker asks GitHub for the list of releases once a day, unless an admin turned that off.
Nothing is ever installed: an admin gets a badge, and a page that says how to update.
"""

from __future__ import annotations

import datetime as dt
import json
import logging
import re
import threading
import time
from dataclasses import dataclass
from typing import Any

import httpx
from sqlalchemy import Engine, or_, update
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.orm import Session

from app import __version__
from app.models import UpdateCheck
from app.security import utcnow

REPOSITORY = "https://github.com/acebmxer/infraledger"
RELEASES = "https://api.github.com/repos/acebmxer/infraledger/releases?per_page=100"
EVERY = dt.timedelta(days=1)

_SECONDS = 10
# For the whole answer, however slowly it comes.
_LONGEST = 60
_MOST_BYTES = 8 * 1024 * 1024
_MOST_NOTES = 100_000
_VERSION = re.compile(r"v?(\d{1,6})\.(\d{1,6})\.(\d{1,6})(?:-beta\.(\d{1,6}))?", re.ASCII)

log = logging.getLogger("infraledger.updates")


class CheckError(Exception):
    """GitHub could not be asked; the message says why."""


@dataclass(frozen=True)
class Release:
    version: str
    notes: str
    # The day it came out, or empty.
    published: str

    @property
    def beta(self) -> bool:
        return is_beta(self.version)

    @property
    def url(self) -> str:
        return f"{REPOSITORY}/releases/tag/v{self.version}"


def order(version: str) -> tuple[int, ...] | None:
    """What versions are sorted by, or None if it is not one. A release comes after its betas."""
    match = _VERSION.fullmatch(version)
    if not match:
        return None
    *numbers, beta = match.groups()
    return (*map(int, numbers), beta is None, int(beta or 0))


def is_beta(version: str) -> bool:
    return "-beta." in version


# ---- asking GitHub ----


def _fetch() -> Any:
    headers = {"Accept": "application/vnd.github+json", "User-Agent": "InfraLedger"}
    until = time.monotonic() + _LONGEST
    body = b""
    try:
        with (
            httpx.Client(timeout=_SECONDS, headers=headers) as client,
            client.stream("GET", RELEASES) as answer,
        ):
            if answer.status_code in (403, 429):
                raise CheckError("GitHub answers no more questions from this address for now.")
            if answer.status_code != 200:
                raise CheckError(f"GitHub answered with error {answer.status_code}.")
            for chunk in answer.iter_bytes():
                body += chunk
                if len(body) > _MOST_BYTES or time.monotonic() > until:
                    raise CheckError("The answer of GitHub was too long.")
    except httpx.TimeoutException as exc:
        raise CheckError("GitHub did not answer in time.") from exc
    except httpx.HTTPError as exc:
        log.info("asking GitHub failed: %s", exc)
        raise CheckError("GitHub could not be reached.") from exc
    try:
        return json.loads(body)
    except (ValueError, RecursionError) as exc:
        raise CheckError("The answer of GitHub could not be read.") from exc


def newest() -> dict[str, dict[str, str]]:
    """The newest full release and the newest beta, of those that there are."""
    rows = _fetch()
    if not isinstance(rows, list):
        raise CheckError("The answer of GitHub could not be read.")
    best: dict[str, tuple[tuple[int, ...], dict[str, str]]] = {}
    for row in rows:
        if not isinstance(row, dict) or row.get("draft"):
            continue
        version = str(row.get("tag_name") or "").removeprefix("v")
        rank = order(version)
        if rank is None:
            continue
        kind = "beta" if is_beta(version) else "release"
        if kind in best and best[kind][0] >= rank:
            continue
        # PostgreSQL cannot store a NUL character in text.
        notes = str(row.get("body") or "").replace("\x00", "")[:_MOST_NOTES]
        day = re.match(r"\d{4}-\d\d-\d\d", str(row.get("published_at") or ""), re.ASCII)
        found = {"version": version, "notes": notes, "published": day[0] if day else ""}
        best[kind] = rank, found
    return {kind: found for kind, (_, found) in best.items()}


# ---- once a day ----


def claim(db: Session) -> bool:
    """Whether it is time to ask. If so, the next time is a day later, however this one goes."""
    now = utcnow()
    due = or_(UpdateCheck.checked_at.is_(None), UpdateCheck.checked_at <= now - EVERY)
    asked = insert(UpdateCheck).values(id=1, checked_at=now)
    asked = asked.on_conflict_do_update(
        index_elements=[UpdateCheck.id],
        set_={"checked_at": now},
        where=UpdateCheck.enabled & due,
    )
    return db.scalar(asked.returning(UpdateCheck.id)) is not None


def check(engine: Engine) -> None:
    """Asks GitHub, and remembers the answer. What was known stays when it does not work."""
    try:
        outcome: dict[str, Any] = {"found": newest(), "error": ""}
    except CheckError as exc:
        log.warning("looking for a new version failed: %s", exc)
        outcome = {"error": str(exc)}
    except Exception:
        log.exception("looking for a new version failed")
        outcome = {"error": "Something went wrong. The log of the worker says what."}
    with Session(engine) as db:
        # Not if it was turned off meanwhile.
        db.execute(update(UpdateCheck).where(UpdateCheck.enabled).values(outcome))
        db.commit()


def start_if_due(engine: Engine) -> None:
    """On a thread of its own, so nothing waits for GitHub."""
    with Session(engine) as db:
        due = claim(db)
        db.commit()
    if due:
        threading.Thread(target=check, args=(engine,), daemon=True).start()


# ---- what an admin sees ----


def state(db: Session) -> UpdateCheck:
    return db.get(UpdateCheck, 1) or UpdateCheck(
        id=1, enabled=True, betas=None, checked_at=None, error="", found={}
    )


def with_betas(now: UpdateCheck) -> bool:
    """Until somebody chooses, only for those who run a beta."""
    return is_beta(__version__) if now.betas is None else now.betas


def on_offer(now: UpdateCheck) -> Release | None:
    """The newest version, if that is newer than this one."""
    kinds = ("release", "beta") if with_betas(now) else ("release",)
    found = [Release(**now.found[kind]) for kind in kinds if kind in now.found]
    best = max(found, key=lambda one: order(one.version) or (), default=None)
    ours = order(__version__)
    if best is None or ours is None or (order(best.version) or ()) <= ours:
        return None
    return best


def choose(db: Session, *, enabled: bool, betas: bool) -> bool:
    """Whether to look, and for what. False if that is how it was."""
    now = state(db)
    if (now.enabled, with_betas(now)) == (enabled, betas):
        return False
    new: dict[str, Any] = {"enabled": enabled, "betas": betas}
    if enabled != now.enabled:
        # Off: nothing old stays on the page. On: the worker asks at its next round.
        new |= {"checked_at": None, "error": "", "found": {}}
    db.execute(
        insert(UpdateCheck)
        .values(id=1, **new)
        .on_conflict_do_update(index_elements=[UpdateCheck.id], set_=new)
    )
    return True
