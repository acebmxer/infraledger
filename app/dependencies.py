"""What every page uses: who is asking, the submitted form, and rendering."""

from __future__ import annotations

import datetime as dt
import hmac
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import Annotated, Any
from urllib.parse import parse_qsl

from fastapi import Depends, HTTPException, Request
from fastapi import Path as PathParameter
from fastapi.responses import RedirectResponse, Response
from fastapi.templating import Jinja2Templates
from sqlalchemy import exists, select
from sqlalchemy.orm import Session

from app import __version__, happened, updates
from app.config import Settings
from app.fields import KINDS, LISTED_PARTS, PRIVATE_KINDS, SETUP_PARTS, Kind
from app.models import Change, Source, User
from app.security import SESSION_COOKIE, csrf_token, session_user, today
from app.users import role_allows

STATIC_DIR = Path(__file__).parent / "static"
THEME_COOKIE = "infraledger_theme"
THEMES = {"light": "Light", "dark": "Dark", "system": "System"}

_MAX_FORM_BYTES = 256 * 1024
_MAX_FORM_FIELDS = 200

templates = Jinja2Templates(directory=Path(__file__).parent / "templates")


class RedirectToLogin(Exception):
    def __init__(self, next_url: str) -> None:
        self.next_url = next_url


class JoinedElsewhere(Exception):
    """The asset turned out to be the same as another one, which has its page."""

    def __init__(self, asset_id: int) -> None:
        self.asset_id = asset_id


class Forbidden(Exception):
    """Signed in, but the role does not allow this."""

    def __init__(self, user: User, needed: str) -> None:
        self.user = user
        self.needed = needed


class CsrfFailed(Exception):
    """A form came from another site, or from before the last sign-in."""


# ---- database ----


def _db(request: Request) -> Iterator[Session]:
    with request.app.state.sessions() as session:
        yield session


Db = Annotated[Session, Depends(_db)]


def _settings(request: Request) -> Settings:
    return request.app.state.settings


AppSettings = Annotated[Settings, Depends(_settings)]

RowId = Annotated[int, PathParameter(ge=1, le=2**63 - 1)]


# ---- who is asking ----


@dataclass(frozen=True)
class Caller:
    user: User
    token: str
    csrf: str
    # Whether the menu has the part for what is read from a directory.
    directory: bool = False
    # The newer version that is out, for an admin.
    update: str = ""

    @property
    def name(self) -> str:
        return self.user.username

    def may(self, role: str) -> bool:
        return role_allows(self.user.role, role)

    @property
    def kinds(self) -> dict[str, Kind]:
        """The kinds of asset that this person can look at."""
        return {
            key: kind
            for key, kind in KINDS.items()
            if (self.directory or not kind.directory)
            and (self.may("editor") or key not in PRIVATE_KINDS)
        }


def optional_caller(request: Request, db: Db) -> Caller | None:
    token = request.cookies.get(SESSION_COOKIE)
    if not token:
        return None
    settings = request.app.state.settings
    user = session_user(db, token, settings)
    if user is None:
        return None
    directory = db.scalar(select(exists().where(Source.kind == "ad")))
    offer = updates.on_offer(updates.state(db)) if role_allows(user.role, "admin") else None
    return Caller(
        user,
        token,
        csrf_token(token, settings),
        bool(directory),
        offer.version if offer else "",
    )


MaybeCaller = Annotated[Caller | None, Depends(optional_caller)]


def _require(role: str) -> Callable[[Request, MaybeCaller], Caller]:
    def check(request: Request, caller: MaybeCaller) -> Caller:
        if caller is None:
            query = f"?{request.url.query}" if request.url.query else ""
            # A form's own address cannot be opened after signing in.
            raise RedirectToLogin(request.url.path + query if request.method == "GET" else "/")
        if not caller.may(role):
            raise Forbidden(caller.user, role)
        return caller

    return check


Viewer = Annotated[Caller, Depends(_require("viewer"))]
Editor = Annotated[Caller, Depends(_require("editor"))]
Admin = Annotated[Caller, Depends(_require("admin"))]


# ---- submitted forms ----


async def _read_form(request: Request) -> dict[str, str]:
    """The submitted form. Read here rather than with FastAPI's Form(), whose answer
    to a missing field repeats what was typed, passwords included."""
    if request.headers.get("sec-fetch-site", "same-origin") not in ("same-origin", "none"):
        raise CsrfFailed
    kind = request.headers.get("content-type", "").partition(";")[0].strip().lower()
    if kind != "application/x-www-form-urlencoded":
        raise HTTPException(415)
    body = b""
    async for chunk in request.stream():
        body += chunk
        if len(body) > _MAX_FORM_BYTES:
            raise HTTPException(413)
    try:
        pairs = parse_qsl(
            body.decode("ascii"),
            keep_blank_values=True,
            errors="strict",
            max_num_fields=_MAX_FORM_FIELDS,
        )
    except ValueError as exc:
        raise HTTPException(400) from exc
    # PostgreSQL cannot store a NUL character in text.
    return {key: value.replace("\x00", "") for key, value in pairs}


OpenForm = Annotated[dict[str, str], Depends(_read_form)]


def _checked_form(form: OpenForm, caller: MaybeCaller) -> dict[str, str]:
    given = form.pop("csrf", "").encode()
    if caller is None or not hmac.compare_digest(given, caller.csrf.encode()):
        raise CsrfFailed
    return form


def asked_here(request: Request, under: str) -> bool:
    """Whether a page of InfraLedger itself led here, one whose address starts with this. A
    browser tells, and no other site can change it, but not over plain HTTP: then nobody
    knows, so the answer is no. The address matters because a link from elsewhere can come by
    way of the sign-in page."""
    path = request.headers.get("referer", "").partition("://")[2].partition("/")[2]
    return request.headers.get("sec-fetch-site") == "same-origin" and f"/{path}".startswith(under)


# A signed-in person's form. Put it after the role in a route's arguments, so
# someone signed out is sent to sign in rather than told the form is too old.
CheckedForm = Annotated[dict[str, str], Depends(_checked_form)]


# ---- answers ----


def safe_next(url: str) -> str:
    """Only an address on this site; anything else becomes the front page."""
    if not url.startswith("/") or url.startswith("//") or "\\" in url or not url.isprintable():
        return "/"
    return url


def redirect(url: str) -> RedirectResponse:
    return RedirectResponse(url, status_code=303)


def theme_of(request: Request) -> str:
    chosen = request.cookies.get(THEME_COOKIE, "")
    return chosen if chosen in THEMES else "system"


def page(
    request: Request,
    template: str,
    caller: Caller | None = None,
    *,
    status: int = 200,
    **context: Any,
) -> Response:
    settings: Settings = request.app.state.settings

    def when(moment: dt.datetime) -> str:
        return moment.astimezone(settings.timezone).strftime("%Y-%m-%d %H:%M")

    context |= {
        "caller": caller,
        "csrf": caller.csrf if caller else "",
        "theme": theme_of(request),
        "themes": THEMES,
        "version": __version__,
        "when": when,
        "today": today(settings).isoformat(),
        "zone": settings.timezone.key,
        "change_words": change_words,
    }
    return templates.TemplateResponse(request, template, context, status_code=status)


def change_words(change: Change) -> str:
    """One history entry as a sentence, without who and when."""
    old, new = change.old_value or "empty", change.new_value or "empty"
    # These are not parts of the machine, but how it is set up.
    setup = change.subject.startswith(tuple(f"{LISTED_PARTS[kind]} " for kind in SETUP_PARTS))
    match change.action:
        case "created":
            return f"Added as {new}"
        case "retired":
            return f"Retired, removed on {new}"
        case "restored":
            return f"Put back in service on {new}"
        case "added":
            detail = f" ({change.new_value})" if change.new_value else ""
            return f"{change.subject} added{detail}"
        case "deleted":
            return f"{change.subject} deleted"
        case "changed" if not (change.old_value or change.new_value):
            return f"{change.subject} changed"
        case "changed" if change.subject == happened.POWER:
            return happened.switched(old, new)
        case "changed":
            return f"{change.subject}: {old} → {new}"
        case "part added":
            detail = f" ({change.new_value})" if change.new_value else ""
            if setup:
                return f"{change.subject} added{detail}"
            return f"Part added: {change.subject}{detail}"
        case "part removed" if setup:
            return f"{change.subject} removed on {new}"
        case "part removed":
            return f"Part removed: {change.subject}, on {new}"
        case "link added":
            return f"Link added: {change.subject.lower()} {new}"
        case "link removed":
            return f"Link removed: {change.subject.lower()} {old}"
        case "restarted":
            return f"Restarted, running since {new}"
        case "software":
            return happened.in_words(change.subject, new)
        case "joined":
            why = f" ({change.subject})" if change.subject else ""
            return f"Joined with {new}, which is the same thing{why}"
        case "separated":
            return f"Taken apart again from {new}, which is another thing"
    return f"{change.action} {change.subject}".strip()


async def security_headers(request: Request, call_next: Callable[[Request], Any]) -> Response:
    response = await call_next(request)
    headers = response.headers
    headers["Content-Security-Policy"] = (
        "default-src 'none'; style-src 'self'; script-src 'self'; img-src 'self'; "
        "connect-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'"
    )
    headers["X-Content-Type-Options"] = "nosniff"
    headers["X-Frame-Options"] = "DENY"
    headers["Referrer-Policy"] = "same-origin"
    if not request.url.path.startswith("/static/"):
        # A page holds the network's details: no copy stays in a browser or proxy.
        headers["Cache-Control"] = "no-store"
    else:
        headers["Cache-Control"] = "no-cache"
    return response
