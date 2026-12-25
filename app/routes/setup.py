"""The first account. Open only while there are none, and only with the setup
code from the web container's log, so nobody else on the network can take it."""

from __future__ import annotations

import hmac

from fastapi import APIRouter, Request
from fastapi.responses import Response
from sqlalchemy import exists, select, text

from app import audit, zone
from app.dependencies import AppSettings, Db, OpenForm, page, redirect
from app.models import User
from app.routes.auth import signed_in
from app.security import client_ip, start_attempt, take_back
from app.users import UserError, create_user

router = APIRouter()

# Any fixed number: whoever holds this lock is the one making the first account.
_SETUP_LOCK = 4_917_236_052


@router.get("/setup")
def setup_form(request: Request, settings: AppSettings) -> Response:
    if request.app.state.setup_code is None:
        return redirect("/")
    current = settings.timezone.key
    zones, suggest = zone.groups(current), current == "UTC"
    return page(request, "setup.html", username="", zones=zones, chosen=current, suggest=suggest)


@router.post("/setup")
def setup_submit(request: Request, db: Db, settings: AppSettings, form: OpenForm) -> Response:
    code = request.app.state.setup_code
    if code is None:
        return redirect("/")
    ip = client_ip(request)
    username = form.get("username", "").strip()
    before = settings.timezone.key
    name = form.get("timezone") or before

    def again(message: str, status: int) -> Response:
        db.rollback()
        return page(
            request,
            "setup.html",
            username=username,
            zones=zone.groups(before),
            chosen=name if name in zone.names() else before,
            suggest=False,
            error=message,
            status=status,
        )

    attempt = start_attempt(db, ip, settings)
    if attempt is None:
        minutes = settings.login_lockout_minutes
        return again(f"Too many tries. Wait {minutes} minutes and try again.", 429)
    if not hmac.compare_digest(form.get("code", "").strip().encode(), code.encode()):
        return again("That is not the setup code. The newest one is in the web log.", 401)
    db.execute(text("SELECT pg_advisory_xact_lock(:key)"), {"key": _SETUP_LOCK})
    if db.scalar(select(exists().where(User.id.is_not(None)))):
        request.app.state.setup_code = None
        return redirect("/")
    # The code was right, so mistakes in the rest of the form do not count.
    take_back(db, attempt)
    try:
        zone.check(name, before)
        user = create_user(
            db, username, form.get("password", ""), form.get("password_again", ""), "admin"
        )
    except (UserError, zone.ZoneError) as exc:
        db.commit()
        return again(str(exc), 400)
    # Left as it was, INFRALEDGER_TIMEZONE stays in charge.
    if name != before:
        zone.keep(db, name)
    audit.record(db, "first account made", username=user.username, ip=ip)
    response = signed_in(db, user, settings, "/")
    db.commit()
    request.app.state.setup_code = None
    request.app.state.settings = zone.applied(db, settings)
    return response
