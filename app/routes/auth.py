"""Signing in and out."""

from __future__ import annotations

from fastapi import APIRouter, Request
from fastapi.responses import Response
from sqlalchemy.orm import Session

from app import audit
from app.config import Settings
from app.dependencies import (
    AppSettings,
    CheckedForm,
    Db,
    MaybeCaller,
    OpenForm,
    Viewer,
    page,
    redirect,
    safe_next,
)
from app.models import User
from app.security import (
    SESSION_COOKIE,
    client_ip,
    create_session,
    end_session,
    start_attempt,
    take_back,
)
from app.users import authenticate

router = APIRouter()


def signed_in(db: Session, user: User, settings: Settings, next_url: str) -> Response:
    """Start a session and send the browser on with its cookie. The caller commits."""
    response = redirect(next_url)
    response.set_cookie(
        SESSION_COOKIE,
        create_session(db, user, settings),
        max_age=settings.session_max_hours * 3600,
        httponly=True,
        samesite="lax",
        secure=settings.secure_cookies,
        path="/",
    )
    return response


@router.get("/login")
def login_form(request: Request, caller: MaybeCaller, next: str = "/") -> Response:
    if request.app.state.setup_code is not None:
        return redirect("/setup")
    if caller:
        return redirect(safe_next(next))
    return page(request, "login.html", next_url=safe_next(next), username="")


@router.post("/login")
def login_submit(request: Request, db: Db, settings: AppSettings, form: OpenForm) -> Response:
    ip = client_ip(request)
    username = form.get("username", "").strip()
    next_url = safe_next(form.get("next", "/"))

    def again(message: str, status: int) -> Response:
        return page(
            request,
            "login.html",
            next_url=next_url,
            username=username,
            error=message,
            status=status,
        )

    attempt = start_attempt(db, ip, settings)
    if attempt is None:
        audit.record(db, "sign-in blocked", username=username, ip=ip, detail="too many tries")
        db.commit()
        minutes = settings.login_lockout_minutes
        return again(f"Too many failed tries. Wait {minutes} minutes and try again.", 429)
    user = authenticate(db, username, form.get("password", ""))
    if user is None:
        audit.record(db, "sign-in failed", username=username, ip=ip)
        db.commit()
        return again("Wrong username or password, or the account is disabled.", 401)
    take_back(db, attempt)
    audit.record(db, "signed in", username=user.username, ip=ip)
    response = signed_in(db, user, settings, next_url)
    db.commit()
    return response


@router.post("/logout")
def logout(request: Request, db: Db, caller: Viewer, form: CheckedForm) -> Response:
    end_session(db, caller.token)
    audit.record(db, "signed out", username=caller.name, ip=client_ip(request))
    db.commit()
    response = redirect("/login")
    response.delete_cookie(SESSION_COOKIE, path="/")
    return response
