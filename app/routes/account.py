"""A person's own password and colours. Second factors are in app/routes/mfa.py."""

from __future__ import annotations

from fastapi import APIRouter, Request
from fastapi.responses import Response
from sqlalchemy.orm import Session

from app import audit, mfa
from app.config import Settings
from app.dependencies import (
    THEME_COOKIE,
    THEMES,
    AppSettings,
    Caller,
    CheckedForm,
    Db,
    Viewer,
    page,
    redirect,
    safe_next,
)
from app.security import (
    CONFIRMED_MINUTES,
    client_ip,
    confirm,
    confirmed,
    start_attempt,
    take_back,
    token_hash,
    verify_password,
)
from app.users import MAX_PASSWORD, MIN_PASSWORD, ROLES, UserError, set_password

router = APIRouter()

# What the page says after something was done, by the "done" in its address.
_NOTICES = {
    "1": "Your password is changed. Other browsers are signed out.",
    "2": "It is added. You can sign in with it from now on.",
    "3": "It is removed.",
}
# Beside the field for the password, where confirm_problem() asks for it.
CONFIRM_HINT = f"It is not asked again in this browser for {CONFIRMED_MINUTES} minutes."
_LATE = "That took too long, so nothing was added. Start again."


def show_account(request: Request, db: Session, caller: Caller, **extra: object) -> Response:
    return page(
        request,
        "account.html",
        caller,
        roles=ROLES,
        min_password=MIN_PASSWORD,
        factors=mfa.factors(db, caller.user),
        factor_kinds=mfa.KINDS,
        codes_left=mfa.recovery_codes_left(db, caller.user),
        **extra,
    )


def password_problem(
    request: Request, db: Session, settings: Settings, caller: Caller, form: dict[str, str]
) -> tuple[str, int] | None:
    """What is wrong with the current password that someone signed in has to give again, and
    the status to answer with. Commits.

    Counted like a sign-in, for the address and for the session: a browser left open must not
    allow endless guesses.
    """
    session = f"session {token_hash(caller.token)}"
    attempts = [start_attempt(db, who, settings) for who in (client_ip(request), session)]
    if None in attempts:
        # Not checked, so not a try.
        for attempt in filter(None, attempts):
            take_back(db, attempt)
        db.commit()
        minutes = settings.login_lockout_minutes
        return f"Too many failed tries. Wait {minutes} minutes and try again.", 429
    if not verify_password(form.get("current", "")[: MAX_PASSWORD + 1], caller.user.password_hash):
        return "Your current password is not right.", 400
    for attempt in filter(None, attempts):
        take_back(db, attempt)
    db.commit()
    return None


def confirm_problem(
    request: Request, db: Session, settings: Settings, caller: Caller, form: dict[str, str]
) -> tuple[str, int] | None:
    """Like password_problem(), but a right password then counts for a while in this browser, so
    that adding many devices asks once. Commits."""
    if confirmed(db, caller.token):
        return None
    if not form.get("current"):
        return "Type your current password as well.", 400  # not a try
    if problem := password_problem(request, db, settings, caller, form):
        return problem
    confirm(db, caller.token)
    db.commit()
    return None


@router.get("/account")
def account(request: Request, db: Db, caller: Viewer, done: str = "") -> Response:
    error = _LATE if done == "late" else None
    return show_account(request, db, caller, notice=_NOTICES.get(done), error=error)


@router.post("/account/password")
def change_password(
    request: Request, db: Db, settings: AppSettings, caller: Viewer, form: CheckedForm
) -> Response:
    if problem := password_problem(request, db, settings, caller, form):
        return show_account(request, db, caller, error=problem[0], status=problem[1])
    try:
        set_password(
            db,
            caller.user,
            form.get("password", ""),
            form.get("password_again", ""),
            keep_session=caller.token,
        )
    except UserError as exc:
        db.rollback()
        return show_account(request, db, caller, error=str(exc), status=400)
    ip = client_ip(request)
    audit.record(db, "password changed", username=caller.name, ip=ip, detail="own password")
    db.commit()
    return redirect("/account?done=1")


@router.post("/theme")
def choose_theme(
    request: Request, settings: AppSettings, caller: Viewer, form: CheckedForm
) -> Response:
    response = redirect(safe_next(form.get("next", "/")))
    if form.get("theme") in THEMES:
        response.set_cookie(
            THEME_COOKIE,
            form["theme"],
            max_age=365 * 24 * 3600,
            httponly=True,
            samesite="lax",
            secure=settings.secure_cookies,
        )
    return response
