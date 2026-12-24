"""A person's own password and colours."""

from __future__ import annotations

from fastapi import APIRouter, Request
from fastapi.responses import Response

from app import audit
from app.dependencies import (
    THEME_COOKIE,
    THEMES,
    AppSettings,
    CheckedForm,
    Db,
    Viewer,
    page,
    redirect,
    safe_next,
)
from app.security import client_ip, start_attempt, take_back, verify_password
from app.users import MAX_PASSWORD, MIN_PASSWORD, ROLES, UserError, set_password

router = APIRouter()


@router.get("/account")
def account(request: Request, caller: Viewer, done: str = "") -> Response:
    notice = "Your password is changed. Other browsers are signed out." if done else None
    return page(
        request, "account.html", caller, roles=ROLES, min_password=MIN_PASSWORD, notice=notice
    )


@router.post("/account/password")
def change_password(
    request: Request, db: Db, settings: AppSettings, caller: Viewer, form: CheckedForm
) -> Response:
    ip = client_ip(request)

    def again(message: str, status: int) -> Response:
        db.rollback()
        return page(
            request,
            "account.html",
            caller,
            roles=ROLES,
            min_password=MIN_PASSWORD,
            error=message,
            status=status,
        )

    # Counted like a sign-in: a browser left open must not allow endless guesses.
    attempt = start_attempt(db, ip, settings)
    if attempt is None:
        minutes = settings.login_lockout_minutes
        return again(f"Too many failed tries. Wait {minutes} minutes and try again.", 429)
    if not verify_password(form.get("current", "")[: MAX_PASSWORD + 1], caller.user.password_hash):
        return again("Your current password is not right.", 400)
    take_back(db, attempt)
    db.commit()
    try:
        set_password(
            db,
            caller.user,
            form.get("password", ""),
            form.get("password_again", ""),
            keep_session=caller.token,
        )
    except UserError as exc:
        return again(str(exc), 400)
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
