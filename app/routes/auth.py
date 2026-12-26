"""Signing in and out."""

from __future__ import annotations

from urllib.parse import quote

from fastapi import APIRouter, Request
from fastapi.responses import Response
from sqlalchemy.orm import Session

from app import audit, mfa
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
from app.models import MfaStep, User
from app.security import (
    SESSION_COOKIE,
    client_ip,
    create_session,
    end_session,
    first_refusal,
    password_attempts_of,
    remember_browser,
    start_attempt,
    take_back,
)
from app.users import authenticate, find_user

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
    remember_browser(response, user, settings)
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
    minutes = settings.login_lockout_minutes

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
        if first_refusal(db, ip, settings):
            audit.record(db, "sign-in blocked", username=username, ip=ip, detail="too many tries")
            db.commit()
        return again(f"Too many failed tries. Wait {minutes} minutes and try again.", 429)
    who, most = password_attempts_of(request, username, find_user(db, username), settings)
    of_account = start_attempt(db, who, settings, most=most)
    if of_account is None:
        take_back(db, attempt)
        if first_refusal(db, who, settings):
            detail = "too many wrong passwords for this account"
            audit.record(db, "sign-in blocked", username=username, ip=ip, detail=detail)
        db.commit()
        return again(
            f"Too many failed tries for this account. Wait {minutes} minutes, or use a browser "
            "that you signed in with before.",
            429,
        )
    user = authenticate(db, username, form.get("password", ""))
    if user is None:
        audit.record(db, "sign-in failed", username=username, ip=ip)
        db.commit()
        return again("Wrong username or password, or the account is disabled.", 401)
    take_back(db, attempt)
    take_back(db, of_account)
    if mfa.factors(db, user):
        response = redirect(f"/login/second?next={quote(next_url, safe='/')}")
        response.set_cookie(
            mfa.SECOND_COOKIE,
            mfa.begin_sign_in(db, user),
            max_age=int(mfa.STEP_LIFE.total_seconds()),
            httponly=True,
            samesite="lax",
            secure=settings.secure_cookies,
            path="/login",
        )
        audit.record(db, "password right, MFA asked", username=user.username, ip=ip)
        db.commit()
        return response
    audit.record(db, "signed in", username=user.username, ip=ip)
    response = signed_in(db, user, settings, next_url)
    db.commit()
    return response


# ---- the second factor ----


def _second_page(
    request: Request, db: Session, step: MfaStep, next_url: str, **extra: object
) -> Response:
    """Asks for the second factor. Commits: a key is asked something new every time."""
    asked = mfa.keys_to_use(db, step)
    has_app = any(factor.kind == "app" for factor in mfa.factors(db, step.user))
    db.commit()
    return page(
        request, "login_second.html", asked=asked, has_app=has_app, next_url=next_url, **extra
    )


@router.get("/login/second")
def second_form(request: Request, db: Db, caller: MaybeCaller, next: str = "/") -> Response:
    next_url = safe_next(next)
    if caller:
        return redirect(next_url)
    step = mfa.begun(db, request.cookies.get(mfa.SECOND_COOKIE), "sign-in")
    if step is None:
        return redirect(f"/login?next={quote(next_url, safe='/')}")
    return _second_page(request, db, step, next_url)


@router.post("/login/second")
def second_submit(request: Request, db: Db, settings: AppSettings, form: OpenForm) -> Response:
    ip = client_ip(request)
    next_url = safe_next(form.get("next", "/"))
    step = mfa.begun(db, request.cookies.get(mfa.SECOND_COOKIE), "sign-in")
    if step is None:
        error = "That took too long. Sign in again."
        return page(request, "login.html", next_url=next_url, username="", error=error, status=401)
    user = step.user
    minutes = settings.login_lockout_minutes

    def again(message: str, status: int) -> Response:
        return _second_page(request, db, step, next_url, error=message, status=status)

    attempts = [start_attempt(db, ip, settings)]
    if attempts[0] is None:
        if first_refusal(db, ip, settings):
            audit.record(
                db,
                "sign-in blocked",
                username=user.username,
                ip=ip,
                detail="too many tries at MFA",
            )
        return again(f"Too many failed tries. Wait {minutes} minutes and try again.", 429)

    try:
        if "answer" in form:
            factor = mfa.check_key(db, step, form["answer"])
            how = f"with {factor.name}" if factor else ""
            wrong = "The key or passkey was not accepted. Try again."
        elif "recovery" in form:
            right = mfa.use_recovery_code(db, user, form["recovery"])
            left = mfa.recovery_codes_left(db, user)
            how = f"with a recovery code, {left} left" if right else ""
            wrong = "That is not one of your recovery codes, or it was used before."
        else:
            attempts.append(start_attempt(db, mfa.code_attempts_of(user), settings))
            if attempts[1] is None:
                take_back(db, attempts[0])
                if first_refusal(db, mfa.code_attempts_of(user), settings):
                    audit.record(
                        db,
                        "sign-in blocked",
                        username=user.username,
                        ip=ip,
                        detail="too many wrong codes for this account",
                    )
                return again(
                    f"Too many wrong codes for this account. Wait {minutes} minutes, or use "
                    "a recovery code or a key.",
                    429,
                )
            factor = mfa.check_app(db, user, form.get("code", ""), settings)
            how = f"with {factor.name}" if factor else ""
            wrong = "That code is not right, or it was used before. Type the newest one."
    except mfa.MfaError as exc:
        return again(str(exc), 400)
    if not how:
        audit.record(db, "sign-in failed", username=user.username, ip=ip, detail="wrong at MFA")
        return again(wrong, 401)
    if not mfa.finish(db, step):
        db.rollback()
        return redirect("/login")
    for attempt in attempts:
        take_back(db, attempt)
    audit.record(db, "signed in", username=user.username, ip=ip, detail=how)
    response = signed_in(db, user, settings, next_url)
    response.delete_cookie(mfa.SECOND_COOKIE, path="/login")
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
