"""A person's own second factors: adding and removing them, and recovery codes."""

from __future__ import annotations

from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import Response
from sqlalchemy.orm import Session

from app import audit, mfa
from app.crypto import DecryptionError
from app.dependencies import (
    AppSettings,
    Caller,
    CheckedForm,
    Db,
    RowId,
    Viewer,
    page,
    redirect,
)
from app.models import SecondFactor
from app.routes.account import password_problem, show_account
from app.security import client_ip

router = APIRouter(prefix="/account/mfa")


def _codes_page(request: Request, caller: Caller, codes: list[str], *, first: bool) -> Response:
    return page(request, "mfa_codes.html", caller, codes=codes, first=first)


def _added(request: Request, db: Session, caller: Caller, codes: list[str], what: str) -> Response:
    """The end of adding one. The caller has ended the step."""
    audit.record(db, "MFA added", username=caller.name, ip=client_ip(request), detail=what)
    db.commit()
    return _codes_page(request, caller, codes, first=True) if codes else redirect("/account?done=2")


# ---- an app ----


@router.post("/app")
def begin_app(
    request: Request, db: Db, settings: AppSettings, caller: Viewer, form: CheckedForm
) -> Response:
    if problem := password_problem(request, db, settings, caller, form):
        return show_account(request, db, caller, error=problem[0], status=problem[1])
    try:
        mfa.begin_app(db, caller.user, caller.token, settings)
    except mfa.MfaError as exc:
        return show_account(request, db, caller, error=str(exc), status=400)
    db.commit()
    return redirect("/account/mfa/app")


@router.get("/app")
def app_page(request: Request, db: Db, settings: AppSettings, caller: Viewer) -> Response:
    return _app_page(request, db, settings, caller)


def _app_page(
    request: Request,
    db: Session,
    settings: AppSettings,
    caller: Caller,
    *,
    status: int = 200,
    **extra: object,
) -> Response:
    step = mfa.begun(db, caller.token, "app")
    if step is None:
        return redirect("/account")
    try:
        secret = mfa.app_secret(step, settings)
    except DecryptionError:  # the key file was replaced a moment ago
        return redirect("/account")
    return page(
        request,
        "mfa_app.html",
        caller,
        qr=mfa.qr_code(mfa.app_address(caller.user, secret)),
        secret=" ".join(secret[at : at + 4] for at in range(0, len(secret), 4)),
        max_name=mfa.MAX_NAME,
        status=status,
        **extra,
    )


@router.post("/app/confirm")
def add_app(
    request: Request, db: Db, settings: AppSettings, caller: Viewer, form: CheckedForm
) -> Response:
    step = mfa.begun(db, caller.token, "app")
    if step is None:
        return redirect("/account?done=late")
    name = form.get("name", "")
    try:
        codes = mfa.add_app(
            db, step, form.get("code", ""), name, settings, keep_session=caller.token
        )
    except (mfa.MfaError, DecryptionError) as exc:
        db.rollback()
        return _app_page(request, db, settings, caller, error=str(exc), name=name, status=400)
    if not mfa.finish(db, step):
        db.rollback()
        return redirect("/account")
    return _added(request, db, caller, codes, "authenticator app")


# ---- a security key or passkey ----


@router.post("/key")
def begin_key(
    request: Request, db: Db, settings: AppSettings, caller: Viewer, form: CheckedForm
) -> Response:
    if problem := password_problem(request, db, settings, caller, form):
        return show_account(request, db, caller, error=problem[0], status=problem[1])
    try:
        mfa.begin_key(db, caller.user, caller.token)
    except mfa.MfaError as exc:
        return show_account(request, db, caller, error=str(exc), status=400)
    db.commit()
    return redirect("/account/mfa/key")


@router.get("/key")
def key_page(request: Request, db: Db, settings: AppSettings, caller: Viewer) -> Response:
    return _key_page(request, db, settings, caller)


def _key_page(
    request: Request,
    db: Session,
    settings: AppSettings,
    caller: Caller,
    *,
    status: int = 200,
    **extra: object,
) -> Response:
    step = mfa.begun(db, caller.token, "key")
    if step is None:
        return redirect("/account")
    asked = mfa.key_to_add(db, step, settings)
    db.commit()
    return page(
        request,
        "mfa_key.html",
        caller,
        asked={"options": asked},
        max_name=mfa.MAX_NAME,
        status=status,
        **extra,
    )


@router.post("/key/confirm")
def add_key(
    request: Request, db: Db, settings: AppSettings, caller: Viewer, form: CheckedForm
) -> Response:
    step = mfa.begun(db, caller.token, "key")
    if step is None:
        return redirect("/account?done=late")
    name = form.get("name", "")
    try:
        codes = mfa.add_key(db, step, form.get("answer", ""), name, keep_session=caller.token)
    except mfa.MfaError as exc:
        db.rollback()
        return _key_page(request, db, settings, caller, error=str(exc), name=name, status=400)
    if not mfa.finish(db, step):
        db.rollback()
        return redirect("/account")
    return _added(request, db, caller, codes, "security key or passkey")


# ---- recovery codes, removing, and "Not now" ----


@router.post("/codes")
def new_codes(
    request: Request, db: Db, settings: AppSettings, caller: Viewer, form: CheckedForm
) -> Response:
    if problem := password_problem(request, db, settings, caller, form):
        return show_account(request, db, caller, error=problem[0], status=problem[1])
    if not mfa.factors(db, caller.user):
        return redirect("/account")
    codes = mfa.new_recovery_codes(db, caller.user)
    audit.record(db, "recovery codes made", username=caller.name, ip=client_ip(request))
    db.commit()
    return _codes_page(request, caller, codes, first=False)


@router.post("/later")
def later(db: Db, caller: Viewer, form: CheckedForm) -> Response:
    caller.user.mfa_later = True
    db.commit()
    return redirect("/")


def _own(db: Session, caller: Caller, factor_id: int) -> SecondFactor:
    factor = db.get(SecondFactor, factor_id)
    if factor is None or factor.user_id != caller.user.id:
        raise HTTPException(404)
    return factor


def _remove_page(
    request: Request, db: Session, caller: Caller, factor: SecondFactor, **extra: object
) -> Response:
    last = len(mfa.factors(db, caller.user)) == 1
    return page(request, "mfa_remove.html", caller, factor=factor, last=last, **extra)


@router.get("/{factor_id}/remove")
def confirm_remove(request: Request, db: Db, caller: Viewer, factor_id: RowId) -> Response:
    return _remove_page(request, db, caller, _own(db, caller, factor_id))


@router.post("/{factor_id}/remove")
def remove(
    request: Request,
    db: Db,
    settings: AppSettings,
    caller: Viewer,
    form: CheckedForm,
    factor_id: RowId,
) -> Response:
    factor = _own(db, caller, factor_id)
    if problem := password_problem(request, db, settings, caller, form):
        return _remove_page(request, db, caller, factor, error=problem[0], status=problem[1])
    detail = mfa.KINDS[factor.kind].lower()
    if mfa.remove(db, caller.user, factor):
        detail += ", the last one: MFA is off"
    audit.record(db, "MFA removed", username=caller.name, ip=client_ip(request), detail=detail)
    db.commit()
    return redirect("/account?done=3")
