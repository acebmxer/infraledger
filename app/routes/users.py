"""Accounts, for admins."""

from __future__ import annotations

from collections.abc import Callable

from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import Response
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app import audit, mfa
from app.config import Settings
from app.dependencies import Admin, AppSettings, Caller, CheckedForm, Db, RowId, page, redirect
from app.models import User
from app.routes.account import CONFIRM_HINT, confirm_problem
from app.security import client_ip, confirmed
from app.users import (
    MIN_PASSWORD,
    ROLES,
    UserError,
    create_user,
    delete_user,
    set_disabled,
    set_password,
    set_role,
)

router = APIRouter(prefix="/users")


def _show(
    request: Request, db: Session, caller: Caller, *, status: int = 200, **extra: object
) -> Response:
    users = db.scalars(select(User).order_by(func.lower(User.username))).all()
    return page(
        request,
        "users.html",
        caller,
        users=users,
        with_mfa=mfa.users_with_mfa(db),
        roles=ROLES,
        min_password=MIN_PASSWORD,
        ask=not confirmed(db, caller.token),
        confirm_hint=CONFIRM_HINT,
        status=status,
        **extra,
    )


def _load(db: Session, user_id: int) -> User:
    user = db.get(User, user_id)
    if user is None:
        raise HTTPException(404)
    return user


def _change(
    request: Request,
    db: Session,
    caller: Caller,
    user: User,
    event: str,
    detail: str,
    act: Callable[[], None],
) -> Response:
    """Do one thing to someone else's account, and log it."""
    name = user.username
    try:
        if user.id == caller.user.id:
            raise UserError("Another admin has to do that to your own account.")
        act()
    except UserError as exc:
        db.rollback()
        return _show(request, db, caller, error=str(exc), status=400)
    audit.record(db, event, username=caller.name, ip=client_ip(request), detail=detail or name)
    db.commit()
    return redirect("/users")


def _confirm(
    request: Request,
    db: Session,
    settings: Settings,
    caller: Caller,
    form: dict[str, str],
    user: User,
    action: str,
    question: str,
    button: str,
    **sent: str,
) -> Response | None:
    """A page that asks for the admin's own password before this is done, or None when it needs
    no asking. Commits."""
    if user.id == caller.user.id:
        return None  # _change() refuses it
    problem = confirm_problem(request, db, settings, caller, form)
    if problem is None:
        return None
    return page(
        request,
        "user_confirm.html",
        caller,
        user=user,
        action=action,
        question=question,
        button=button,
        sent=sent,
        confirm_hint=CONFIRM_HINT,
        error=problem[0] if form.get("current") else None,
        status=problem[1],
    )


def _other_admin(caller: Caller, user: User) -> bool:
    """Whether disabling, enabling or deleting this account asks for the password. That of the
    admin who asks for it is refused anyway."""
    return user.role == "admin" and user.id != caller.user.id


@router.get("")
def users(request: Request, db: Db, caller: Admin) -> Response:
    return _show(request, db, caller)


@router.post("")
def add(
    request: Request, db: Db, settings: AppSettings, caller: Admin, form: CheckedForm
) -> Response:
    username, role = form.get("username", "").strip(), form.get("role", "")
    filled = {"username": username, "role": role}
    if role == "admin" and (problem := confirm_problem(request, db, settings, caller, form)):
        return _show(request, db, caller, error=problem[0], filled=filled, status=problem[1])
    try:
        user = create_user(
            db, username, form.get("password", ""), form.get("password_again", ""), role
        )
    except UserError as exc:
        db.rollback()
        return _show(request, db, caller, error=str(exc), filled=filled, status=400)
    detail = f"{user.username} ({role})"
    audit.record(db, "user added", username=caller.name, ip=client_ip(request), detail=detail)
    db.commit()
    return redirect("/users")


@router.post("/{user_id}/role")
def role(
    request: Request,
    db: Db,
    settings: AppSettings,
    caller: Admin,
    form: CheckedForm,
    user_id: RowId,
) -> Response:
    user, new = _load(db, user_id), form.get("role", "")
    if new in ROLES and new != user.role:
        question = f"Change the role of {user.username} to {new}?"
        asked = _confirm(
            request, db, settings, caller, form, user, "role", question, "Change it", role=new
        )
        if asked:
            return asked
    detail = f"{user.username}: {user.role} → {new}"
    act = lambda: set_role(db, user, new)  # noqa: E731
    return _change(request, db, caller, user, "role changed", detail, act)


@router.post("/{user_id}/disabled")
def disabled(
    request: Request,
    db: Db,
    settings: AppSettings,
    caller: Admin,
    form: CheckedForm,
    user_id: RowId,
) -> Response:
    user, off = _load(db, user_id), form.get("disabled") == "yes"
    if off != user.disabled and _other_admin(caller, user):
        button = "Disable" if off else "Enable"
        question = f"{button} {user.username}?"
        asked = _confirm(
            request,
            db,
            settings,
            caller,
            form,
            user,
            "disabled",
            question,
            button,
            disabled="yes" if off else "no",
        )
        if asked:
            return asked
    event = "user disabled" if off else "user enabled"
    return _change(request, db, caller, user, event, "", lambda: set_disabled(db, user, off))


@router.post("/{user_id}/password")
def password(
    request: Request,
    db: Db,
    settings: AppSettings,
    caller: Admin,
    form: CheckedForm,
    user_id: RowId,
) -> Response:
    user = _load(db, user_id)
    if user.id != caller.user.id and (
        problem := confirm_problem(request, db, settings, caller, form)
    ):
        return _show(request, db, caller, error=problem[0], status=problem[1])
    new, again = form.get("password", ""), form.get("password_again", "")
    act = lambda: set_password(db, user, new, again)  # noqa: E731
    return _change(request, db, caller, user, "password changed", "", act)


@router.post("/{user_id}/mfa")
def mfa_off(
    request: Request,
    db: Db,
    settings: AppSettings,
    caller: Admin,
    form: CheckedForm,
    user_id: RowId,
) -> Response:
    """For someone who lost their second factor and their recovery codes."""
    user = _load(db, user_id)
    question = f"Turn off MFA for {user.username}?"
    if asked := _confirm(request, db, settings, caller, form, user, "mfa", question, "Turn it off"):
        return asked
    return _change(request, db, caller, user, "MFA turned off", "", lambda: mfa.turn_off(db, user))


def _delete_page(
    request: Request, db: Session, caller: Caller, user: User, **extra: object
) -> Response:
    return page(
        request,
        "user_delete.html",
        caller,
        user=user,
        ask=_other_admin(caller, user) and not confirmed(db, caller.token),
        confirm_hint=CONFIRM_HINT,
        **extra,
    )


@router.get("/{user_id}/delete")
def confirm_delete(request: Request, db: Db, caller: Admin, user_id: RowId) -> Response:
    return _delete_page(request, db, caller, _load(db, user_id))


@router.post("/{user_id}/delete")
def delete(
    request: Request,
    db: Db,
    settings: AppSettings,
    caller: Admin,
    form: CheckedForm,
    user_id: RowId,
) -> Response:
    user = _load(db, user_id)
    if _other_admin(caller, user) and (
        problem := confirm_problem(request, db, settings, caller, form)
    ):
        return _delete_page(request, db, caller, user, error=problem[0], status=problem[1])
    return _change(request, db, caller, user, "user deleted", "", lambda: delete_user(db, user))
