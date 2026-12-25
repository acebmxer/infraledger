"""Accounts, for admins."""

from __future__ import annotations

from collections.abc import Callable

from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import Response
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app import audit, mfa
from app.dependencies import Admin, Caller, CheckedForm, Db, RowId, page, redirect
from app.models import User
from app.security import client_ip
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


@router.get("")
def users(request: Request, db: Db, caller: Admin) -> Response:
    return _show(request, db, caller)


@router.post("")
def add(request: Request, db: Db, caller: Admin, form: CheckedForm) -> Response:
    username, role = form.get("username", "").strip(), form.get("role", "")
    try:
        user = create_user(
            db, username, form.get("password", ""), form.get("password_again", ""), role
        )
    except UserError as exc:
        db.rollback()
        filled = {"username": username, "role": role}
        return _show(request, db, caller, error=str(exc), filled=filled, status=400)
    detail = f"{user.username} ({role})"
    audit.record(db, "user added", username=caller.name, ip=client_ip(request), detail=detail)
    db.commit()
    return redirect("/users")


@router.post("/{user_id}/role")
def role(request: Request, db: Db, caller: Admin, form: CheckedForm, user_id: RowId) -> Response:
    user, new = _load(db, user_id), form.get("role", "")
    detail = f"{user.username}: {user.role} → {new}"
    act = lambda: set_role(db, user, new)  # noqa: E731
    return _change(request, db, caller, user, "role changed", detail, act)


@router.post("/{user_id}/disabled")
def disabled(
    request: Request, db: Db, caller: Admin, form: CheckedForm, user_id: RowId
) -> Response:
    user, off = _load(db, user_id), form.get("disabled") == "yes"
    event = "user disabled" if off else "user enabled"
    return _change(request, db, caller, user, event, "", lambda: set_disabled(db, user, off))


@router.post("/{user_id}/password")
def password(
    request: Request, db: Db, caller: Admin, form: CheckedForm, user_id: RowId
) -> Response:
    user = _load(db, user_id)
    new, again = form.get("password", ""), form.get("password_again", "")
    act = lambda: set_password(db, user, new, again)  # noqa: E731
    return _change(request, db, caller, user, "password changed", "", act)


@router.post("/{user_id}/mfa")
def mfa_off(request: Request, db: Db, caller: Admin, form: CheckedForm, user_id: RowId) -> Response:
    """For someone who lost their second factor and their recovery codes."""
    user = _load(db, user_id)
    return _change(request, db, caller, user, "MFA turned off", "", lambda: mfa.turn_off(db, user))


@router.get("/{user_id}/delete")
def confirm_delete(request: Request, db: Db, caller: Admin, user_id: RowId) -> Response:
    return page(request, "user_delete.html", caller, user=_load(db, user_id))


@router.post("/{user_id}/delete")
def delete(request: Request, db: Db, caller: Admin, form: CheckedForm, user_id: RowId) -> Response:
    user = _load(db, user_id)
    return _change(request, db, caller, user, "user deleted", "", lambda: delete_user(db, user))
