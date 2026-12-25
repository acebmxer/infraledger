"""Stored logins, for admins. A saved secret is never sent back to a browser."""

from __future__ import annotations

import uuid

from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import Response
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app import audit, credentials
from app.credentials import KINDS, CredentialError
from app.dependencies import Admin, AppSettings, CheckedForm, Db, page, redirect
from app.models import Credential
from app.security import client_ip

router = APIRouter(prefix="/logins")


def _load(db: Session, login_id: uuid.UUID) -> Credential:
    row = db.get(Credential, login_id)
    if row is None:
        raise HTTPException(404)
    return row


def _may_refill(kind: str, form: dict[str, str]) -> dict[str, str]:
    """What a rejected form may show again: never a secret."""
    return {item.key: form.get(item.key, "") for item in KINDS[kind][1] if not item.secret}


@router.get("")
def logins(request: Request, db: Db, settings: AppSettings, caller: Admin) -> Response:
    rows = db.scalars(select(Credential).order_by(func.lower(Credential.name))).all()
    unreadable = {row.id for row in rows if not credentials.readable(row, settings.secret_key)}
    return page(request, "logins.html", caller, rows=rows, kinds=KINDS, unreadable=unreadable)


@router.get("/new")
def new(request: Request, caller: Admin, kind: str = "password") -> Response:
    if kind not in KINDS:
        raise HTTPException(404)
    return page(
        request, "login_edit.html", caller, row=None, kind=kind, kinds=KINDS, name="", filled={}
    )


@router.post("/new")
def add(
    request: Request, db: Db, settings: AppSettings, caller: Admin, form: CheckedForm
) -> Response:
    kind, name = form.get("kind", ""), form.get("name", "")
    if kind not in KINDS:
        raise HTTPException(400)
    try:
        row = credentials.create(
            db, kind, name, form, secret_key=settings.secret_key, by=caller.name
        )
    except CredentialError as exc:
        db.rollback()
        return page(
            request,
            "login_edit.html",
            caller,
            row=None,
            kind=kind,
            kinds=KINDS,
            name=name,
            filled=_may_refill(kind, form),
            error=str(exc),
            status=400,
        )
    audit.record(
        db, "stored login added", username=caller.name, ip=client_ip(request), detail=row.name
    )
    db.commit()
    return redirect("/logins")


@router.get("/{login_id}")
def edit_form(
    request: Request, db: Db, settings: AppSettings, caller: Admin, login_id: uuid.UUID
) -> Response:
    row = _load(db, login_id)
    return page(
        request,
        "login_edit.html",
        caller,
        row=row,
        kind=row.kind,
        kinds=KINDS,
        name=row.name,
        filled=row.public,
        unreadable=not credentials.readable(row, settings.secret_key),
    )


@router.post("/{login_id}")
def edit(
    request: Request,
    db: Db,
    settings: AppSettings,
    caller: Admin,
    form: CheckedForm,
    login_id: uuid.UUID,
) -> Response:
    row = _load(db, login_id)
    name = form.get("name", "")
    try:
        credentials.update(db, row, name, form, secret_key=settings.secret_key, by=caller.name)
    except CredentialError as exc:
        db.rollback()
        return page(
            request,
            "login_edit.html",
            caller,
            row=row,
            kind=row.kind,
            kinds=KINDS,
            name=name,
            filled=_may_refill(row.kind, form),
            unreadable=not credentials.readable(row, settings.secret_key),
            error=str(exc),
            status=400,
        )
    audit.record(
        db, "stored login changed", username=caller.name, ip=client_ip(request), detail=row.name
    )
    db.commit()
    return redirect("/logins")


@router.get("/{login_id}/delete")
def confirm_delete(request: Request, db: Db, caller: Admin, login_id: uuid.UUID) -> Response:
    return page(request, "login_delete.html", caller, row=_load(db, login_id))


@router.post("/{login_id}/delete")
def delete(
    request: Request, db: Db, caller: Admin, form: CheckedForm, login_id: uuid.UUID
) -> Response:
    row = _load(db, login_id)
    try:
        credentials.delete(db, row)
    except CredentialError as exc:
        db.rollback()
        return page(request, "login_delete.html", caller, row=row, error=str(exc), status=400)
    audit.record(
        db, "stored login deleted", username=caller.name, ip=client_ip(request), detail=row.name
    )
    db.commit()
    return redirect("/logins")
