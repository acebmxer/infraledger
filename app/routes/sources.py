"""Sources: everyone sees how they are doing, editors sync, admins set them up."""

from __future__ import annotations

from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import Response
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app import audit, sources, sync
from app.assets import Actor
from app.collectors import tls
from app.collectors.base import CollectorError
from app.dependencies import (
    Admin,
    AppSettings,
    Caller,
    CheckedForm,
    Db,
    Editor,
    RowId,
    Viewer,
    page,
    redirect,
)
from app.fields import KINDS as ASSET_KINDS
from app.models import Credential, Source, SourceRecord, SyncRun
from app.security import client_ip
from app.sources import INTERVALS, KINDS, SourceError

router = APIRouter(prefix="/sources")

_RUNS = 15


def _load(db: Session, source_id: int) -> Source:
    source = db.get(Source, source_id)
    if source is None:
        raise HTTPException(404)
    return source


def _note(db: Session, request: Request, caller: Caller, event: str, source: Source) -> None:
    audit.record(db, event, username=caller.name, ip=client_ip(request), detail=source.name)


# ---- looking ----


@router.get("")
def source_list(request: Request, db: Db, caller: Viewer) -> Response:
    rows = [
        (source, sources.last_run(db, source), sources.problems(db, source))
        for source in db.scalars(select(Source).order_by(func.lower(Source.name)))
    ]
    return page(request, "sources.html", caller, rows=rows, kinds=KINDS)


def _show(
    request: Request, db: Session, caller: Caller, source: Source, *, status: int = 200, **extra
) -> Response:
    runs = db.scalars(
        select(SyncRun)
        .where(SyncRun.source_id == source.id)
        .order_by(SyncRun.id.desc())
        .limit(_RUNS)
    ).all()
    jobs = db.scalars(
        select(SourceRecord)
        .where(SourceRecord.source_id == source.id, SourceRecord.asset_id.is_(None))
        .order_by(SourceRecord.id)
    ).all()
    return page(
        request,
        "source.html",
        caller,
        source=source,
        kind=KINDS[source.kind],
        interval=INTERVALS[source.settings["interval_minutes"]],
        login=db.get(Credential, source.credential_id),
        certificate=(
            tls.describe(source.settings["certificate"])
            if source.settings.get("certificate")
            else None
        ),
        expires=sources.token_expires(source),
        runs=runs,
        busy=any(run.state in ("queued", "running") for run in runs),
        problems=sources.problems(db, source),
        waiting=sync.waiting(db, source.id),
        jobs=[job for job in jobs if job.raw.get("kind") == "backup_job"],
        asset_kinds=ASSET_KINDS,
        may_delete=not sources.has_records(db, source),
        status=status,
        **extra,
    )


# ---- setting up ----


def _form(
    request: Request,
    db: Session,
    caller: Caller,
    kind: str,
    source: Source | None,
    filled: dict,
    *,
    status: int = 200,
    error: str | None = None,
) -> Response:
    logins = db.scalars(
        select(Credential)
        .where(Credential.kind == KINDS[kind].login)
        .order_by(func.lower(Credential.name))
    ).all()
    return page(
        request,
        "source_edit.html",
        caller,
        source=source,
        kind_key=kind,
        kind=KINDS[kind],
        logins=logins,
        intervals=INTERVALS,
        filled=filled,
        error=error,
        status=status,
    )


@router.get("/new")
def new(request: Request, db: Db, caller: Admin, kind: str = "xo") -> Response:
    if kind not in KINDS:
        raise HTTPException(404)
    return _form(request, db, caller, kind, None, {"interval_minutes": "60"})


@router.post("/new")
def add(request: Request, db: Db, caller: Admin, form: CheckedForm) -> Response:
    kind = form.get("kind", "")
    if kind not in KINDS:
        raise HTTPException(400)
    try:
        source = sources.create(db, kind, form)
    except SourceError as exc:
        db.rollback()
        return _form(request, db, caller, kind, None, form, error=str(exc), status=400)
    _note(db, request, caller, "source added", source)
    db.commit()
    # Straight to whether it works, where an unknown certificate can be looked at.
    return redirect(f"/sources/{source.id}/test")


@router.get("/{source_id}")
def source_page(request: Request, db: Db, caller: Viewer, source_id: RowId) -> Response:
    return _show(request, db, caller, _load(db, source_id))


@router.get("/{source_id}/edit")
def edit_form(request: Request, db: Db, caller: Admin, source_id: RowId) -> Response:
    source = _load(db, source_id)
    days = source.settings.get("retire_devices_after_days")
    filled = {
        "name": source.name,
        "url": source.settings["url"],
        "credential_id": str(source.credential_id),
        "interval_minutes": str(source.settings["interval_minutes"]),
        "retire_devices_after_days": str(days) if days else "",
    }
    return _form(request, db, caller, source.kind, source, filled)


@router.post("/{source_id}/edit")
def edit(request: Request, db: Db, caller: Admin, form: CheckedForm, source_id: RowId) -> Response:
    source = _load(db, source_id)
    before = (source.settings, source.credential_id)
    try:
        sources.update(db, source, form)
    except SourceError as exc:
        db.rollback()
        return _form(request, db, caller, source.kind, source, form, error=str(exc), status=400)
    _note(db, request, caller, "source changed", source)
    db.commit()
    if (source.settings, source.credential_id) == before:
        return redirect(f"/sources/{source.id}")
    return redirect(f"/sources/{source.id}/test")


@router.post("/{source_id}/enabled")
def enabled(request: Request, db: Db, caller: Admin, form: CheckedForm, source_id: RowId):
    source = _load(db, source_id)
    source.enabled = form.get("enabled") == "yes"
    if not source.enabled:
        source.live_since = None
    _note(db, request, caller, f"source turned {'on' if source.enabled else 'off'}", source)
    db.commit()
    return redirect(f"/sources/{source.id}")


@router.get("/{source_id}/delete")
def confirm_delete(request: Request, db: Db, caller: Admin, source_id: RowId) -> Response:
    return page(request, "source_delete.html", caller, source=_load(db, source_id))


@router.post("/{source_id}/delete")
def delete(
    request: Request, db: Db, caller: Admin, form: CheckedForm, source_id: RowId
) -> Response:
    source = _load(db, source_id)
    try:
        sources.delete(db, source)
    except SourceError as exc:
        db.rollback()
        return page(
            request, "source_delete.html", caller, source=source, error=str(exc), status=400
        )
    _note(db, request, caller, "source deleted", source)
    db.commit()
    return redirect("/sources")


# ---- testing the connection ----


@router.get("/{source_id}/test")
def test(
    request: Request, db: Db, settings: AppSettings, caller: Admin, source_id: RowId
) -> Response:
    """Tries it now, from this container. It only reads, like a sync."""
    source = _load(db, source_id)
    found, expires, error, offered = [], None, None, None
    try:
        with sources.open_client(db, source, settings) as client:
            found, expires = sources.collector(source).check(client)
    except CollectorError as exc:
        error = str(exc)
        if isinstance(exc, tls.NotTrusted):
            try:
                offered = tls.fetch(source.settings["url"])
            except CollectorError as problem:
                error = str(problem)
    return page(
        request,
        "source_test.html",
        caller,
        source=source,
        found=found,
        expires=expires,
        offered=offered,
        replaces=bool(source.settings.get("certificate")),
        error=None if offered else error,
        reason=error,
    )


@router.post("/{source_id}/trust")
def trust(request: Request, db: Db, caller: Admin, form: CheckedForm, source_id: RowId) -> Response:
    """Trust the certificate whose fingerprint the person was shown, and no other."""
    source = _load(db, source_id)
    error = "The server showed another certificate this time. Look at it again."
    try:
        offered = tls.fetch(source.settings["url"])
        if offered.fingerprint == form.get("fingerprint"):
            sources.trust(source, offered.pem)
            _note(db, request, caller, "source certificate trusted", source)
            db.commit()
            return redirect(f"/sources/{source.id}/test")
    except CollectorError as exc:
        error = str(exc)
    return _show(request, db, caller, source, error=error, status=400)


# ---- syncing ----


@router.post("/{source_id}/sync")
def sync_now(
    request: Request, db: Db, caller: Editor, form: CheckedForm, source_id: RowId
) -> Response:
    source = _load(db, source_id)
    if not source.enabled:
        error = "This source is turned off."
        return _show(request, db, caller, source, error=error, status=400)
    sync.request(db, source.id, "request", caller.name)
    db.commit()
    return redirect(f"/sources/{source.id}")


@router.post("/{source_id}/confirm")
def confirm(
    request: Request,
    db: Db,
    settings: AppSettings,
    caller: Editor,
    form: CheckedForm,
    source_id: RowId,
) -> Response:
    """Retire the missing things that were ticked."""
    source = _load(db, source_id)
    ticked = [
        int(key[4:])
        for key in form
        if key.startswith("row_") and key[4:].isascii() and key[4:].isdigit() and len(key) < 22
    ]
    if not ticked:
        error = "Tick what is really gone first."
        return _show(request, db, caller, source, error=error, status=400)
    sync.confirm_gone(db, source.id, ticked, Actor(caller.name), settings)
    db.commit()
    return redirect(f"/sources/{source.id}")
