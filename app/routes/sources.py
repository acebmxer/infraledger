"""Sources: everyone sees how they are doing, editors sync, admins set them up."""

from __future__ import annotations

import ipaddress
from collections.abc import Sequence
from typing import Annotated

from fastapi import APIRouter, HTTPException, Query, Request
from fastapi.responses import Response
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app import audit, credentials, sources, sync
from app.assets import Actor
from app.collectors.base import CollectorError
from app.collectors.tls import NotTrusted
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
from app.fields import PRIVATE_KINDS
from app.models import Asset, Credential, Source, SourceRecord, SyncRun
from app.security import client_ip
from app.sources import DIRECTORY_WAYS, INTERVALS, KINDS, SourceError

router = APIRouter(prefix="/sources")

_RUNS = 15
Short = Annotated[str, Query(max_length=300)]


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
    return page(request, "sources.html", caller, rows=rows, kinds=KINDS, address=sources.address)


def _show(
    request: Request, db: Session, caller: Caller, source: Source, *, status: int = 200, **extra
) -> Response:
    runs = db.scalars(
        select(SyncRun)
        .where(SyncRun.source_id == source.id)
        .order_by(SyncRun.id.desc())
        .limit(_RUNS)
    ).all()
    others = db.scalars(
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
        address=sources.address(source),
        login=db.get(Credential, source.credential_id) if source.credential_id else None,
        trusted=sources.trusted(source),
        expires=sources.token_expires(source),
        runs=runs,
        busy=any(run.state in ("queued", "running") for run in runs),
        problems=sources.problems(db, source),
        waiting=[
            row
            for row in sync.waiting(db, source.id)
            if caller.may("editor") or row.asset.kind not in PRIVATE_KINDS
        ],
        why_waiting=sync.why_waiting,
        jobs=[row for row in others if row.raw.get("kind") == "backup_job"],
        described=_described(db, source) if KINDS[source.kind].single else [],
        found=_found(db, others) if source.kind == "discovery" else None,
        asset_kinds=ASSET_KINDS,
        may_delete=not sources.has_records(db, source),
        status=status,
        **extra,
    )


def _described(db: Session, source: Source) -> list[Asset]:
    """What a source for one device has reported: more than one when it was replaced."""
    return list(
        db.scalars(
            select(Asset)
            .join(SourceRecord, SourceRecord.asset_id == Asset.id)
            .where(SourceRecord.source_id == source.id, Asset.status != "joined")
            .order_by(SourceRecord.last_seen_at.desc())
        )
    )


def _found(db: Session, records: Sequence[SourceRecord]) -> dict[str, list]:
    """What a network discovery found: ``new``, and ``known`` with the asset or the source
    that already has the address."""
    owners: dict[str, tuple[str, str]] = {}
    for source in db.scalars(select(Source).order_by(Source.id)):
        if host := source.settings.get("host"):
            owners[host] = (f"/sources/{source.id}", source.name)
    rows = db.execute(
        select(Asset.id, Asset.name, Asset.shown["ip_address"].astext).where(
            Asset.status == "active", Asset.shown.has_key("ip_address")
        )
    )
    for asset_id, name, addresses in rows:
        for one in addresses.split(", "):
            owners[one] = (f"/assets/{asset_id}", name)
    result: dict[str, list] = {"new": [], "known": []}
    for record in sorted(records, key=lambda row: ipaddress.ip_address(row.external_id)):
        facts = dict(record.raw["facts"])
        name = facts.get("Name", "")
        owner = owners.get(record.external_id) or owners.get(name.lower())
        result["known" if owner else "new"].append((record, name, facts.get("Ports", ""), owner))
    return result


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
        .where(Credential.kind.in_(KINDS[kind].logins))
        .order_by(func.lower(Credential.name))
    ).all()
    return page(
        request,
        "source_edit.html",
        caller,
        source=source,
        kind_key=kind,
        kind=KINDS[kind],
        kinds=KINDS,
        logins=logins,
        login_kinds={key: credentials.KINDS[key][0] for key in KINDS[kind].logins},
        intervals=INTERVALS,
        ways=DIRECTORY_WAYS,
        filled=filled,
        error=error,
        status=status,
    )


@router.get("/new")
def new(
    request: Request, db: Db, caller: Admin, kind: str = "xo", name: Short = "", address: Short = ""
) -> Response:
    if kind not in KINDS:
        raise HTTPException(404)
    filled = {"interval_minutes": str(KINDS[kind].interval), "name": name, "address": address}
    return _form(request, db, caller, kind, None, filled)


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
    days = {
        key: str(source.settings.get(key) or "")
        for key in ("retire_devices_after_days", "forget_people_after_days")
    }
    filled = {
        "name": source.name,
        # One of these is the field that this kind of source has.
        **dict.fromkeys(("url", "address", "ranges"), sources.address(source)),
        "credential_id": str(source.credential_id),
        "interval_minutes": str(source.settings["interval_minutes"]),
        "secure": source.settings.get("secure", ""),
        **days,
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
        if isinstance(exc, NotTrusted):
            try:
                offered = sources.offer(source)
            except CollectorError as problem:
                error = str(problem)
    return page(
        request,
        "source_test.html",
        caller,
        source=source,
        kind=KINDS[source.kind],
        address=sources.address(source),
        found=found,
        expires=expires,
        offered=offered,
        replaces=bool(offered and source.settings.get(offered.key)),
        error=None if offered else error,
        reason=error,
    )


@router.post("/{source_id}/trust")
def trust(request: Request, db: Db, caller: Admin, form: CheckedForm, source_id: RowId) -> Response:
    """Trust the certificate or host key whose fingerprint the person was shown, and no
    other."""
    source = _load(db, source_id)
    if source.kind not in ("xo", "ssh", "ad"):
        raise HTTPException(404)
    what = "host key" if source.kind == "ssh" else "certificate"
    error = f"The server showed another {what} this time. Look at it again."
    try:
        offered = sources.offer(source)
        if offered.fingerprint == form.get("fingerprint"):
            sources.trust(source, offered)
            _note(db, request, caller, f"source {what} trusted", source)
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
