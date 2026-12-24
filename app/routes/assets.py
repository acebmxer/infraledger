"""Assets: the list, one asset's page, and every form that changes it."""

from __future__ import annotations

from collections.abc import Callable
from typing import Annotated

from fastapi import APIRouter, HTTPException, Query, Request
from fastapi.responses import Response
from sqlalchemy import func, select
from sqlalchemy.orm import Session, joinedload

from app import assets as ledger
from app.assets import Actor, AssetError
from app.dependencies import (
    AppSettings,
    Caller,
    CheckedForm,
    Db,
    Editor,
    RowId,
    Viewer,
    page,
    redirect,
    today,
)
from app.fields import COMPONENT_KINDS, KINDS, LINK_KINDS, WITH_PARTS
from app.models import Asset, Change, Component, Relationship, SourceRecord
from app.paging import PageNumber, take_page

router = APIRouter(prefix="/assets")

STATUSES = {"active": "In service", "retired": "Retired", "all": "All"}
Short = Annotated[str, Query(max_length=200)]
_LINK_RESULTS = 25
_HISTORY_ON_PAGE = 100


def _contains(text: str) -> str:
    """A LIKE pattern for ``text`` anywhere, with its own % and _ taken literally."""
    for special in ("\\", "%", "_"):
        text = text.replace(special, "\\" + special)
    return f"%{text.replace(chr(0), '').strip().lower()}%"


def _load(db: Session, asset_id: int) -> Asset:
    asset = db.get(Asset, asset_id)
    if asset is None:
        raise HTTPException(404)
    return asset


def _load_locked(db: Session, asset_id: int) -> Asset:
    asset = ledger.lock(db, asset_id)
    if asset is None:
        raise HTTPException(404)
    return asset


def _load_part(db: Session, asset: Asset, part_id: int) -> Component:
    part = db.get(Component, part_id)
    if part is None or part.asset_id != asset.id:
        raise HTTPException(404)
    return part


# ---- looking ----


@router.get("")
def asset_list(
    request: Request,
    db: Db,
    caller: Viewer,
    kind: Short = "",
    status: Short = "active",
    q: Short = "",
    number: PageNumber = 1,
) -> Response:
    kind = kind if kind in KINDS else ""
    status = status if status in STATUSES else "active"
    query = select(Asset).order_by(func.lower(Asset.name), Asset.id)
    if kind:
        query = query.where(Asset.kind == kind)
    if status != "all":
        query = query.where(Asset.status == status)
    if q.strip():
        query = query.where(Asset.search_text.like(_contains(q), escape="\\"))
    return page(
        request,
        "assets.html",
        caller,
        found=take_page(db, query, number),
        kinds=KINDS,
        statuses=STATUSES,
        chosen={"kind": kind, "status": status, "q": q},
    )


def _show(
    request: Request, db: Session, caller: Caller, asset: Asset, *, status: int = 200, **extra
) -> Response:
    history = db.scalars(
        select(Change)
        .where(Change.asset_id == asset.id)
        .order_by(Change.id.desc())
        .limit(_HISTORY_ON_PAGE + 1)
    ).all()
    records = db.scalars(
        select(SourceRecord)
        .where(SourceRecord.asset_id == asset.id)
        .options(joinedload(SourceRecord.source))
        .order_by(SourceRecord.id)
    ).all()
    links = ledger.links_of(db, asset)
    return page(
        request,
        "asset.html",
        caller,
        asset=asset,
        kind=KINDS[asset.kind],
        records=records,
        origins=ledger.origins(asset) if records else {},
        links=[link for link in links if link[2].status == "active"],
        old_links=[link for link in links if link[2].status != "active"],
        with_parts=WITH_PARTS,
        part_kinds=COMPONENT_KINDS,
        history=history[:_HISTORY_ON_PAGE],
        more_history=len(history) > _HISTORY_ON_PAGE,
        status=status,
        **extra,
    )


@router.get("/new")
def new(request: Request, caller: Editor, kind: str = "device") -> Response:
    if kind not in KINDS:
        raise HTTPException(404)
    return page(
        request, "asset_edit.html", caller, asset=None, kind_key=kind, kinds=KINDS, filled={}
    )


@router.get("/{asset_id}")
def asset_page(request: Request, db: Db, caller: Viewer, asset_id: RowId) -> Response:
    return _show(request, db, caller, _load(db, asset_id))


@router.get("/{asset_id}/history")
def asset_history(
    request: Request, db: Db, caller: Viewer, asset_id: RowId, number: PageNumber = 1
) -> Response:
    asset = _load(db, asset_id)
    query = select(Change).where(Change.asset_id == asset.id).order_by(Change.id.desc())
    found = take_page(db, query, number)
    return page(request, "asset_history.html", caller, asset=asset, found=found, chosen={})


# ---- adding and editing ----


@router.post("/new")
def add(
    request: Request, db: Db, settings: AppSettings, caller: Editor, form: CheckedForm
) -> Response:
    kind = form.get("kind", "")
    if kind not in KINDS:
        raise HTTPException(400)
    try:
        asset = ledger.create(
            db,
            kind,
            form,
            Actor(caller.name),
            installed_on=form.get("installed_on", ""),
            today=today(settings),
        )
    except AssetError as exc:
        db.rollback()
        return page(
            request,
            "asset_edit.html",
            caller,
            asset=None,
            kind_key=kind,
            kinds=KINDS,
            filled=form,
            error=str(exc),
            status=400,
        )
    db.commit()
    return redirect(f"/assets/{asset.id}")


@router.get("/{asset_id}/edit")
def edit_form(request: Request, db: Db, caller: Editor, asset_id: RowId) -> Response:
    asset = _load(db, asset_id)
    return page(
        request,
        "asset_edit.html",
        caller,
        asset=asset,
        kind_key=asset.kind,
        kinds=KINDS,
        filled=asset.shown,
    )


@router.post("/{asset_id}/edit")
def edit(request: Request, db: Db, caller: Editor, form: CheckedForm, asset_id: RowId) -> Response:
    asset = _load_locked(db, asset_id)
    try:
        ledger.edit(db, asset, form, Actor(caller.name), revision=form.get("revision", ""))
    except AssetError as exc:
        db.rollback()
        conflict = isinstance(exc, ledger.EditConflict)
        return page(
            request,
            "asset_edit.html",
            caller,
            asset=asset,
            kind_key=asset.kind,
            kinds=KINDS,
            filled=asset.shown if conflict else form,
            error=str(exc),
            status=409 if conflict else 400,
        )
    db.commit()
    return redirect(f"/assets/{asset_id}")


@router.post("/{asset_id}/fields/{key}/drop")
def drop_own(
    request: Request, db: Db, caller: Editor, form: CheckedForm, asset_id: RowId, key: str
) -> Response:
    """Show a source's value again instead of a person's."""
    asset = _load_locked(db, asset_id)
    actor = Actor(caller.name)
    return _apply(request, db, caller, asset, lambda: ledger.drop_own(db, asset, key, actor))


def _apply(
    request: Request, db: Session, caller: Caller, asset: Asset, act: Callable[[], object]
) -> Response:
    """Make one change from the asset's own page; a refusal is shown on that page."""
    try:
        act()
    except AssetError as exc:
        db.rollback()
        return _show(request, db, caller, asset, error=str(exc), status=400)
    db.commit()
    return redirect(f"/assets/{asset.id}")


@router.post("/{asset_id}/retire")
def retire(
    request: Request,
    db: Db,
    settings: AppSettings,
    caller: Editor,
    form: CheckedForm,
    asset_id: RowId,
) -> Response:
    asset = _load_locked(db, asset_id)
    return _apply(
        request,
        db,
        caller,
        asset,
        lambda: ledger.retire(
            db,
            asset,
            Actor(caller.name),
            removed_on=form.get("removed_on", ""),
            today=today(settings),
        ),
    )


@router.post("/{asset_id}/restore")
def restore(
    request: Request,
    db: Db,
    settings: AppSettings,
    caller: Editor,
    form: CheckedForm,
    asset_id: RowId,
) -> Response:
    asset = _load_locked(db, asset_id)
    return _apply(
        request,
        db,
        caller,
        asset,
        lambda: ledger.restore(
            db,
            asset,
            Actor(caller.name),
            installed_on=form.get("installed_on", ""),
            today=today(settings),
        ),
    )


@router.post("/{asset_id}/dates/{period_id}")
def dates(
    request: Request,
    db: Db,
    settings: AppSettings,
    caller: Editor,
    form: CheckedForm,
    asset_id: RowId,
    period_id: RowId,
) -> Response:
    asset = _load_locked(db, asset_id)
    return _apply(
        request,
        db,
        caller,
        asset,
        lambda: ledger.correct_dates(
            db,
            asset,
            period_id,
            Actor(caller.name),
            installed_on=form.get("installed_on", ""),
            removed_on=form.get("removed_on", ""),
            today=today(settings),
        ),
    )


# ---- parts ----


def _part_page(
    request: Request,
    caller: Caller,
    asset: Asset,
    part: Component | None,
    filled: dict,
    *,
    status: int = 200,
    error: str | None = None,
) -> Response:
    return page(
        request,
        "part_edit.html",
        caller,
        asset=asset,
        part=part,
        filled=filled,
        part_kinds=COMPONENT_KINDS,
        error=error,
        status=status,
    )


def _part_filled(part: Component) -> dict[str, str]:
    return {
        "name": part.name,
        "model": part.model,
        "serial_number": part.serial_number,
        "details": part.details,
        "added_on": part.added_on.isoformat(),
        "removed_on": part.removed_on.isoformat() if part.removed_on else "",
    }


@router.get("/{asset_id}/parts/new")
def new_part(request: Request, db: Db, caller: Editor, asset_id: RowId) -> Response:
    asset = _load(db, asset_id)
    if asset.kind not in WITH_PARTS:
        raise HTTPException(404)
    return _part_page(request, caller, asset, None, {})


@router.post("/{asset_id}/parts/new")
def add_part(
    request: Request,
    db: Db,
    settings: AppSettings,
    caller: Editor,
    form: CheckedForm,
    asset_id: RowId,
) -> Response:
    asset = _load_locked(db, asset_id)
    try:
        ledger.add_component(db, asset, form, Actor(caller.name), today=today(settings))
    except AssetError as exc:
        db.rollback()
        return _part_page(request, caller, asset, None, form, error=str(exc), status=400)
    db.commit()
    return redirect(f"/assets/{asset_id}")


@router.get("/{asset_id}/parts/{part_id}")
def edit_part_form(
    request: Request, db: Db, caller: Editor, asset_id: RowId, part_id: RowId
) -> Response:
    asset = _load(db, asset_id)
    part = _load_part(db, asset, part_id)
    return _part_page(request, caller, asset, part, _part_filled(part))


@router.post("/{asset_id}/parts/{part_id}")
def edit_part(
    request: Request,
    db: Db,
    settings: AppSettings,
    caller: Editor,
    form: CheckedForm,
    asset_id: RowId,
    part_id: RowId,
) -> Response:
    asset = _load_locked(db, asset_id)
    part = _load_part(db, asset, part_id)
    try:
        ledger.edit_component(db, part, form, Actor(caller.name), today=today(settings))
    except AssetError as exc:
        db.rollback()
        return _part_page(request, caller, asset, part, form, error=str(exc), status=400)
    db.commit()
    return redirect(f"/assets/{asset_id}")


@router.post("/{asset_id}/parts/{part_id}/remove")
def remove_part(
    request: Request,
    db: Db,
    settings: AppSettings,
    caller: Editor,
    form: CheckedForm,
    asset_id: RowId,
    part_id: RowId,
) -> Response:
    asset = _load_locked(db, asset_id)
    part = _load_part(db, asset, part_id)
    try:
        ledger.remove_component(
            db,
            part,
            Actor(caller.name),
            removed_on=form.get("removed_on", ""),
            today=today(settings),
        )
    except AssetError as exc:
        db.rollback()
        filled = _part_filled(part)
        return _part_page(request, caller, asset, part, filled, error=str(exc), status=400)
    db.commit()
    return redirect(f"/assets/{asset_id}")


# ---- links ----


@router.get("/{asset_id}/links/new")
def new_link(
    request: Request, db: Db, caller: Editor, asset_id: RowId, kind: Short = "", q: Short = ""
) -> Response:
    asset = _load(db, asset_id)
    kind = kind if kind in LINK_KINDS else next(iter(LINK_KINDS))
    query = (
        select(Asset)
        .where(Asset.id != asset.id, Asset.status == "active")
        .order_by(func.lower(Asset.name), Asset.id)
        .limit(_LINK_RESULTS)
    )
    if q.strip():
        query = query.where(Asset.search_text.like(_contains(q), escape="\\"))
    return page(
        request,
        "link_new.html",
        caller,
        asset=asset,
        link_kinds=LINK_KINDS,
        kinds=KINDS,
        kind=kind,
        q=q,
        results=db.scalars(query).all(),
        limit=_LINK_RESULTS,
    )


def _lock_both(db: Session, first: int, second: int) -> tuple[Asset, Asset]:
    # Always in the same order, so two people linking the same pair cannot block each other.
    locked = {asset_id: _load_locked(db, asset_id) for asset_id in sorted({first, second})}
    return locked[first], locked[second]


@router.post("/{asset_id}/links/new")
def add_link(
    request: Request, db: Db, caller: Editor, form: CheckedForm, asset_id: RowId
) -> Response:
    raw = form.get("other", "")
    if not (raw.isascii() and raw.isdigit()) or len(raw) > 18:
        raise HTTPException(404)
    asset, other = _lock_both(db, asset_id, int(raw))
    kind, actor = form.get("kind", ""), Actor(caller.name)
    return _apply(
        request, db, caller, asset, lambda: ledger.add_link(db, asset, other, kind, actor)
    )


@router.post("/{asset_id}/links/{link_id}/remove")
def remove_link(
    request: Request, db: Db, caller: Editor, form: CheckedForm, asset_id: RowId, link_id: RowId
) -> Response:
    link: Relationship | None = db.get(Relationship, link_id)
    if link is None or asset_id not in (link.from_id, link.to_id):
        raise HTTPException(404)
    _lock_both(db, link.from_id, link.to_id)
    # Read again now nobody else can change it: another request may have removed it.
    link = db.get(Relationship, link_id, populate_existing=True)
    if link is None:
        raise HTTPException(404)
    asset = _load(db, asset_id)
    return _apply(
        request, db, caller, asset, lambda: ledger.remove_link(db, link, Actor(caller.name))
    )
