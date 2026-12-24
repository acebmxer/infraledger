"""Assets: the list, one asset's page, and every form that changes it."""

from __future__ import annotations

import re
from collections.abc import Callable, Sequence
from typing import Annotated

from fastapi import APIRouter, HTTPException, Query, Request
from fastapi.responses import Response
from sqlalchemy import func, select
from sqlalchemy.orm import Session, joinedload

from app import assets as ledger
from app import matching
from app.assets import Actor, AssetError
from app.dependencies import (
    AppSettings,
    Caller,
    CheckedForm,
    Db,
    Editor,
    JoinedElsewhere,
    RowId,
    Viewer,
    page,
    redirect,
    today,
)
from app.fields import COMPONENT_KINDS, KINDS, LINK_KINDS, WITH_PARTS
from app.models import (
    Asset,
    Change,
    Component,
    Identifier,
    Join,
    Relationship,
    Source,
    SourceRecord,
)
from app.paging import PageNumber, take_page

router = APIRouter(prefix="/assets")

STATUSES = {"active": "In service", "retired": "Retired", "all": "All"}
Short = Annotated[str, Query(max_length=200)]
_LINK_RESULTS = 25
_HISTORY_ON_PAGE = 100
_MAC = re.compile(r"[0-9a-f]{2}(:[0-9a-f]{2}){5}")


def _contains(text: str) -> str:
    """A LIKE pattern for ``text`` anywhere, with its own % and _ taken literally."""
    for special in ("\\", "%", "_"):
        text = text.replace(special, "\\" + special)
    return f"%{text.replace(chr(0), '').strip().lower()}%"


def _there(db: Session, asset: Asset | None) -> Asset:
    if asset is None:
        raise HTTPException(404)
    if asset.status == "joined":
        raise JoinedElsewhere(ledger.final(db, asset).id)
    return asset


def _load(db: Session, asset_id: int) -> Asset:
    return _there(db, db.get(Asset, asset_id))


def _load_locked(db: Session, asset_id: int) -> Asset:
    return _there(db, ledger.lock(db, asset_id))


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
    query = query.where(Asset.status != "joined")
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
    family = ledger.family(db, asset.id)
    history = db.scalars(
        select(Change)
        .where(Change.asset_id.in_(family))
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
    joins = db.scalars(
        select(Join)
        .where(Join.kept_id.in_(family), Join.undone_at.is_(None))
        .options(joinedload(Join.absorbed))
        .order_by(Join.id)
    ).all()
    retired_at = db.scalar(
        select(func.max(Change.at)).where(Change.asset_id.in_(family), Change.action == "retired")
    )
    parts, left_out = ledger.parts_to_show(asset)
    names = {record.source_id: record.source.name for record in records}
    return page(
        request,
        "asset.html",
        caller,
        asset=asset,
        kind=KINDS[asset.kind],
        records=records,
        # Only when seen after someone, or another source, said that it is gone.
        still_there={
            record.id
            for record in records
            if asset.status == "retired" and retired_at and record.last_seen_at > retired_at
        },
        origins=ledger.origins(asset) if records else {},
        several=len({record.source_id for record in records}) > 1,
        joins=joins,
        maybe=matching.open_pairs(db, asset.id),
        macs=_known_macs(db, asset, records),
        parts=parts,
        other_parts=[
            (COMPONENT_KINDS.get(kind, kind), ", ".join(sorted(_source_names(db, ids, names))))
            for kind, ids in sorted(left_out.items())
        ],
        links=[link for link in links if link[2].status == "active"],
        old_links=[link for link in links if link[2].status != "active"],
        with_parts=WITH_PARTS,
        part_kinds=COMPONENT_KINDS,
        history=history[:_HISTORY_ON_PAGE],
        more_history=len(history) > _HISTORY_ON_PAGE,
        status=status,
        **extra,
    )


def _source_names(db: Session, ids: set[int], known: dict[int, str]) -> set[str]:
    return {known.get(source_id) or db.get_one(Source, source_id).name for source_id in ids}


def _known_macs(
    db: Session, asset: Asset, records: Sequence[SourceRecord]
) -> dict[str, tuple[int, str]]:
    """Of the MAC addresses in what the sources list, whose they are, where one thing is
    known to have it."""
    seen = {
        cell
        for record in records
        for table in record.raw.get("tables", ())
        for row in table["rows"]
        for cell in row
        if _MAC.fullmatch(cell)
    }
    if not seen:
        return {}
    rows = db.execute(
        select(Identifier.value, Asset.id, Asset.name)
        .join(SourceRecord, SourceRecord.id == Identifier.source_record_id)
        .join(Asset, Asset.id == SourceRecord.asset_id)
        .where(Identifier.kind == "mac", Identifier.value.in_(seen))
        .where(Asset.status == "active")
        .distinct()
    )
    owners: dict[str, set[tuple[int, str]]] = {}
    for value, asset_id, name in rows:
        owners.setdefault(value, set()).add((asset_id, name))
    return {
        value: next(iter(who))
        for value, who in owners.items()
        if len(who) == 1 and next(iter(who))[0] != asset.id
    }


@router.get("/new")
def new(
    request: Request,
    caller: Editor,
    kind: str = "device",
    name: Short = "",
    ip_address: Short = "",
) -> Response:
    if kind not in KINDS:
        raise HTTPException(404)
    filled = {"name": name, "ip_address": ip_address}
    return page(
        request, "asset_edit.html", caller, asset=None, kind_key=kind, kinds=KINDS, filled=filled
    )


@router.get("/{asset_id}")
def asset_page(request: Request, db: Db, caller: Viewer, asset_id: RowId) -> Response:
    return _show(request, db, caller, _load(db, asset_id))


@router.get("/{asset_id}/history")
def asset_history(
    request: Request, db: Db, caller: Viewer, asset_id: RowId, number: PageNumber = 1
) -> Response:
    asset = _load(db, asset_id)
    family = ledger.family(db, asset.id)
    query = select(Change).where(Change.asset_id.in_(family)).order_by(Change.id.desc())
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


def _chosen(form: dict[str, str]) -> int:
    raw = form.get("other", "")
    if not (raw.isascii() and raw.isdigit()) or len(raw) > 18:
        raise HTTPException(404)
    return int(raw)


def _lock_both(db: Session, first: int, second: int) -> tuple[Asset, Asset]:
    # Always in the same order, so two people linking the same pair cannot block each other.
    locked = {asset_id: _load_locked(db, asset_id) for asset_id in sorted({first, second})}
    return locked[first], locked[second]


@router.post("/{asset_id}/links/new")
def add_link(
    request: Request, db: Db, caller: Editor, form: CheckedForm, asset_id: RowId
) -> Response:
    asset, other = _lock_both(db, asset_id, _chosen(form))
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


# ---- two that are one ----


@router.get("/{asset_id}/join")
def choose_same(
    request: Request, db: Db, caller: Editor, asset_id: RowId, q: Short = ""
) -> Response:
    asset = _load(db, asset_id)
    query = (
        select(Asset)
        .where(Asset.id != asset.id, Asset.kind == asset.kind, Asset.status != "joined")
        .order_by(func.lower(Asset.name), Asset.id)
        .limit(_LINK_RESULTS)
    )
    if q.strip():
        query = query.where(Asset.search_text.like(_contains(q), escape="\\"))
    return page(
        request,
        "asset_join.html",
        caller,
        asset=asset,
        q=q,
        results=db.scalars(query).all(),
        limit=_LINK_RESULTS,
    )


@router.post("/{asset_id}/join")
def join(
    request: Request,
    db: Db,
    settings: AppSettings,
    caller: Editor,
    form: CheckedForm,
    asset_id: RowId,
) -> Response:
    ledger.hold_syncs(db)
    asset, other = _lock_both(db, asset_id, _chosen(form))
    try:
        kept = ledger.join(db, asset, other, Actor(caller.name), reason="", today=today(settings))
    except AssetError as exc:
        db.rollback()
        return _show(request, db, caller, asset, error=str(exc), status=400)
    db.commit()
    return redirect(f"/assets/{kept.id}")


@router.post("/{asset_id}/joins/{join_id}/undo")
def undo_join(
    request: Request, db: Db, caller: Editor, form: CheckedForm, asset_id: RowId, join_id: RowId
) -> Response:
    ledger.hold_syncs(db)
    asset = _load(db, asset_id)
    found = db.get(Join, join_id, populate_existing=True)
    if found is None or found.kept_id not in ledger.family(db, asset.id):
        raise HTTPException(404)
    for one in sorted({asset.id, found.absorbed_id}):
        ledger.lock(db, one)
    return _apply(
        request, db, caller, asset, lambda: ledger.separate(db, found, Actor(caller.name))
    )
