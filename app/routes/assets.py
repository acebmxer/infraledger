"""Assets: the list, one asset's page, and every form that changes it."""

from __future__ import annotations

import re
from collections.abc import Callable, Iterable, Sequence
from typing import Annotated

from fastapi import APIRouter, HTTPException, Query, Request
from fastapi.responses import Response
from sqlalchemy import Select, func, or_, select
from sqlalchemy.orm import Session, joinedload

from app import assets as ledger
from app import containers, matching, storage
from app.assets import Actor, AssetError
from app.dependencies import (
    AppSettings,
    Caller,
    CheckedForm,
    Db,
    Editor,
    Forbidden,
    JoinedElsewhere,
    RowId,
    Viewer,
    page,
    redirect,
    today,
)
from app.fields import (
    COMPONENT_KINDS,
    CONTAINER,
    FACES,
    HAND_LINKS,
    KINDS,
    LINK_KINDS,
    LISTED_HEADS,
    LISTED_PARTS,
    MACHINE_ACCOUNT,
    MACHINE_KINDS,
    MOST_PORTS,
    MOST_UNITS,
    PANELS,
    PRIVATE_KINDS,
    PRIVATE_PARTS,
    RACK,
    RACKED,
    SETUP_PARTS,
    SIDES,
    WITH_PARTS,
)
from app.models import (
    Asset,
    Change,
    Component,
    Identifier,
    Join,
    RackPanel,
    RackPlace,
    Relationship,
    Source,
    SourceRecord,
)
from app.paging import Found, PageNumber, take_page

router = APIRouter(prefix="/assets")

Short = Annotated[str, Query(max_length=200)]
_BY_HAND = {key: kind for key, kind in KINDS.items() if kind.by_hand}
# Several sources tell of these from their own side, each in a section of its own.
_SECTIONED = ("network", "storage")
# Neither of these is in pages: a section would be cut in two.
_WHOLE = (*_SECTIONED, CONTAINER)
_LINK_RESULTS = 25
_HISTORY_ON_PAGE = 100
_MAC = re.compile(r"[0-9a-f]{2}(:[0-9a-f]{2}){5}")


def _there(db: Session, asset: Asset | None) -> Asset:
    if asset is None:
        raise HTTPException(404)
    if asset.status == "joined":
        raise JoinedElsewhere(ledger.final(db, asset).id)
    return asset


def _load(db: Session, asset_id: int) -> Asset:
    return _there(db, db.get(Asset, asset_id))


def _look(db: Session, caller: Caller, asset_id: int) -> Asset:
    """For a page that viewers have too."""
    asset = _load(db, asset_id)
    if asset.kind in PRIVATE_KINDS and not caller.may("editor"):
        raise Forbidden(caller.user, "editor")
    return asset


def _history(caller: Caller, family: list[int]) -> Select:
    query = select(Change).where(Change.asset_id.in_(family)).order_by(Change.id.desc())
    if not caller.may("editor"):
        query = query.where(~ledger.names_people())
    return query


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
    status = status if status in ledger.STATUSES else "active"
    if kind in PRIVATE_KINDS and not caller.may("editor"):
        raise Forbidden(caller.user, "editor")
    query = ledger.listed(kind, status, q, people=caller.may("editor"))
    if kind in _WHOLE:
        found = Found(list(db.scalars(query)), 1, False)
    else:
        found = take_page(db, query, number)
    columns = KINDS[kind].columns if kind else ()
    return page(
        request,
        "assets.html",
        caller,
        found=found,
        sectioned=kind in _SECTIONED,
        computers=containers.by_computer(db, found.rows) if kind == CONTAINER else [],
        states=containers.states(db, found.rows) if kind == CONTAINER else {},
        columns=[field for field in KINDS[kind].fields if field.key in columns] if kind else [],
        accounts=ledger.accounts_of(db, [asset.id for asset in found.rows])
        if kind == MACHINE_ACCOUNT
        else {},
        devices=storage.devices_of(db, found.rows) if kind == "storage" else {},
        sections=ledger.by_source(db, found.rows) if kind in _SECTIONED else [(None, found.rows)],
        kinds=KINDS,
        statuses=ledger.STATUSES,
        chosen={"kind": kind, "status": status, "q": q},
    )


def _show(
    request: Request, db: Session, caller: Caller, asset: Asset, *, status: int = 200, **extra
) -> Response:
    family = ledger.family(db, asset.id)
    history = db.scalars(_history(caller, family).limit(_HISTORY_ON_PAGE + 1)).all()
    records = _records(db, asset)
    every_link = ledger.links_of(db, asset)
    links = [
        link for link in every_link if caller.may("editor") or link[2].kind not in PRIVATE_KINDS
    ]
    people_hidden = len(links) < len(every_link)
    inside = containers.on_computer(db, asset)
    # Those have a list of their own on the page.
    links = [link for link in links if link[2] not in inside or link[0].kind != "runs_on"]
    joins = db.scalars(
        select(Join)
        .where(Join.kept_id.in_(family), Join.undone_at.is_(None))
        .options(joinedload(Join.absorbed))
        .order_by(Join.id)
    ).all()
    retired_at = db.scalar(
        select(func.max(Change.at)).where(Change.asset_id.in_(family), Change.action == "retired")
    )
    people = caller.may("editor")
    parts, left_out = ledger.parts_to_show(asset, people=people)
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
            if asset.status == "retired"
            and retired_at
            and record.last_seen_at > retired_at
            and not record.source.removed_at
        },
        origins=ledger.origins(asset) if records else {},
        several=len({record.source_id for record in records}) > 1,
        joins=joins,
        maybe=matching.open_pairs(db, asset.id),
        macs=_known_macs(db, asset, records),
        parts=[part for part in parts if part.kind not in LISTED_PARTS],
        other_parts=[
            (
                (COMPONENT_KINDS | LISTED_PARTS).get(kind, kind),
                ", ".join(sorted(_source_names(db, ids, names))),
            )
            for kind, ids in sorted(left_out.items())
        ],
        links=_by_words(link for link in links if link[2].status == "active"),
        old_links=[link for link in links if link[2].status != "active"],
        people_hidden=people_hidden,
        inside=inside,
        states=containers.states(db, inside),
        parts_hidden=[
            LISTED_HEADS[kind][0]
            for kind in PRIVATE_PARTS
            if not people and any(part.kind == kind for part in asset.components)
        ],
        with_parts=WITH_PARTS,
        listed=[
            (kind, sorted((p for p in parts if p.kind == kind), key=_by_name))
            for kind in LISTED_PARTS
            if any(part.kind == kind for part in parts)
        ],
        listed_heads=LISTED_HEADS,
        setup_parts=SETUP_PARTS,
        **_rack_context(db, asset),
        on_device=storage.devices_of(db, [asset]).get(asset.id),
        storages=ledger.by_source(db, storage.on_device(db, asset))
        if asset.kind in MACHINE_KINDS
        else [],
        may_join=asset.kind == MACHINE_ACCOUNT or not KINDS[asset.kind].directory,
        accounts_only={record.id for record in records if _account_only(asset, record)},
        part_kinds=COMPONENT_KINDS,
        history=history[:_HISTORY_ON_PAGE],
        more_history=len(history) > _HISTORY_ON_PAGE,
        status=status,
        **extra,
    )


def _records(db: Session, asset: Asset) -> list[SourceRecord]:
    """What each source says of it. That of a removed one is left out when a source of the same
    kind says the same, and is kept up to date."""
    rows = db.scalars(
        select(SourceRecord)
        .where(SourceRecord.asset_id == asset.id)
        .options(joinedload(SourceRecord.source))
        .order_by(SourceRecord.id)
    ).all()
    there = {row.source.kind for row in rows if ledger.seen(row) and not row.source.removed_at}
    return [row for row in rows if not row.source.removed_at or row.source.kind not in there]


def _rack_context(db: Session, asset: Asset) -> dict:
    """What the page shows of racks: the contents of one, or where a device is."""
    if asset.kind == RACK:
        inside = ledger.contents_of(db, [asset.id])[asset.id]
        return {"rack": {side: ledger.draw(asset, inside, side) for side in FACES}, "faces": FACES}
    if asset.kind == RACKED:
        return {"racked": True, "place": ledger.place_of(db, asset)}
    return {}


def _by_words(links: Iterable[tuple]) -> dict[str, list[tuple]]:
    found: dict[str, list[tuple]] = {}
    for link in links:
        found.setdefault(link[1], []).append(link)
    return found


def _by_name(part: Component) -> tuple[str, str, int]:
    return part.model.lower(), part.name.lower(), part.id


def _account_only(asset: Asset, record: SourceRecord) -> bool:
    """Whether this tells of the account of a machine, and not of the machine."""
    return asset.kind in MACHINE_KINDS and record.raw.get("kind") == MACHINE_ACCOUNT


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
        .where(Identifier.kind.in_(("mac", "board")), Identifier.value.in_(seen))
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
    mac_address: Short = "",
) -> Response:
    if kind not in _BY_HAND:
        raise HTTPException(404)
    filled = {"name": name, "ip_address": ip_address, "mac_address": mac_address}
    return page(
        request,
        "asset_edit.html",
        caller,
        asset=None,
        kind_key=kind,
        kinds=_BY_HAND,
        filled=filled,
    )


@router.get("/{asset_id}")
def asset_page(request: Request, db: Db, caller: Viewer, asset_id: RowId) -> Response:
    return _show(request, db, caller, _look(db, caller, asset_id))


@router.get("/{asset_id}/history")
def asset_history(
    request: Request, db: Db, caller: Viewer, asset_id: RowId, number: PageNumber = 1
) -> Response:
    asset = _look(db, caller, asset_id)
    found = take_page(db, _history(caller, ledger.family(db, asset.id)), number)
    return page(request, "asset_history.html", caller, asset=asset, found=found, chosen={})


# ---- adding and editing ----


@router.post("/new")
def add(
    request: Request, db: Db, settings: AppSettings, caller: Editor, form: CheckedForm
) -> Response:
    kind = form.get("kind", "")
    if kind not in _BY_HAND:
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
            kinds=_BY_HAND,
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
    request: Request,
    db: Session,
    caller: Caller,
    asset: Asset,
    act: Callable[[], object],
    then: str = "",
) -> Response:
    """Make one change from the asset's own page; a refusal is shown on that page."""
    try:
        act()
    except AssetError as exc:
        db.rollback()
        return _show(request, db, caller, asset, error=str(exc), status=400)
    db.commit()
    return redirect(then or f"/assets/{asset.id}")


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
    kind = kind if kind in HAND_LINKS else HAND_LINKS[0]
    query = (
        select(Asset)
        .where(Asset.id != asset.id, Asset.status == "active")
        .order_by(func.lower(Asset.name), Asset.id)
        .limit(_LINK_RESULTS)
    )
    if q.strip():
        query = query.where(ledger.contains(q))
    return page(
        request,
        "link_new.html",
        caller,
        asset=asset,
        link_kinds={key: LINK_KINDS[key] for key in HAND_LINKS},
        kinds=KINDS,
        kind=kind,
        q=q,
        results=db.scalars(query).all(),
        limit=_LINK_RESULTS,
    )


def _chosen(form: dict[str, str], key: str = "other") -> int:
    raw = form.get(key, "")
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
    # The network map offers to make its suggestions links.
    then = "/map" if form.get("back") == "map" else ""
    return _apply(
        request, db, caller, asset, lambda: ledger.add_link(db, asset, other, kind, actor), then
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


# ---- racks ----


@router.get("/{rack_id}/place")
def choose_racked(
    request: Request,
    db: Db,
    caller: Editor,
    rack_id: RowId,
    unit: Short = "",
    side: Short = "",
    q: Short = "",
) -> Response:
    """Which device to put in this rack."""
    rack = _load(db, rack_id)
    if rack.kind != RACK:
        raise HTTPException(404)
    query = (
        select(Asset, RackPlace)
        .outerjoin(RackPlace, RackPlace.asset_id == Asset.id)
        .options(joinedload(RackPlace.rack))
        .where(Asset.kind == RACKED, Asset.status == "active")
        # Those without a place are most likely what someone looks for.
        .order_by(RackPlace.asset_id.is_not(None), func.lower(Asset.name), Asset.id)
        .limit(_LINK_RESULTS)
    )
    if q.strip():
        query = query.where(ledger.contains(q))
    return page(
        request,
        "rack_choose.html",
        caller,
        asset=rack,
        unit=unit,
        side=side,
        q=q,
        results=db.execute(query).all(),
        limit=_LINK_RESULTS,
    )


def _place_page(
    request: Request, db: Session, caller: Caller, asset: Asset, filled: dict, **more
) -> Response:
    racks = db.scalars(ledger.listed(RACK, "active", people=True)).all()
    place = ledger.place_of(db, asset)
    return page(
        request,
        "rack_place.html",
        caller,
        asset=asset,
        place=place,
        racks=racks,
        filled=filled,
        most=MOST_UNITS,
        sides=SIDES,
        **more,
    )


@router.get("/{asset_id}/rack")
def place_form(
    request: Request,
    db: Db,
    caller: Editor,
    asset_id: RowId,
    rack: Short = "",
    unit: Short = "",
    side: Short = "",
) -> Response:
    asset = _load(db, asset_id)
    if asset.kind != RACKED:
        raise HTTPException(404)
    now = ledger.place_of(db, asset)
    filled = {
        "rack": rack or (str(now.rack_id) if now else ""),
        "unit": unit or (str(now.unit) if now else ""),
        "height": str(now.height) if now else "1",
        "side": side or (now.side if now else "front"),
    }
    return _place_page(request, db, caller, asset, filled)


@router.post("/{asset_id}/rack")
def place(request: Request, db: Db, caller: Editor, form: CheckedForm, asset_id: RowId) -> Response:
    asset, rack = _lock_both(db, asset_id, _chosen(form, "rack"))
    try:
        ledger.place(db, asset, rack, form, Actor(caller.name))
    except AssetError as exc:
        db.rollback()
        return _place_page(request, db, caller, asset, form, error=str(exc), status=400)
    db.commit()
    return redirect(f"/assets/{rack.id}")


@router.post("/{asset_id}/rack/remove")
def take_out(
    request: Request, db: Db, caller: Editor, form: CheckedForm, asset_id: RowId
) -> Response:
    asset = _load_locked(db, asset_id)
    return _apply(
        request, db, caller, asset, lambda: ledger.take_out(db, asset, Actor(caller.name))
    )


def _load_panel(db: Session, rack: Asset, panel_id: int) -> RackPanel:
    panel = db.get(RackPanel, panel_id, populate_existing=True)
    if panel is None or panel.rack_id != rack.id:
        raise HTTPException(404)
    return panel


def _panel_page(
    request: Request,
    caller: Caller,
    rack: Asset,
    panel: RackPanel | None,
    filled: dict,
    **more,
) -> Response:
    return page(
        request,
        "rack_panel.html",
        caller,
        asset=rack,
        panel=panel,
        filled=filled,
        panels=PANELS,
        faces=FACES,
        most=MOST_UNITS,
        most_ports=MOST_PORTS,
        **more,
    )


@router.get("/{rack_id}/panels/new")
def new_panel_form(
    request: Request, db: Db, caller: Editor, rack_id: RowId, unit: Short = "", side: Short = ""
) -> Response:
    rack = _load(db, rack_id)
    if rack.kind != RACK:
        raise HTTPException(404)
    filled = {"unit": unit, "height": "1", "side": side}
    return _panel_page(request, caller, rack, None, filled)


@router.post("/{rack_id}/panels/new")
def new_panel(
    request: Request, db: Db, caller: Editor, form: CheckedForm, rack_id: RowId
) -> Response:
    return _set_panel(request, db, caller, form, _load_locked(db, rack_id), None)


@router.get("/{rack_id}/panels/{panel_id}")
def panel_form(
    request: Request, db: Db, caller: Editor, rack_id: RowId, panel_id: RowId
) -> Response:
    rack = _load(db, rack_id)
    panel = _load_panel(db, rack, panel_id)
    filled = {
        "kind": panel.kind,
        "ports": str(panel.ports or ""),
        "unit": str(panel.unit),
        "height": str(panel.height),
        "side": panel.side,
    }
    return _panel_page(request, caller, rack, panel, filled)


@router.post("/{rack_id}/panels/{panel_id}")
def change_panel(
    request: Request, db: Db, caller: Editor, form: CheckedForm, rack_id: RowId, panel_id: RowId
) -> Response:
    rack = _load_locked(db, rack_id)
    return _set_panel(request, db, caller, form, rack, _load_panel(db, rack, panel_id))


def _set_panel(
    request: Request,
    db: Session,
    caller: Caller,
    form: dict[str, str],
    rack: Asset,
    panel: RackPanel | None,
) -> Response:
    try:
        ledger.set_panel(db, rack, panel, form, Actor(caller.name))
    except AssetError as exc:
        db.rollback()
        return _panel_page(request, caller, rack, panel, form, error=str(exc), status=400)
    db.commit()
    return redirect(f"/assets/{rack.id}")


@router.post("/{rack_id}/panels/{panel_id}/remove")
def remove_panel(
    request: Request, db: Db, caller: Editor, form: CheckedForm, rack_id: RowId, panel_id: RowId
) -> Response:
    rack = _load_locked(db, rack_id)
    panel = _load_panel(db, rack, panel_id)
    return _apply(
        request, db, caller, rack, lambda: ledger.remove_panel(db, rack, panel, Actor(caller.name))
    )


# ---- two that are one ----


@router.get("/{asset_id}/join")
def choose_same(
    request: Request, db: Db, caller: Editor, asset_id: RowId, q: Short = ""
) -> Response:
    asset = _load(db, asset_id)
    same = Asset.kind == asset.kind
    if asset.kind in MACHINE_KINDS:
        same = or_(same, Asset.kind == MACHINE_ACCOUNT)
    elif asset.kind == MACHINE_ACCOUNT:
        same = Asset.kind.in_((*MACHINE_KINDS, MACHINE_ACCOUNT))
    elif KINDS[asset.kind].directory:
        raise HTTPException(404)
    query = (
        select(Asset)
        .where(Asset.id != asset.id, same, Asset.status != "joined")
        .order_by(func.lower(Asset.name), Asset.id)
        .limit(_LINK_RESULTS)
    )
    if q.strip():
        query = query.where(ledger.contains(q))
    return page(
        request,
        "asset_join.html",
        caller,
        asset=asset,
        kinds=KINDS,
        mixed=asset.kind == MACHINE_ACCOUNT or asset.kind in MACHINE_KINDS,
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
