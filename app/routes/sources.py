"""Sources: everyone sees how they are doing, editors sync, admins set them up."""

from __future__ import annotations

from collections.abc import Callable, Mapping
from typing import Annotated

from fastapi import APIRouter, HTTPException, Query, Request
from fastapi.responses import Response
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app import audit, credentials, ready, sources, sync
from app.assets import Actor
from app.collectors import device, discovery, tries
from app.collectors.base import CollectorError, Refused
from app.collectors.tls import NotTrusted
from app.collectors.ways import WAYS
from app.config import Settings
from app.dependencies import (
    Admin,
    AppSettings,
    Caller,
    CheckedForm,
    Db,
    Editor,
    RowId,
    Viewer,
    asked_here,
    page,
    redirect,
)
from app.fields import CONTAINER, PRIVATE_KINDS
from app.fields import KINDS as ASSET_KINDS
from app.models import Asset, Credential, Source, SourceRecord, SyncRun
from app.routes.account import CONFIRM_HINT, confirm_problem
from app.security import client_ip, confirmed
from app.sources import DIRECTORY_WAYS, INTERVALS, KINDS, SIGN_INS, SourceError

router = APIRouter(prefix="/sources")

_RUNS = 15
Short = Annotated[str, Query(max_length=300)]
Added = Annotated[int | None, Query(ge=1, le=2**63 - 1)]


def _look(db: Session, source_id: int) -> Source:
    """Also one that was removed: its page is still there for what it recorded."""
    source = db.get(Source, source_id)
    if source is None:
        raise HTTPException(404)
    return source


def _load(db: Session, source_id: int) -> Source:
    source = _look(db, source_id)
    if source.removed_at:
        raise HTTPException(404)
    return source


def _note(db: Session, request: Request, caller: Caller, event: str, source: Source) -> None:
    audit.record(db, event, username=caller.name, ip=client_ip(request), detail=source.name)


# ---- looking ----


@router.get("")
def source_list(request: Request, db: Db, settings: AppSettings, caller: Viewer) -> Response:
    rows = [
        (source, sources.last_run(db, source), sources.problems(db, source, settings.timezone))
        for source in db.scalars(sources.listed())
    ]
    return page(
        request,
        "sources.html",
        caller,
        rows=rows,
        kind_words=sources.kind_words,
        address=sources.address,
    )


def _show(
    request: Request, db: Session, caller: Caller, source: Source, *, status: int = 200, **extra
) -> Response:
    zone = request.app.state.settings.timezone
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
    found = None
    if source.kind in ("discovery", "unifi"):
        listed = [row for row in others if row.raw.get("kind") == "found"]
        found = sources.found_devices(db, listed)
    return page(
        request,
        "source.html",
        caller,
        source=source,
        kind=KINDS[source.kind],
        kind_words=sources.kind_words(source),
        ways=sorted(source.ways, key=lambda way: (not way.used, WAYS[way.way].rank)),
        way_kinds=WAYS,
        way_words=sources.way_words,
        way_trusted=sources.trusted,
        waiting_login=sources.waiting_login,
        origins=sources.origins(source),
        interval=INTERVALS[source.settings["interval_minutes"]],
        look=sources.how_it_looks(source),
        looks=discovery.LOOKS,
        address=sources.address(source),
        login=db.get(Credential, source.credential_id) if source.credential_id else None,
        trusted=sources.trusted(source),
        expires=sources.token_expires(source),
        runs=runs,
        busy=any(run.state in ("queued", "running") for run in runs),
        problems=sources.problems(db, source, zone),
        waiting=[
            row
            for row in sources.outlook(db, source, zone)
            if caller.may("editor") or row.record.asset.kind not in PRIVATE_KINDS
        ],
        jobs=[row for row in others if row.raw.get("kind") == "backup_job"],
        templates=sources.templates(others),
        described=_described(db, source) if KINDS[source.kind].single else [],
        found=found,
        ready=ready.ready(db, source, [*found["new"], *found["known"]])
        if found and caller.may("admin")
        else [],
        wifi=[row for row in others if row.raw.get("kind") == "wifi"],
        workloads=[row for row in others if row.raw.get("kind") == "workload"],
        asset_kinds=ASSET_KINDS,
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
            .where(Asset.kind.not_in(("network", "storage", CONTAINER)))  # what it has or is in
            .where(~SourceRecord.external_id.startswith("vm:"))  # what runs on it
            .order_by(SourceRecord.last_seen_at.desc())
        )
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
    ask: str | None = None,
    suggested: Mapping[str, str] | None = None,
) -> Response:
    wanted = KINDS[kind].logins
    if kind == "device":
        wanted = tuple(login for way in WAYS.values() for login in way.logins)
    logins = db.scalars(
        select(Credential).where(Credential.kind.in_(wanted)).order_by(func.lower(Credential.name))
    ).all()
    fitting = sources.fitting_ways(source)
    hints = [key for key in fitting if key in (suggested or ())]
    return page(
        request,
        "source_edit.html",
        caller,
        source=source,
        kind_key=kind,
        kind=KINDS[kind],
        kinds=KINDS,
        logins=logins,
        login_kinds={key: credentials.KINDS[key][0] for key in wanted},
        # What fits best comes first.
        way_kinds={key: fitting[key] for key in (*hints, *fitting)},
        suggested=hints,
        choices=sources.fitting_choices(source),
        unifi=device.is_unifi(sources.told_device(source)),
        intervals=INTERVALS,
        ways=DIRECTORY_WAYS,
        sign_in_ways=SIGN_INS,
        looks=discovery.LOOKS,
        tried=_tryable(db) if kind == "discovery" else {},
        try_key=sources.TRY,
        most_keys=tries.MOST_KEYS,
        retire_days=sources.RETIRE_DAYS,
        filled=filled,
        error=error,
        ask=ask,
        confirm_hint=CONFIRM_HINT,
        status=status,
    )


def _tryable(db: Session) -> dict[str, list[Credential]]:
    """The stored logins that a network discovery can try, by kind."""
    order = func.lower(Credential.name)
    return {
        kind: list(db.scalars(select(Credential).where(Credential.kind == kind).order_by(order)))
        for kind in tries.KINDS
    }


class _PasswordNeeded(Exception):
    """A stored login would go somewhere new, and the password for that is missing or wrong."""

    def __init__(self, words: str, status: int) -> None:
        self.words = words
        self.status = status


def _save(
    request: Request,
    db: Session,
    settings: Settings,
    caller: Caller,
    form: dict[str, str],
    put: Callable[[], Source],
    before: set[tuple[object, ...]],
) -> Source:
    """Puts a form on a source. Whoever finds an admin's browser open must not get a stored login
    by sending it to an address of their own: what was not in ``before`` needs the password."""
    source = put()
    if sources.sign_ins(source) <= before or confirmed(db, caller.token):
        return source
    db.rollback()  # asking for the password commits
    if problem := confirm_problem(request, db, settings, caller, form):
        raise _PasswordNeeded(*problem)
    return put()


@router.get("/new")
def new(
    request: Request,
    db: Db,
    caller: Admin,
    kind: str = "xo",
    name: Short = "",
    address: Short = "",
    ways: Short = "",
) -> Response:
    if kind not in KINDS:
        raise HTTPException(404)
    filled = {"interval_minutes": str(KINDS[kind].interval), "name": name, "address": address}
    filled["look"] = next(iter(discovery.LOOKS))
    filled[sources.RETIRE_AFTER] = str(sources.RETIRE_DAYS)
    filled[sources.FORGET_AFTER] = str(sources.FORGET_DAYS)
    if address and KINDS[kind].url:
        filled["url"] = f"https://{address}"
    suggested = sources.suggested(ways)
    filled |= _systems(suggested)
    return _form(request, db, caller, kind, None, filled, suggested=suggested)


def _systems(suggested: Mapping[str, str]) -> dict[str, str]:
    """For the form: the system of each way that has one."""
    return {f"{key}_system": system for key, system in suggested.items() if system}


@router.post("/new")
def add(
    request: Request, db: Db, settings: AppSettings, caller: Admin, form: CheckedForm
) -> Response:
    kind = form.get("kind", "")
    if kind not in KINDS:
        raise HTTPException(400)
    try:
        source = _save(
            request, db, settings, caller, form, lambda: sources.create(db, kind, form), set()
        )
    except SourceError as exc:
        db.rollback()
        return _form(request, db, caller, kind, None, form, error=str(exc), status=400)
    except _PasswordNeeded as exc:
        return _form(request, db, caller, kind, None, form, ask=exc.words, status=exc.status)
    _note(db, request, caller, "source added", source)
    db.commit()
    # Straight to whether it works, where an unknown certificate can be looked at.
    return redirect(f"/sources/{source.id}/test")


@router.get("/{source_id}")
def source_page(
    request: Request, db: Db, caller: Viewer, source_id: RowId, added: Added = None
) -> Response:
    notice = None
    if added and (reader := db.get(Source, added)):
        what = "is read now with the login it accepted" if reader.enabled else "is turned off"
        notice = f"{reader.name} was added, and {what}."
    return _show(request, db, caller, _look(db, source_id), notice=notice)


def _connection(source: Source) -> tuple:
    """What decides whether it can be read."""
    ways = [(way.way, way.credential_id, way.settings) for way in source.ways]
    return source.settings, source.credential_id, ways, {login.id for login in source.logins}


def _signs_in(given: Mapping[str, object]) -> str:
    return "kerberos" if given.get("only_kerberos") else ""


@router.get("/{source_id}/edit")
def edit_form(
    request: Request, db: Db, caller: Admin, source_id: RowId, ways: Short = ""
) -> Response:
    source = _load(db, source_id)
    filled = {
        "name": source.name,
        # One of these is the field that this kind of source has.
        **dict.fromkeys(("url", "address", "ranges"), sources.address(source)),
        "credential_id": str(source.credential_id),
        "interval_minutes": str(source.settings["interval_minutes"]),
        "secure": source.settings.get("secure", ""),
        "sign_in": _signs_in(source.settings),
        "look": sources.how_it_looks(source),
        sources.RETIRE_AFTER: str(sources.retire_days(source)),
        sources.FORGET_AFTER: str(source.settings.get(sources.FORGET_AFTER) or ""),
    }
    filled |= {f"{sources.TRY}{login.id}": "yes" for login in source.logins}
    suggested = sources.suggested(ways)
    filled |= _systems(suggested)
    for way in source.ways:
        if way.used:
            system = way.settings.get("system", "")
            usual = way.settings["port"] == WAYS[way.way].usual_port(system)
            filled[f"{way.way}_system"] = system
            filled[f"{way.way}_credential_id"] = str(way.credential_id or sources.NO_LOGIN)
            filled[f"{way.way}_sign_in"] = _signs_in(way.settings)
            filled[f"{way.way}_address"] = way.settings.get("host", "")
            filled[f"{way.way}_port"] = "" if usual else str(way.settings["port"])
    return _form(request, db, caller, source.kind, source, filled, suggested=suggested)


@router.post("/{source_id}/edit")
def edit(
    request: Request,
    db: Db,
    settings: AppSettings,
    caller: Admin,
    form: CheckedForm,
    source_id: RowId,
) -> Response:
    source = _load(db, source_id)
    before = _connection(source)

    def put() -> Source:
        sources.update(db, source, form)
        return source

    try:
        _save(request, db, settings, caller, form, put, sources.sign_ins(source))
    except SourceError as exc:
        db.rollback()
        return _form(request, db, caller, source.kind, source, form, error=str(exc), status=400)
    except _PasswordNeeded as exc:
        return _form(
            request, db, caller, source.kind, source, form, ask=exc.words, status=exc.status
        )
    _note(db, request, caller, "source changed", source)
    db.commit()
    if _connection(source) == before:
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


def _ask_removing(
    request: Request, db: Session, caller: Caller, source: Source, **more
) -> Response:
    return page(
        request,
        "source_remove.html",
        caller,
        source=source,
        recorded=sources.in_history(db, source),
        alone=sources.only_there(db, source),
        has_login=bool(
            source.credential_id or source.logins or any(way.credential_id for way in source.ways)
        ),
        **more,
    )


@router.get("/{source_id}/remove")
def confirm_remove(request: Request, db: Db, caller: Admin, source_id: RowId) -> Response:
    return _ask_removing(request, db, caller, _load(db, source_id))


@router.post("/{source_id}/remove")
def remove(
    request: Request, db: Db, caller: Admin, form: CheckedForm, source_id: RowId
) -> Response:
    source = _load(db, source_id)
    try:
        stays = sources.remove(db, source, Actor(caller.name))
    except SourceError as exc:
        db.rollback()
        return _ask_removing(request, db, caller, source, error=str(exc), status=400)
    _note(db, request, caller, "source removed" if stays else "source deleted", source)
    db.commit()
    return redirect("/sources")


# ---- testing the connection ----


@router.get("/{source_id}/test")
def test_page(
    request: Request, db: Db, settings: AppSettings, caller: Admin, source_id: RowId
) -> Response:
    """The test, when a page of InfraLedger led here. A link anywhere else could make an
    admin's browser sign in to a system again and again, so that one gets a button."""
    source = _load(db, source_id)
    if asked_here(request, "/sources/"):
        return _test(request, db, settings, caller, source)
    return page(request, "source_ask.html", caller, source=source)


@router.post("/{source_id}/test")
def test(
    request: Request,
    db: Db,
    settings: AppSettings,
    caller: Admin,
    form: CheckedForm,
    source_id: RowId,
) -> Response:
    return _test(request, db, settings, caller, _load(db, source_id))


def _test(
    request: Request, db: Session, settings: Settings, caller: Caller, source: Source
) -> Response:
    """Tries it now, from this container. It only reads, like a sync, and is stopped like one
    when it takes too long."""
    if source.kind == "device":
        return _test_device(request, db, settings, caller, source)
    found, expires, error, offered = [], None, None, None
    try:
        found, expires = sources.read_now(db, source, settings, sources.collector(source).check)
        sources.forget_refusal(source)
    except CollectorError as exc:
        error = str(exc)
        if isinstance(exc, Refused):
            # It counts here too, so that the next sync does not try it at once.
            sources.note_refusal(source, error)
        if isinstance(exc, NotTrusted):
            try:
                offered = sources.offer(source)
            except CollectorError as problem:
                error = str(problem)
    db.commit()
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


def _test_device(
    request: Request, db: Session, settings: Settings, caller: Caller, source: Source
) -> Response:
    sources.try_again(source)
    lines = sources.opening(db, source, settings)().lines  # nothing is connected by this
    ended = False
    try:
        checks, origins = sources.read_now(db, source, settings, device.check)
    except CollectorError as exc:
        checks, origins, ended = device.broken_off(lines, exc), [], True
    # A refused login counts here too, so that the next sync does not try it at once.
    sources.remember(source, {one.way: one.read for one in checks if one.read.refused})
    db.commit()
    offers = {}
    for one in checks:
        if one.not_trusted:
            try:
                offers[one.way] = sources.offer(source, sources.way_of(source, one.way))
            except CollectorError as problem:
                one.error = str(problem)
    # Not even opened: its login cannot be decrypted.
    unopened = [(WAYS[line.way].label, line.waits) for line in lines if line.waits]
    return page(
        request,
        "device_test.html",
        caller,
        source=source,
        addresses={way.way: sources.way_host(source, way) for way in source.ways},
        checks=checks,
        unopened=unopened,
        offers=offers,
        known={way.way for way in source.ways if sources.trusted(way)},
        origins=origins,
        way_kinds=WAYS,
        works=any(not one.error for one in checks),
        whole=not (unopened or ended)
        and all(not one.error and not any(row[2] for row in one.found) for one in checks)
        and all(one.way for one in origins),
    )


@router.post("/{source_id}/sample")
def save_sample(
    request: Request,
    db: Db,
    settings: AppSettings,
    caller: Admin,
    form: CheckedForm,
    source_id: RowId,
) -> Response:
    """What a device answers, as a file to give to whoever works on reading that kind."""
    source = _load(db, source_id)
    if source.kind != "device":
        raise HTTPException(404)
    try:
        words = sources.take_sample(db, source, settings)
    except CollectorError as exc:
        db.commit()  # a refused login was counted
        return _show(request, db, caller, source, error=str(exc), status=400)
    _note(db, request, caller, "sample of a device saved", source)
    db.commit()
    headers = {"Content-Disposition": 'attachment; filename="infraledger-sample.txt"'}
    return Response(words, media_type="text/plain; charset=utf-8", headers=headers)


@router.post("/{source_id}/trust")
def trust(request: Request, db: Db, caller: Admin, form: CheckedForm, source_id: RowId) -> Response:
    """Trust the certificate or host key whose fingerprint the person was shown, and no
    other."""
    source = _load(db, source_id)
    way = sources.way_of(source, form.get("way", "")) if source.kind == "device" else None
    proof = WAYS[way.way].proof if way else "certificate"
    if not (KINDS[source.kind].logins or (way and proof)):
        raise HTTPException(404)
    what = proof.replace("_", " ")
    error = f"The server showed another {what} this time. Look at it again."
    try:
        offered = sources.offer(source, way)
        if offered.fingerprint == form.get("fingerprint"):
            sources.trust(source, offered, way)
            _note(db, request, caller, f"source {what} trusted", source)
            db.commit()
            return redirect(f"/sources/{source.id}/test")
    except CollectorError as exc:
        error = str(exc)
    return _show(request, db, caller, source, error=error, status=400)


# ---- what a network discovery found ----


@router.post("/{source_id}/found/{record_id}/add")
def add_found(
    request: Request,
    db: Db,
    caller: Admin,
    form: CheckedForm,
    source_id: RowId,
    record_id: RowId,
) -> Response:
    """Adds a device that accepted a stored login. The password is not asked for: the search was
    saved with it, and this device has that login already."""
    source = _load(db, source_id)
    try:
        reader, new = ready.add(db, source, record_id, form.get("fingerprint", ""))
    except SourceError as exc:
        db.rollback()
        return _show(request, db, caller, source, error=str(exc), status=400)
    _note(db, request, caller, "source added" if new else "source changed", reader)
    if reader.enabled:
        sync.request(db, reader.id, "request", caller.name)
    db.commit()
    return redirect(f"/sources/{source.id}?added={reader.id}")


# ---- syncing ----


@router.post("/{source_id}/sync")
def sync_now(
    request: Request, db: Db, caller: Editor, form: CheckedForm, source_id: RowId
) -> Response:
    source = _load(db, source_id)
    if not source.enabled:
        error = "This source is turned off."
        return _show(request, db, caller, source, error=error, status=400)
    sources.try_again(source)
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
    source = _look(db, source_id)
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
