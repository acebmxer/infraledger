"""Things that may be recorded twice, for an editor to decide."""

from __future__ import annotations

from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import Response
from sqlalchemy.orm import Session

from app import assets as ledger
from app import matching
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
from app.fields import KINDS, Field, Kind
from app.models import AssetPair

router = APIRouter(prefix="/duplicates")

# What helps to tell whether two are the same.
_COMPARED = ("manufacturer", "model", "serial_number", "ip_address", "mac_address", "os")


def _most(kind: Kind) -> int:
    return sum(field.key in _COMPARED for field in kind.fields)


def _fields(pair: AssetPair) -> list[Field]:
    # A machine and its account do not have the same fields. The machine has more of them.
    kind = max((KINDS[one.kind] for one in (pair.first, pair.second)), key=_most)
    return [
        field
        for field in kind.fields
        if field.key in _COMPARED
        and (pair.first.shown.get(field.key) or pair.second.shown.get(field.key))
    ]


def _show(request: Request, db: Session, caller: Caller, **extra) -> Response:
    pairs = matching.open_pairs(db)
    fields = {pair.id: _fields(pair) for pair in pairs}
    reported = matching.reporters(db, [side for p in pairs for side in (p.first_id, p.second_id)])
    return page(
        request,
        "duplicates.html",
        caller,
        pairs=pairs,
        fields=fields,
        reported=reported,
        kinds=KINDS,
        **extra,
    )


@router.get("")
def duplicates(request: Request, db: Db, caller: Viewer) -> Response:
    return _show(request, db, caller)


@router.post("/{pair_id}")
def decide(
    request: Request,
    db: Db,
    settings: AppSettings,
    caller: Editor,
    form: CheckedForm,
    pair_id: RowId,
) -> Response:
    answer = form.get("answer", "")
    if answer not in ("same", "different"):
        raise HTTPException(400)
    ledger.hold_syncs(db)
    pair = db.get(AssetPair, pair_id, populate_existing=True)
    if pair is None or pair.state != "open":
        error = "This was decided already, or is no longer in question."
        return _show(request, db, caller, error=error, status=409)
    first, second = (ledger.lock(db, side) for side in (pair.first_id, pair.second_id))
    actor = Actor(caller.name)
    if answer == "different":
        ledger.reject(db, first, second, actor)
        db.commit()
        return redirect("/duplicates")
    try:
        kept = ledger.join(db, first, second, actor, reason=pair.reason, today=today(settings))
    except AssetError as exc:
        db.rollback()
        return _show(request, db, caller, error=str(exc), status=400)
    db.commit()
    # What this answers about others, now rather than in a minute.
    matching.run(db, settings)
    db.commit()
    return redirect(f"/assets/{ledger.final(db, kept).id}")
