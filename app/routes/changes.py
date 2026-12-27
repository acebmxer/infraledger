"""What changed, over everything or one asset, by time, kind of change and person."""

from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, Query, Request
from fastapi.responses import Response
from sqlalchemy import select
from sqlalchemy.orm import joinedload

from app import assets as ledger
from app.dependencies import AppSettings, Db, Viewer, page
from app.fields import MAX_TEXT, FieldError
from app.models import Change
from app.paging import PageNumber, take_page

router = APIRouter()

Short = Annotated[str, Query(max_length=100)]
Name = Annotated[str, Query(max_length=MAX_TEXT)]


@router.get("/changes")
def changes(
    request: Request,
    db: Db,
    settings: AppSettings,
    caller: Viewer,
    since: Short = "",
    until: Short = "",
    since_time: Short = "",
    until_time: Short = "",
    who: Short = "",
    asset: Name = "",
    kind: Short = "",
    number: PageNumber = 1,
) -> Response:
    seen = {"people": caller.may("editor"), "zone": settings.timezone}
    kinds = ledger.change_kinds(people=seen["people"])
    rest = {"who": who, "asset": asset.strip(), "kind": kind if kind in kinds else ""}
    chosen = {"since": since, "since_time": since_time, "until": until, "until_time": until_time}
    chosen |= rest
    error = None
    try:
        query = ledger.history(**chosen, **seen)
    except FieldError as exc:
        error = str(exc)
        query = ledger.history(**rest, **seen)
    found = take_page(
        db, query.options(joinedload(Change.asset), joinedload(Change.source)), number
    )
    people = db.scalars(select(Change.actor).distinct().order_by(Change.actor)).all()
    return page(
        request,
        "changes.html",
        caller,
        found=found,
        people=people,
        kinds=kinds,
        names=ledger.changed_names(db, people=seen["people"]),
        chosen=chosen,
        error=error,
    )
