"""What changed, over everything, for a range of dates."""

from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, Query, Request
from fastapi.responses import Response
from sqlalchemy import select
from sqlalchemy.orm import joinedload

from app import assets as ledger
from app.dependencies import AppSettings, Db, Viewer, page
from app.fields import FieldError
from app.models import Change
from app.paging import PageNumber, take_page

router = APIRouter()

Short = Annotated[str, Query(max_length=100)]


@router.get("/changes")
def changes(
    request: Request,
    db: Db,
    settings: AppSettings,
    caller: Viewer,
    since: Short = "",
    until: Short = "",
    who: Short = "",
    number: PageNumber = 1,
) -> Response:
    seen = {"people": caller.may("editor"), "zone": settings.timezone}
    error = None
    try:
        query = ledger.history(since, until, who, **seen)
    except FieldError as exc:
        error = str(exc)
        query = ledger.history(who=who, **seen)
    found = take_page(db, query.options(joinedload(Change.asset)), number)
    people = db.scalars(select(Change.actor).distinct().order_by(Change.actor)).all()
    chosen = {"since": since, "until": until, "who": who}
    return page(
        request, "changes.html", caller, found=found, people=people, chosen=chosen, error=error
    )
