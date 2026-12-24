"""What changed, over everything, for a range of dates."""

from __future__ import annotations

import datetime as dt
from typing import Annotated

from fastapi import APIRouter, Query, Request
from fastapi.responses import Response
from sqlalchemy import select
from sqlalchemy.orm import joinedload

from app import assets as ledger
from app.dependencies import AppSettings, Db, Viewer, page
from app.fields import FieldError, parse_date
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
    query = select(Change).options(joinedload(Change.asset)).order_by(Change.id.desc())
    if not caller.may("editor"):
        query = query.where(ledger.without_people())
    error = None

    def midnight(day: dt.date) -> dt.datetime:
        return dt.datetime.combine(day, dt.time(), settings.timezone)

    try:
        if since.strip():
            query = query.where(Change.at >= midnight(parse_date(since, "From")))
        if until.strip():
            after = parse_date(until, "To") + dt.timedelta(days=1)
            query = query.where(Change.at < midnight(after))
    except (FieldError, OverflowError) as exc:
        error = str(exc)
    if who:
        query = query.where(Change.actor == who)
    found = take_page(db, query, number)
    people = db.scalars(select(Change.actor).distinct().order_by(Change.actor)).all()
    chosen = {"since": since, "until": until, "who": who}
    return page(
        request, "changes.html", caller, found=found, people=people, chosen=chosen, error=error
    )
