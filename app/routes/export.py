"""Exports: the page to choose what goes in one, and the file itself."""

from __future__ import annotations

from typing import Annotated
from urllib.parse import quote

from fastapi import APIRouter, HTTPException, Query, Request
from fastapi.responses import Response
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app import assets as ledger
from app import audit
from app.dependencies import (
    AppSettings,
    Caller,
    CheckedForm,
    Db,
    Forbidden,
    JoinedElsewhere,
    Viewer,
    page,
)
from app.exports.collect import Choice, ExportError, given
from app.exports.make import FORMATS, make
from app.exports.pdf import PAPERS
from app.fields import MAX_TEXT, PRIVATE_KINDS
from app.models import Asset, Change, Source
from app.security import client_ip

router = APIRouter(prefix="/export")

Short = Annotated[str, Query(max_length=200)]
Name = Annotated[str, Query(max_length=MAX_TEXT)]


def _asset(db: Session, caller: Caller, choice: Choice) -> Asset | None:
    """The one that the export is of, if it is of one."""
    word, which = choice.about
    if word == "kind" and which in PRIVATE_KINDS and not caller.may("editor"):
        raise Forbidden(caller.user, "editor")
    if word != "asset":
        return None
    known = which.isascii() and which.isdigit() and len(which) < 19
    asset = db.get(Asset, int(which)) if known else None
    if asset is None:
        raise HTTPException(404)
    if asset.status == "joined":
        raise JoinedElsewhere(ledger.final(db, asset).id)
    if asset.kind in PRIVATE_KINDS and not caller.may("editor"):
        raise Forbidden(caller.user, "editor")
    return asset


def _page(
    request: Request,
    db: Session,
    caller: Caller,
    choice: Choice,
    *,
    paper: str = PAPERS[0],
    error: str | None = None,
    status: int = 200,
) -> Response:
    people, names = select(Change.actor).distinct().order_by(Change.actor), []
    if choice.what == "changes":
        names = ledger.changed_names(db, people=caller.may("editor"))
    return page(
        request,
        "export.html",
        caller,
        choice=choice,
        of=_asset(db, caller, choice),
        kinds=caller.kinds,
        sources=db.scalars(select(Source).order_by(func.lower(Source.name))).all(),
        statuses=ledger.STATUSES,
        people=db.scalars(people).all() if choice.what == "changes" else [],
        change_kinds=ledger.change_kinds(people=caller.may("editor")),
        names=names,
        papers=PAPERS,
        paper=paper,
        error=error,
        status=status,
    )


@router.get("")
def choose(
    request: Request,
    db: Db,
    caller: Viewer,
    what: Short = "all",
    status: Short = "active",
    q: Short = "",
    since: Short = "",
    since_time: Short = "",
    until: Short = "",
    until_time: Short = "",
    who: Short = "",
    asset: Name = "",
    kind: Short = "",
) -> Response:
    form = {"what": what, "status": status, "q": q, "details": "yes"}
    form |= {"since": since, "since_time": since_time, "until": until, "until_time": until_time}
    form |= {"who": who, "asset": asset, "kind": kind}
    return _page(request, db, caller, given(form))


@router.post("")
def download(
    request: Request, db: Db, settings: AppSettings, caller: Viewer, form: CheckedForm
) -> Response:
    choice = given(form)
    paper = form.get("paper", "")
    _asset(db, caller, choice)
    if form.get("format") not in FORMATS:
        raise HTTPException(400)
    # Making it can take a while. The connection to the database is free meanwhile.
    name, people = caller.name, caller.may("editor")
    db.rollback()
    try:
        file = make(
            request.app.state.sessions,
            settings,
            choice,
            form["format"],
            made_by=name,
            people=people,
            paper=paper,
        )
    except ExportError as exc:
        return _page(request, db, caller, choice, paper=paper, error=str(exc), status=400)
    audit.record(db, "exported", username=name, ip=client_ip(request), detail=file.about)
    db.commit()
    headers = {"Content-Disposition": f'attachment; filename="{quote(file.name)}"'}
    return Response(file.data, media_type=file.type, headers=headers)
