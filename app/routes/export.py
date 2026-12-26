"""Exports: the page to choose what goes in one, and the files that were made."""

from __future__ import annotations

from typing import Annotated
from urllib.parse import quote, urlencode

from fastapi import APIRouter, HTTPException, Query, Request
from fastapi.responses import Response, StreamingResponse
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app import assets as ledger
from app import audit
from app.dependencies import (
    Caller,
    CheckedForm,
    Db,
    Editor,
    JoinedElsewhere,
    RowId,
    page,
    redirect,
)
from app.exports import make
from app.exports.collect import Choice, ExportError, given
from app.exports.pdf import PAPERS
from app.fields import MAX_TEXT
from app.models import Asset, Change, Export, Source
from app.security import client_ip

router = APIRouter(prefix="/export")

Short = Annotated[str, Query(max_length=200)]
Name = Annotated[str, Query(max_length=MAX_TEXT)]

# Who asked waits so long for the file. A larger one goes on in the background: a reverse
# proxy often gives up after a minute, and some browsers show nothing meanwhile.
WAIT_SECONDS = 15


def _asset(db: Session, choice: Choice) -> Asset | None:
    """The one that the export is of, if it is of one."""
    word, which = choice.about
    if word != "asset":
        return None
    known = which.isascii() and which.isdigit() and len(which) < 19
    asset = db.get(Asset, int(which)) if known else None
    if asset is None:
        raise HTTPException(404)
    if asset.status == "joined":
        raise JoinedElsewhere(ledger.final(db, asset).id)
    return asset


def _files(db: Session, caller: Caller) -> dict[str, object]:
    files = make.of(db, caller.user)
    busy = any(one.finished_at is None for one in files)
    return {"files": files, "busy": busy, "until": make.KEPT}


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
        names = ledger.changed_names(db, people=True)
    return page(
        request,
        "export.html",
        caller,
        choice=choice,
        of=_asset(db, choice),
        kinds=caller.kinds,
        sources=db.scalars(select(Source).order_by(func.lower(Source.name))).all(),
        statuses=ledger.STATUSES,
        people=db.scalars(people).all() if choice.what == "changes" else [],
        change_kinds=ledger.change_kinds(people=True),
        names=names,
        papers=PAPERS,
        paper=paper,
        error=error,
        status=status,
        **_files(db, caller),
    )


@router.get("")
def choose(
    request: Request,
    db: Db,
    caller: Editor,
    what: Short = "all",
    status: Short = "active",
    q: Short = "",
    rest: Short | None = None,
    history: Short = "",
    since: Short = "",
    since_time: Short = "",
    until: Short = "",
    until_time: Short = "",
    who: Short = "",
    asset: Name = "",
    kind: Short = "",
    paper: Short = PAPERS[0],
) -> Response:
    if rest is None:
        # The page of one asset has all of it, so its export has too unless someone says no.
        rest = "yes" if what.startswith("asset:") else "no"
    form = {"what": what, "status": status, "q": q, "rest": rest, "history": history}
    form |= {"since": since, "since_time": since_time, "until": until, "until_time": until_time}
    form |= {"who": who, "asset": asset, "kind": kind}
    return _page(request, db, caller, given(form), paper=paper)


_CHOSEN = ("what", "status", "q", "rest", "history", "since", "since_time", "until", "until_time")
_CHOSEN += ("who", "asset", "kind", "paper")


@router.post("")
def ask(request: Request, db: Db, caller: Editor, form: CheckedForm) -> Response:
    choice = given(form)
    paper = form.get("paper", "")
    _asset(db, choice)
    if form.get("format") not in make.FORMATS:
        raise HTTPException(400)
    try:
        export_id = make.ask(db, caller.user, choice, form["format"], paper)
        db.commit()
        export = make.wait(db, export_id, WAIT_SECONDS)
        if export is not None and export.state == "failed":
            # It is told here, so it need not be in the list as well.
            error = export.error
            db.delete(export)
            db.commit()
            raise ExportError(error)
    except ExportError as exc:
        return _page(request, db, caller, choice, paper=paper, error=str(exc), status=400)
    if export is not None and export.state == "done":
        return _sent(request, db, caller, export)
    # The form comes back as it was filled in, with the list below it.
    chosen = {"rest": "no"} | {key: form[key] for key in _CHOSEN if form.get(key)}
    return redirect(f"/export?{urlencode(chosen)}#files")


def _sent(request: Request, db: Session, caller: Caller, export: Export) -> Response:
    """The file itself. That it left is what the activity log tells, each time."""
    detail = make.words_of(export)
    audit.record(db, "exported", username=caller.name, ip=client_ip(request), detail=detail)
    headers = {
        "Content-Disposition": f'attachment; filename="{quote(export.name)}"',
        "Content-Length": str(export.size),
    }
    pieces = make.data(request.app.state.sessions, export.id)
    db.commit()
    return StreamingResponse(pieces, media_type=make.type_of(export), headers=headers)


# ---- those that were made before ----


@router.get("/files")
def files(request: Request, db: Db, caller: Editor) -> Response:
    """Only the list, for app/static/exports.js."""
    return page(request, "export_files.html", caller, **_files(db, caller))


@router.get("/files/{export_id}")
def download(request: Request, db: Db, caller: Editor, export_id: RowId) -> Response:
    export = make.one_of(db, caller.user, export_id)
    if export is None or export.state != "done":
        raise HTTPException(404)
    return _sent(request, db, caller, export)


@router.post("/files/{export_id}/delete")
def remove(db: Db, caller: Editor, form: CheckedForm, export_id: RowId) -> Response:
    """One that is being made is stopped by the worker, which sees that it is gone."""
    export = make.one_of(db, caller.user, export_id)
    if export is not None:
        db.delete(export)
        db.commit()
    return redirect("/export#files")
