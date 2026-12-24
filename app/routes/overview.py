"""The front page: how much is recorded, and what changed last."""

from __future__ import annotations

from fastapi import APIRouter, Request
from fastapi.responses import Response
from sqlalchemy import func, select
from sqlalchemy.orm import joinedload

from app.dependencies import Db, Viewer, page
from app.fields import KINDS
from app.models import Asset, Change

router = APIRouter()

_RECENT = 15


@router.get("/")
def overview(request: Request, db: Db, caller: Viewer) -> Response:
    counts = {key: {"active": 0, "retired": 0} for key in KINDS}
    rows = db.execute(
        select(Asset.kind, Asset.status, func.count()).group_by(Asset.kind, Asset.status)
    )
    for kind, status, number in rows:
        if kind in counts:
            counts[kind][status] = number
    recent = db.scalars(
        select(Change).options(joinedload(Change.asset)).order_by(Change.id.desc()).limit(_RECENT)
    ).all()
    return page(request, "overview.html", caller, counts=counts, kinds=KINDS, changes=recent)
