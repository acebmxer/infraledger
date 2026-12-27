"""The front page: how much is recorded, and what changed last."""

from __future__ import annotations

from fastapi import APIRouter, Request
from fastapi.responses import Response
from sqlalchemy import func, select
from sqlalchemy.orm import joinedload

from app import assets as ledger
from app import matching, mfa, sources
from app.dependencies import AppSettings, Db, Viewer, page
from app.fields import MACHINE_ACCOUNT
from app.models import Asset, Change

router = APIRouter()

_RECENT = 15


@router.get("/")
def overview(request: Request, db: Db, settings: AppSettings, caller: Viewer) -> Response:
    kinds = caller.kinds
    counts = {key: {"active": 0, "retired": 0} for key in kinds}
    rows = db.execute(
        select(Asset.kind, Asset.status, func.count()).group_by(Asset.kind, Asset.status)
    )
    for kind, status, number in rows:
        if kind in counts and status in counts[kind]:
            counts[kind][status] = number
    if caller.directory:
        # With those that are one with their machine.
        accounts = db.execute(
            select(Asset.status, func.count())
            .where(ledger.of_kind(MACHINE_ACCOUNT))
            .group_by(Asset.status)
        )
        counts[MACHINE_ACCOUNT] |= {k: n for k, n in accounts if k in ("active", "retired")}
    query = select(Change).options(joinedload(Change.asset), joinedload(Change.source))
    query = query.order_by(Change.id.desc())
    if not caller.may("editor"):
        query = query.where(ledger.without_people())
    recent = db.scalars(query.limit(_RECENT)).all()
    alerts = [
        (source, level, words)
        for source in db.scalars(sources.listed())
        for level, words in sources.problems(db, source, settings.timezone)
    ]
    return page(
        request,
        "overview.html",
        caller,
        counts=counts,
        kinds=kinds,
        changes=recent,
        alerts=alerts,
        duplicates=matching.count_open(db),
        recommend_mfa=not caller.user.mfa_later and not mfa.factors(db, caller.user),
    )
