"""The activity log, for admins, and how long it is kept."""

from __future__ import annotations

from fastapi import APIRouter, Request
from fastapi.responses import Response
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app import audit
from app.dependencies import Admin, AppSettings, Caller, CheckedForm, Db, page, redirect
from app.models import AuditEvent
from app.paging import PageNumber, take_page
from app.routes.account import CONFIRM_HINT, confirm_problem
from app.security import client_ip, confirmed

router = APIRouter(prefix="/activity")


@router.get("")
def activity(request: Request, db: Db, caller: Admin, number: PageNumber = 1) -> Response:
    found = take_page(db, select(AuditEvent).order_by(AuditEvent.id.desc()), number)
    days = audit.kept_days(db)
    return page(request, "activity.html", caller, found=found, chosen={}, days=days)


def _show(
    request: Request, db: Session, caller: Caller, typed: str, *, status: int = 200, **extra: object
) -> Response:
    count, oldest = db.execute(select(func.count(), func.min(AuditEvent.at))).one()
    return page(
        request,
        "activity_keep.html",
        caller,
        typed=typed,
        count=count,
        oldest=oldest,
        min_days=audit.MIN_DAYS,
        ask=not confirmed(db, caller.token),
        confirm_hint=CONFIRM_HINT,
        status=status,
        **extra,
    )


@router.get("/keep")
def show_keep(request: Request, db: Db, caller: Admin) -> Response:
    return _show(request, db, caller, str(audit.kept_days(db) or ""))


@router.post("/keep")
def keep(
    request: Request, db: Db, settings: AppSettings, caller: Admin, form: CheckedForm
) -> Response:
    typed, before = form.get("days", ""), audit.kept_days(db)
    try:
        days = audit.days_from(typed)
    except audit.KeepError as exc:
        return _show(request, db, caller, typed, error=str(exc), status=400)
    if days == before:
        return redirect("/activity")
    # What is deleted cannot be brought back, and it may be what tells on somebody.
    if days and (before is None or days < before):
        problem = confirm_problem(request, db, settings, caller, form)
        if problem:
            return _show(request, db, caller, typed, error=problem[0], status=problem[1])
    audit.keep(db, days)
    detail = f"{audit.in_words(before)} → {audit.in_words(days)}"
    ip = client_ip(request)
    audit.record(db, "time to keep this log changed", username=caller.name, ip=ip, detail=detail)
    db.commit()
    return redirect("/activity")
