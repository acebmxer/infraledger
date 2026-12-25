"""The activity log, for admins."""

from __future__ import annotations

from fastapi import APIRouter, Request
from fastapi.responses import Response
from sqlalchemy import select

from app.dependencies import Admin, Db, page
from app.models import AuditEvent
from app.paging import PageNumber, take_page

router = APIRouter()


@router.get("/activity")
def activity(request: Request, db: Db, caller: Admin, number: PageNumber = 1) -> Response:
    found = take_page(db, select(AuditEvent).order_by(AuditEvent.id.desc()), number)
    return page(request, "activity.html", caller, found=found, chosen={})
