"""The time zone of the pages, chosen by an admin for everyone."""

from __future__ import annotations

from fastapi import APIRouter, Request
from fastapi.responses import Response

from app import audit, zone
from app.dependencies import Admin, AppSettings, CheckedForm, Db, page, redirect
from app.security import client_ip, utcnow

router = APIRouter(prefix="/timezone")


@router.get("")
def show(request: Request, db: Db, settings: AppSettings, caller: Admin) -> Response:
    current = settings.timezone.key
    return page(
        request,
        "timezone.html",
        caller,
        zones=zone.groups(current),
        chosen=current,
        now=utcnow(),
        # UTC is what an install has when nobody chose.
        suggest=current == "UTC" and zone.chosen(db) is None,
    )


@router.post("")
def choose(
    request: Request, db: Db, settings: AppSettings, caller: Admin, form: CheckedForm
) -> Response:
    before, name = settings.timezone.key, form.get("timezone", "")
    try:
        zone.check(name, before)
    except zone.ZoneError as exc:
        return page(
            request,
            "timezone.html",
            caller,
            zones=zone.groups(before),
            chosen=before,
            now=utcnow(),
            suggest=False,
            error=str(exc),
            status=400,
        )
    zone.keep(db, name)
    if name != before:
        ip = client_ip(request)
        detail = f"{before} → {name}"
        audit.record(db, "time zone changed", username=caller.name, ip=ip, detail=detail)
    db.commit()
    request.app.state.settings = zone.applied(db, settings)
    return redirect("/timezone")
