"""Whether a newer InfraLedger is out, and how to get it. For admins."""

from __future__ import annotations

from fastapi import APIRouter, Request
from fastapi.responses import Response

from app import PUBLISHED, __version__, audit, notes, updates
from app.dependencies import Admin, CheckedForm, Db, page, redirect
from app.security import client_ip

router = APIRouter(prefix="/updates")


@router.get("")
def show(request: Request, db: Db, caller: Admin) -> Response:
    now = updates.state(db)
    offer = updates.on_offer(now)
    files = f"{updates.REPOSITORY}/blob/v{offer.version}" if offer else ""
    return page(
        request,
        "updates.html",
        caller,
        now=now,
        betas=updates.with_betas(now),
        offer=offer,
        notes=notes.html(offer.notes, files) if offer else "",
        published=bool(PUBLISHED),
        runs_beta=updates.is_beta(__version__),
        repository=updates.REPOSITORY,
    )


@router.post("")
def choose(request: Request, db: Db, caller: Admin, form: CheckedForm) -> Response:
    enabled, betas = form.get("enabled") == "yes", form.get("betas") == "yes"
    if updates.choose(db, enabled=enabled, betas=betas):
        detail = f"{'on' if enabled else 'off'}, {'with' if betas else 'without'} betas"
        ip = client_ip(request)
        audit.record(db, "update check changed", username=caller.name, ip=ip, detail=detail)
    db.commit()
    return redirect("/updates")
