"""The rack view: every rack in service, side by side."""

from __future__ import annotations

from fastapi import APIRouter, Request
from fastapi.responses import Response

from app import assets as ledger
from app.dependencies import Db, Viewer, page
from app.fields import RACK

router = APIRouter(prefix="/racks")


@router.get("")
def racks(request: Request, db: Db, caller: Viewer) -> Response:
    found = db.scalars(ledger.listed(RACK, "active", people=False)).all()
    places = ledger.places_in(db, [rack.id for rack in found])
    return page(
        request,
        "racks.html",
        caller,
        racks=[
            (
                rack,
                ledger.draw(rack, places[rack.id]),
                ledger.rack_height(rack) - sum(place.height for place in places[rack.id]),
            )
            for rack in found
        ],
    )
