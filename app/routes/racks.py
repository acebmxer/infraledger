"""The rack view: every rack in service, side by side, from the front, the back or both."""

from __future__ import annotations

from fastapi import APIRouter, Request
from fastapi.responses import Response

from app import assets as ledger
from app.dependencies import Db, Viewer, page
from app.fields import FACES, RACK

router = APIRouter(prefix="/racks")


# What the page can show.
VIEWS = {"": "Front and back"} | FACES


@router.get("")
def racks(request: Request, db: Db, caller: Viewer, side: str = "") -> Response:
    side = side if side in VIEWS else ""
    sides = [side] if side else list(FACES)
    found = db.scalars(ledger.listed(RACK, "active", people=False)).all()
    inside = ledger.contents_of(db, [rack.id for rack in found])
    drawn = [
        (rack, {one: ledger.draw(rack, inside[rack.id], one) for one in sides}) for rack in found
    ]
    return page(
        request,
        "racks.html",
        caller,
        side=side,
        views=VIEWS,
        faces=FACES,
        racks=[
            (
                rack,
                [
                    (one, units, sum(unit.item is None for unit in units))
                    for one, units in by_side.items()
                ],
            )
            for rack, by_side in drawn
        ],
    )
