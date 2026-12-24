"""The network map, as a drawing and as a list."""

from __future__ import annotations

from fastapi import APIRouter, Request
from fastapi.responses import Response

from app import netmap
from app.dependencies import Db, Viewer, page

router = APIRouter(prefix="/map")


@router.get("")
def network_map(request: Request, db: Db, caller: Viewer) -> Response:
    found = netmap.build(db)
    return page(
        request,
        "map.html",
        caller,
        found=found,
        drawing=netmap.drawing(found),
        how=netmap.HOW,
        strangers=[node for node in found.nodes if not node.asset_id],
    )
