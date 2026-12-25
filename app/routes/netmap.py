"""The network map, as a drawing and as a list."""

from __future__ import annotations

from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import Response

from app import netmap
from app.dependencies import CheckedForm, Db, Viewer, page, redirect

router = APIRouter(prefix="/map")


@router.get("")
def network_map(request: Request, db: Db, caller: Viewer) -> Response:
    found = netmap.build(db)
    return page(
        request,
        "map.html",
        caller,
        found=found,
        drawing=netmap.view(db, caller.user, found),
        layouts=netmap.LAYOUTS,
        how=netmap.HOW,
        strangers=[node for node in found.nodes if not node.asset_id],
    )


# How someone looks at the map is their own, so these need no more than looking does.


def _layout(form: dict[str, str]) -> str:
    layout = form.get("layout", "")
    if layout not in netmap.LAYOUTS:
        raise HTTPException(400)
    return layout


@router.post("/layout")
def choose_layout(db: Db, caller: Viewer, form: CheckedForm) -> Response:
    caller.user.map_layout = _layout(form)
    db.commit()
    return redirect("/map")


@router.post("/places")
def keep_places(db: Db, caller: Viewer, form: CheckedForm) -> Response:
    """Sent by app/static/map.js after something was moved."""
    if not netmap.keep_places(db, caller.user, _layout(form), form.get("places", "")):
        raise HTTPException(400)
    db.commit()
    return Response(status_code=204)


@router.post("/arrange")
def arrange_again(db: Db, caller: Viewer, form: CheckedForm) -> Response:
    netmap.forget_places(db, caller.user, _layout(form))
    db.commit()
    return redirect("/map")
