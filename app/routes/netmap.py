"""The network map, as a drawing and as a list."""

from __future__ import annotations

from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import Response

from app import netmap
from app.dependencies import CheckedForm, Db, Viewer, page, redirect

router = APIRouter(prefix="/map")


@router.get("")
def network_map(request: Request, db: Db, caller: Viewer) -> Response:
    clients = caller.user.map_clients
    found = netmap.build(db, clients=clients)
    return page(
        request,
        "map.html",
        caller,
        found=found,
        drawing=netmap.view(db, caller.user, found),
        layouts=netmap.LAYOUTS,
        how=netmap.HOW,
        strangers=[node for node in found.nodes if not node.url],
        clients=clients,
        clients_told=clients or netmap.tells_clients(db),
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


@router.post("/clients")
def show_clients(db: Db, caller: Viewer, form: CheckedForm) -> Response:
    if (wanted := form.get("clients")) not in ("yes", "no"):
        raise HTTPException(400)
    caller.user.map_clients = wanted == "yes"
    db.commit()
    return redirect("/map")


@router.post("/fold")
def keep_fold(db: Db, caller: Viewer, form: CheckedForm) -> Response:
    """Sent by app/static/map.js after a branch was folded away or opened."""
    layout, shut = _layout(form), form.get("shut")
    if shut not in ("yes", "no"):
        raise HTTPException(400)
    if not netmap.keep_fold(db, caller.user, layout, form.get("key", ""), shut=shut == "yes"):
        raise HTTPException(400)
    db.commit()
    return Response(status_code=204)


@router.post("/places")
def keep_places(db: Db, caller: Viewer, form: CheckedForm) -> Response:
    """Sent by app/static/map.js after something was moved."""
    if not netmap.keep_places(db, caller.user, _layout(form), form.get("places", "")):
        raise HTTPException(400)
    db.commit()
    return Response(status_code=204)


@router.post("/arrange")
def arrange_again(db: Db, caller: Viewer, form: CheckedForm) -> Response:
    netmap.forget_view(db, caller.user, _layout(form))
    db.commit()
    return redirect("/map")
