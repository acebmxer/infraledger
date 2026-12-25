"""For the container health check: whether the app and its database answer."""

from __future__ import annotations

from fastapi import APIRouter
from fastapi.responses import PlainTextResponse
from sqlalchemy import text
from sqlalchemy.exc import SQLAlchemyError

from app.dependencies import Db

router = APIRouter()


@router.get("/healthz")
def healthz(db: Db) -> PlainTextResponse:
    try:
        db.execute(text("SELECT 1"))
    except SQLAlchemyError:
        return PlainTextResponse("database unavailable", status_code=503)
    return PlainTextResponse("ok")
