"""The web app: builds the FastAPI app and wires everything up."""

from __future__ import annotations

import logging
import secrets
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from urllib.parse import quote

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import Response
from fastapi.staticfiles import StaticFiles
from sqlalchemy import exists, select
from sqlalchemy.orm import sessionmaker
from sqlalchemy.orm.exc import ObjectDeletedError
from starlette.exceptions import HTTPException

from app import __version__, zone
from app.config import Settings
from app.db import make_engine
from app.dependencies import (
    STATIC_DIR,
    CsrfFailed,
    Forbidden,
    JoinedElsewhere,
    RedirectToLogin,
    page,
    redirect,
    security_headers,
)
from app.models import User
from app.routes import (
    account,
    activity,
    assets,
    auth,
    changes,
    duplicates,
    export,
    health,
    logins,
    mfa,
    netmap,
    overview,
    racks,
    setup,
    sources,
    updates,
    users,
)
from app.routes import zone as zone_page

log = logging.getLogger("infraledger.web")

_PROBLEMS = {
    404: "There is nothing at this address.",
    413: "That form is too large.",
}


@asynccontextmanager
async def _lifespan(app: FastAPI) -> AsyncIterator[None]:
    with app.state.sessions() as db:
        nobody = not db.scalar(select(exists().where(User.id.is_not(None))))
        app.state.settings = zone.applied(db, app.state.settings)
    if nobody:
        # Whoever can read this log runs the server, so they get the first account.
        app.state.setup_code = secrets.token_hex(8)
        log.warning(
            "No accounts yet. Open InfraLedger in a browser and make the first one "
            "with this setup code: %s",
            app.state.setup_code,
        )
    log.info("InfraLedger %s started", __version__)
    yield
    app.state.engine.dispose()


def create_app(settings: Settings) -> FastAPI:
    app = FastAPI(
        title="InfraLedger",
        version=__version__,
        lifespan=_lifespan,
        # These pages need no sign-in in FastAPI, so they stay off.
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
    )
    # Replaced when an admin chooses a time zone; app/zone.py.
    app.state.settings = settings
    app.state.engine = make_engine(settings.database_url)
    app.state.sessions = sessionmaker(app.state.engine, expire_on_commit=False)
    # Set only while there are no accounts; app/routes/setup.py clears it.
    app.state.setup_code = None

    @app.exception_handler(RedirectToLogin)
    def _sign_in_first(request: Request, exc: RedirectToLogin) -> Response:
        return redirect(f"/login?next={quote(exc.next_url, safe='/')}")

    @app.exception_handler(JoinedElsewhere)
    def _joined(request: Request, exc: JoinedElsewhere) -> Response:
        return redirect(f"/assets/{exc.asset_id}")

    @app.exception_handler(CsrfFailed)
    def _old_form(request: Request, exc: CsrfFailed) -> Response:
        message = "This form is no longer valid. Go back, reload the page and try again."
        return page(request, "error.html", title="Form not accepted", message=message, status=403)

    @app.exception_handler(Forbidden)
    def _not_allowed(request: Request, exc: Forbidden) -> Response:
        message = f"This needs the {exc.needed} role; your account is {exc.user.role}."
        return page(request, "error.html", title="Not allowed", message=message, status=403)

    @app.exception_handler(HTTPException)
    def _problem(request: Request, exc: HTTPException) -> Response:
        message = _PROBLEMS.get(exc.status_code, "InfraLedger could not read that request.")
        return page(
            request,
            "error.html",
            title="Not found" if exc.status_code == 404 else "Not accepted",
            message=message,
            status=exc.status_code,
        )

    @app.exception_handler(ObjectDeletedError)
    def _gone(request: Request, exc: ObjectDeletedError) -> Response:
        message = "It was deleted while InfraLedger was working on this page."
        return page(request, "error.html", title="Not found", message=message, status=404)

    @app.exception_handler(RequestValidationError)
    def _bad_address(request: Request, exc: RequestValidationError) -> Response:
        return page(request, "error.html", title="Not found", message=_PROBLEMS[404], status=404)

    app.middleware("http")(security_headers)
    app.mount("/static", StaticFiles(directory=STATIC_DIR), name="static")
    for module in (
        health,
        setup,
        auth,
        overview,
        racks,
        netmap,
        assets,
        changes,
        duplicates,
        export,
        sources,
        logins,
        users,
        activity,
        updates,
        zone_page,
        account,
        mfa,
    ):
        app.include_router(module.router)
    return app
