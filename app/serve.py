"""Starts the web container: upgrades the database, then serves the pages."""

from __future__ import annotations

import logging
import sys
from typing import Any

import uvicorn
from sqlalchemy.exc import OperationalError

from app.config import ConfigError, Settings, load_settings
from app.db import SchemaError, make_engine, upgrade_schema, wait_for_database
from app.logging_conf import configure_logging
from app.main import create_app
from app.tls import certificate

PORT = 8443

log = logging.getLogger("infraledger.web")


def server_options(settings: Settings) -> dict[str, Any]:
    options: dict[str, Any] = {
        "host": "0.0.0.0",
        "port": PORT,
        "log_config": None,
        "access_log": False,
        "server_header": False,
        # Without a named proxy, an address a visitor claims to have is ignored.
        "proxy_headers": bool(settings.trusted_proxies),
        "forwarded_allow_ips": settings.trusted_proxies or None,
    }
    if settings.tls == "self":
        cert, key = certificate(settings)
        options |= {"ssl_certfile": str(cert), "ssl_keyfile": str(key)}
    return options


def main() -> None:
    try:
        settings = load_settings()
        configure_logging(settings.log_level)
        options = server_options(settings)
        engine = make_engine(settings.database_url)
        wait_for_database(engine)
        upgrade_schema(engine)
        engine.dispose()
    except (ConfigError, SchemaError) as exc:
        sys.exit(f"InfraLedger cannot start: {exc}")
    except OperationalError as exc:
        sys.exit(f"InfraLedger cannot start: the database does not answer ({exc.orig})")
    if settings.tls == "off":
        log.warning("INFRALEDGER_TLS=off: passwords travel unencrypted")
    uvicorn.run(create_app(settings), **options)


if __name__ == "__main__":
    main()
