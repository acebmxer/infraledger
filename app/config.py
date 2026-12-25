"""Settings, read from the environment once at start."""

from __future__ import annotations

import os
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path
from zoneinfo import ZoneInfo

from sqlalchemy.engine import URL, make_url

SECRET_KEY_FILE = "secret.key"
CERT_FILE = "tls.crt"
KEY_FILE = "tls.key"
DB_PASSWORD_FILE = "password"
# What the web pages and the worker sign in to the database as. It can read and write rows, and
# nothing else; app/upgrade.py makes it.
APP_ACCOUNT = "infraledger_app"

# self   HTTPS answered by the app itself, with its own certificate or a given one
# proxy  plain HTTP behind a reverse proxy that does HTTPS
# off    plain HTTP, nothing encrypted
TLS_MODES = ("self", "proxy", "off")


class ConfigError(RuntimeError):
    """A setting is missing or cannot be used; the message says which."""


@dataclass(frozen=True)
class Settings:
    # Left out of repr so neither can reach a log through a printed Settings.
    database_url: URL = field(repr=False)
    secret_key: str = field(repr=False)
    # Where the certificate goes that InfraLedger makes for itself.
    cert_dir: Path = Path("/keys")
    tls: str = "self"
    tls_cert: Path | None = None
    tls_key: Path | None = None
    hostname: str = "localhost"
    trusted_proxies: str = ""
    session_hours: int = 12
    session_max_hours: int = 168
    login_max_attempts: int = 5
    login_lockout_minutes: int = 15
    # Until one is chosen in the web pages (app/zone.py).
    timezone: ZoneInfo = ZoneInfo("UTC")
    log_level: str = "INFO"

    @property
    def secure_cookies(self) -> bool:
        return self.tls != "off"


def _whole_number(env: Mapping[str, str], name: str, default: int) -> int:
    raw = env.get(name, "").strip()
    if not raw:
        return default
    try:
        value = int(raw)
    except ValueError:
        value = 0
    if not 1 <= value <= 100_000:
        raise ConfigError(f"{name} must be a whole number from 1 to 100000, not {raw!r}")
    return value


def _read_secret(path: Path, what: str) -> str:
    try:
        value = path.read_text(encoding="utf-8").strip()
    except OSError as exc:
        raise ConfigError(f"cannot read the {what} at {path}: {exc.strerror}") from exc
    if not value:
        raise ConfigError(f"the {what} at {path} is empty")
    return value


def app_password(env: Mapping[str, str]) -> str:
    """The password of APP_ACCOUNT, or empty where that is not used: with a database of one's
    own, and with a docker-compose.yml from before 0.2.0, which has no volume for it."""
    if env.get("INFRALEDGER_DATABASE_URL", "").strip():
        return ""
    path = Path(env.get("INFRALEDGER_APP_PASSWORD_DIR", "/apppass")) / DB_PASSWORD_FILE
    return _read_secret(path, "password of the app's database account") if path.exists() else ""


def database_url(env: Mapping[str, str], *, main: bool = False) -> URL:
    """INFRALEDGER_DATABASE_URL if set, else the Compose stack's own database. ``main``: as the
    account that owns everything in it, also where the app has one of its own."""
    given = env.get("INFRALEDGER_DATABASE_URL", "").strip()
    if given:
        return make_url(given).set(drivername="postgresql+psycopg")
    username, password = APP_ACCOUNT, "" if main else app_password(env)
    if not password:
        folder = Path(env.get("INFRALEDGER_DB_PASSWORD_DIR", "/dbpass"))
        username = "infraledger"
        password = _read_secret(folder / DB_PASSWORD_FILE, "database password")
    return URL.create(
        "postgresql+psycopg",
        username=username,
        password=password,
        host=env.get("INFRALEDGER_DB_HOST", "db"),
        database="infraledger",
    )


def log_level(env: Mapping[str, str]) -> str:
    level = env.get("INFRALEDGER_LOG_LEVEL", "").strip().upper() or "INFO"
    if level not in ("DEBUG", "INFO", "WARNING", "ERROR"):
        raise ConfigError(
            f"INFRALEDGER_LOG_LEVEL must be debug, info, warning or error, not {level!r}"
        )
    return level


def load_settings(env: Mapping[str, str] | None = None) -> Settings:
    env = os.environ if env is None else env

    tls = env.get("INFRALEDGER_TLS", "self").strip().lower() or "self"
    if tls not in TLS_MODES:
        raise ConfigError(f"INFRALEDGER_TLS must be one of {', '.join(TLS_MODES)}, not {tls!r}")
    cert = env.get("INFRALEDGER_TLS_CERT", "").strip()
    key = env.get("INFRALEDGER_TLS_KEY", "").strip()
    if bool(cert) != bool(key):
        raise ConfigError("INFRALEDGER_TLS_CERT and INFRALEDGER_TLS_KEY must be set together")

    zone = env.get("INFRALEDGER_TIMEZONE", "").strip() or "UTC"
    try:
        timezone = ZoneInfo(zone)
    except (KeyError, ValueError, OSError) as exc:
        raise ConfigError(f"INFRALEDGER_TIMEZONE is not a known time zone: {zone!r}") from exc

    level = log_level(env)
    keys_dir = Path(env.get("INFRALEDGER_KEYS_DIR", "/keys"))
    return Settings(
        database_url=database_url(env),
        secret_key=_read_secret(keys_dir / SECRET_KEY_FILE, "secret key"),
        cert_dir=Path(env.get("INFRALEDGER_CERT_DIR", "").strip() or keys_dir),
        tls=tls,
        tls_cert=Path(cert) if cert else None,
        tls_key=Path(key) if key else None,
        hostname=env.get("INFRALEDGER_HOSTNAME", "").strip() or "localhost",
        trusted_proxies=env.get("INFRALEDGER_TRUSTED_PROXIES", "").strip(),
        session_hours=_whole_number(env, "INFRALEDGER_SESSION_HOURS", 12),
        session_max_hours=_whole_number(env, "INFRALEDGER_SESSION_MAX_HOURS", 168),
        login_max_attempts=_whole_number(env, "INFRALEDGER_LOGIN_MAX_ATTEMPTS", 5),
        login_lockout_minutes=_whole_number(env, "INFRALEDGER_LOGIN_LOCKOUT_MINUTES", 15),
        timezone=timezone,
        log_level=level,
    )
