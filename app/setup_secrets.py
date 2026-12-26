"""Creates the stack's own secrets before anything else starts.

Run by the short-lived ``setup`` container. It writes random values, each only if it is not
there yet: the key that encrypts stored logins, the main password of the database, and the
password of the account that the app uses there. The key lives on a different volume from the
database, so a copy of the database alone does not give up the stored logins.

A docker-compose.yml from before 0.2.0 has no volumes for that last password and for the
certificate. Then those are left out, and all works as it did.
"""

from __future__ import annotations

import os
import secrets
from pathlib import Path

from app.config import CERT_FILE, DB_PASSWORD_FILE, KEY_FILE, SECRET_KEY_FILE


def _write(path: Path, content: str, mode: int) -> None:
    # Written beside it and renamed, so an interrupted start cannot leave half a key.
    draft = path.with_suffix(".new")
    draft.unlink(missing_ok=True)
    with os.fdopen(os.open(draft, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w") as handle:
        handle.write(content)
        handle.flush()
        os.fsync(handle.fileno())
    draft.chmod(mode)
    draft.replace(path)


def create_once(path: Path, mode: int) -> bool:
    """Write a random value to ``path`` unless one is there. True if written."""
    if path.exists() and path.stat().st_size > 0:
        return False
    _write(path, secrets.token_urlsafe(48), mode)
    return True


def move_certificate(keys: Path, certs: Path) -> bool:
    """Take over the certificate that was made beside the key before it had a volume of its own,
    so that browsers do not warn again. The old one stays, for who goes back."""
    old = keys / KEY_FILE, keys / CERT_FILE
    if (certs / CERT_FILE).exists() or not all(path.exists() for path in old):
        return False
    for path, mode in zip(old, (0o600, 0o644), strict=True):
        _write(certs / path.name, path.read_text(), mode)
    return True


def main() -> None:
    keys = Path(os.environ.get("INFRALEDGER_KEYS_DIR", "/keys"))
    dbpass = Path(os.environ.get("INFRALEDGER_DB_PASSWORD_DIR", "/dbpass"))
    apppass = Path(os.environ.get("INFRALEDGER_APP_PASSWORD_DIR", "/apppass"))
    certs = Path(os.environ.get("INFRALEDGER_CERT_DIR", "/cert"))
    if create_once(keys / SECRET_KEY_FILE, 0o400):
        print("created the key that encrypts stored logins")
    # The database container runs as another user, so this one has to be readable
    # by it. Only this stack's containers mount the volume.
    if create_once(dbpass / DB_PASSWORD_FILE, 0o444):
        print("created the database password")
    # Without a volume, these are on the container's read-only file system.
    if os.access(apppass, os.W_OK) and create_once(apppass / DB_PASSWORD_FILE, 0o400):
        print("created the password of the app's database account")
    if os.access(certs, os.W_OK) and move_certificate(keys, certs):
        print("moved the certificate to its own volume")


if __name__ == "__main__":
    main()
