"""Creates the stack's own secrets before anything else starts.

Run by the short-lived ``setup`` container. It writes two random values, each
only if it is not there yet: the key that encrypts stored logins, and the
database password. The key lives on a different volume from the database, so a
copy of the database alone does not give up the stored logins.
"""

from __future__ import annotations

import os
import secrets
from pathlib import Path

from app.config import DB_PASSWORD_FILE, SECRET_KEY_FILE


def create_once(path: Path, mode: int) -> bool:
    """Write a random value to ``path`` unless one is there. True if written."""
    if path.exists() and path.stat().st_size > 0:
        return False
    # Written beside it and renamed, so an interrupted start cannot leave half a key.
    draft = path.with_suffix(".new")
    draft.unlink(missing_ok=True)
    with os.fdopen(os.open(draft, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w") as handle:
        handle.write(secrets.token_urlsafe(48))
        handle.flush()
        os.fsync(handle.fileno())
    draft.chmod(mode)
    draft.replace(path)
    return True


def main() -> None:
    keys = Path(os.environ.get("INFRALEDGER_KEYS_DIR", "/keys"))
    dbpass = Path(os.environ.get("INFRALEDGER_DB_PASSWORD_DIR", "/dbpass"))
    if create_once(keys / SECRET_KEY_FILE, 0o400):
        print("created the key that encrypts stored logins")
    # The database container runs as another user, so this one has to be readable
    # by it. Only this stack's containers mount the volume.
    if create_once(dbpass / DB_PASSWORD_FILE, 0o444):
        print("created the database password")


if __name__ == "__main__":
    main()
