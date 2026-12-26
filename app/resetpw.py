"""Set a new password from the server, for someone who is locked out:

docker compose exec web python -m app.resetpw USERNAME

Multi-factor authentication stays as it is; app/resetmfa.py turns that off.
"""

from __future__ import annotations

import getpass
import sys

from sqlalchemy.orm import Session

from app import audit, mfa
from app.config import load_settings
from app.db import make_engine
from app.users import UserError, find_user, set_password


def reset(db: Session, username: str, password: str, again: str) -> str:
    user = find_user(db, username)
    if user is None:
        raise UserError(f"There is no account named {username}.")
    set_password(db, user, password, again)
    user.disabled = False
    audit.record(
        db, "password reset", username=user.username, ip="server", detail="with app.resetpw"
    )
    db.commit()
    return user.username


def main() -> None:
    if len(sys.argv) != 2:
        sys.exit("Usage: python -m app.resetpw USERNAME")
    password = getpass.getpass("New password: ")
    again = getpass.getpass("New password again: ")
    with Session(make_engine(load_settings().database_url)) as db:
        try:
            name = reset(db, sys.argv[1], password, again)
            user = find_user(db, name)
            still = bool(user and mfa.factors(db, user))
        except UserError as exc:
            sys.exit(str(exc))
    print(f"{name} has a new password, is enabled, and is signed out everywhere.")
    if still:
        print("The second factor is still asked for. To turn that off as well:")
        print(f"docker compose exec web python -m app.resetmfa {name}")


if __name__ == "__main__":
    main()
