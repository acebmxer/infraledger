"""Turn multi-factor authentication off from the server, for someone who lost their second
factor and their recovery codes:

docker compose exec web python -m app.resetmfa USERNAME
"""

from __future__ import annotations

import sys

from sqlalchemy.orm import Session

from app import audit, mfa
from app.config import load_settings
from app.db import make_engine
from app.users import UserError, find_user


def reset(db: Session, username: str) -> str:
    user = find_user(db, username)
    if user is None:
        raise UserError(f"There is no account named {username}.")
    if not mfa.factors(db, user):
        raise UserError(f"{user.username} has no multi-factor authentication to turn off.")
    mfa.turn_off(db, user)
    audit.record(
        db, "MFA turned off", username=user.username, ip="server", detail="with app.resetmfa"
    )
    db.commit()
    return user.username


def main() -> None:
    if len(sys.argv) != 2:
        sys.exit("Usage: python -m app.resetmfa USERNAME")
    with Session(make_engine(load_settings().database_url)) as db:
        try:
            name = reset(db, sys.argv[1])
        except UserError as exc:
            sys.exit(str(exc))
    print(f"{name} signs in with the password alone now, and can set it up again.")


if __name__ == "__main__":
    main()
