"""Accounts and what each role may do."""

from __future__ import annotations

import re

from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.models import User
from app.security import DUMMY_HASH, end_user_sessions, hash_password, verify_password

# From least to most; each role may do everything the ones before it may.
ROLES = {
    "viewer": "looks at everything recorded",
    "editor": "looks, adds, edits and retires",
    "admin": "does everything, users and stored logins included",
}
MIN_PASSWORD = 12
MAX_PASSWORD = 200

_USERNAME = re.compile(r"[A-Za-z0-9._@-]{1,64}")


class UserError(ValueError):
    """The change cannot be made; the message is shown to the person."""


def role_allows(role: str, needed: str) -> bool:
    order = list(ROLES)
    return order.index(role) >= order.index(needed)


def check_password(password: str, again: str) -> None:
    if not MIN_PASSWORD <= len(password) <= MAX_PASSWORD:
        raise UserError(f"A password needs {MIN_PASSWORD} to {MAX_PASSWORD} characters.")
    if password != again:
        raise UserError("The two passwords are not the same.")


def find_user(db: Session, username: str) -> User | None:
    return db.scalar(select(User).where(func.lower(User.username) == username.lower()))


def authenticate(db: Session, username: str, password: str) -> User | None:
    """The account, if the password is right and it is not disabled."""
    user = find_user(db, username)
    right = verify_password(
        password[: MAX_PASSWORD + 1], user.password_hash if user else DUMMY_HASH
    )
    return user if user and right and not user.disabled else None


def create_user(db: Session, username: str, password: str, again: str, role: str) -> User:
    if not _USERNAME.fullmatch(username):
        raise UserError(
            "A username has 1 to 64 letters, digits, dots, dashes, underscores or @ signs."
        )
    if role not in ROLES:
        raise UserError("Choose a role from the list.")
    check_password(password, again)
    if find_user(db, username):
        raise UserError(f"There is already an account named {username}.")
    user = User(username=username, password_hash=hash_password(password), role=role)
    db.add(user)
    try:
        db.flush()
    except IntegrityError as exc:  # someone else added the same name just now
        raise UserError(f"There is already an account named {username}.") from exc
    return user


def set_password(
    db: Session, user: User, password: str, again: str, *, keep_session: str | None = None
) -> None:
    """Change a password and sign the account out everywhere else."""
    check_password(password, again)
    user.password_hash = hash_password(password)
    end_user_sessions(db, user, keep=keep_session)


def _keep_an_admin(db: Session, user: User) -> None:
    """Refuse a change that would leave nobody able to manage InfraLedger."""
    # Locked, so two admins removing each other at the same moment cannot both succeed.
    admins = db.scalars(
        select(User.id)
        .where(User.role == "admin", User.disabled.is_(False))
        .order_by(User.id)
        .with_for_update()
    ).all()
    if set(admins) <= {user.id}:
        raise UserError("This is the only active admin. Make another account an admin first.")


def set_role(db: Session, user: User, role: str) -> None:
    if role not in ROLES:
        raise UserError("Choose a role from the list.")
    if role != "admin":
        _keep_an_admin(db, user)
    user.role = role


def set_disabled(db: Session, user: User, disabled: bool) -> None:
    if disabled:
        _keep_an_admin(db, user)
        end_user_sessions(db, user)
    user.disabled = disabled


def delete_user(db: Session, user: User) -> None:
    _keep_an_admin(db, user)
    db.delete(user)
