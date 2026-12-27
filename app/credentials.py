"""Stored logins: what a sync signs in with.

Each kind lists its fields. The ones marked secret are encrypted together
(app/crypto.py) and never leave this module except through ``read_secrets``,
which is for collectors; no page may call it.
"""

from __future__ import annotations

import json
import uuid
from collections.abc import Mapping
from dataclasses import dataclass

from sqlalchemy import exists, func, or_, select
from sqlalchemy.orm import Session

from app.crypto import DecryptionError, decrypt, encrypt
from app.models import Credential, Source, SourceWay, source_logins
from app.security import utcnow


class CredentialError(ValueError):
    """The login cannot be saved or deleted; the message is shown to the person."""


@dataclass(frozen=True)
class LoginField:
    key: str
    label: str
    secret: bool = False
    required: bool = True
    long: bool = False
    options: tuple[str, ...] = ()


KINDS: dict[str, tuple[str, tuple[LoginField, ...]]] = {
    "password": (
        "Username and password",
        (LoginField("username", "Username"), LoginField("password", "Password", secret=True)),
    ),
    "token": ("API token or key", (LoginField("token", "Token", secret=True),)),
    "ssh_key": (
        "SSH key",
        (
            LoginField("username", "Username"),
            LoginField("private_key", "Private key", secret=True, long=True),
            LoginField("passphrase", "Key passphrase", secret=True, required=False),
        ),
    ),
    "snmp_v3": (
        "SNMPv3 user",
        (
            LoginField("username", "Username"),
            LoginField(
                "auth_protocol", "Sign-in method", options=("SHA-256", "SHA-512", "SHA-1", "MD5")
            ),
            LoginField("auth_password", "Sign-in password", secret=True),
            LoginField("privacy_protocol", "Encryption", options=("AES-128", "AES-256", "DES")),
            LoginField("privacy_password", "Encryption password", secret=True),
        ),
    ),
    "snmp_v2c": ("SNMPv2c community", (LoginField("community", "Community", secret=True),)),
}

_MAX_NAME = 100
_MAX_VALUE = 20_000


def _split(kind: str, given: Mapping[str, str], kept: Mapping[str, str]) -> tuple[dict, dict]:
    """The submitted values as (may be shown, secret). A blank secret keeps the stored one."""
    public: dict[str, str] = {}
    secret: dict[str, str] = {}
    for item in KINDS[kind][1]:
        value = given.get(item.key, "")
        if not item.secret:
            value = value.strip()
        elif item.long and value:
            # A key pasted into a form arrives with Windows line ends, which SSH refuses.
            value = value.replace("\r\n", "\n").strip() + "\n"
        if item.secret and not value.strip():
            value = kept.get(item.key, "")
        if len(value) > _MAX_VALUE:
            raise CredentialError(f"{item.label} is too long.")
        if item.required and not value:
            raise CredentialError(f"{item.label} is missing.")
        if item.options and value not in item.options:
            raise CredentialError(f"Choose the {item.label.lower()} from the list.")
        (secret if item.secret else public)[item.key] = value
    return public, secret


def _check_name(db: Session, name: str, own_id: uuid.UUID | None) -> str:
    name = name.strip()
    if not 1 <= len(name) <= _MAX_NAME:
        raise CredentialError(f"A name needs 1 to {_MAX_NAME} characters.")
    taken = db.scalar(select(Credential.id).where(func.lower(Credential.name) == name.lower()))
    if taken is not None and taken != own_id:
        raise CredentialError(f"There is already a login named {name}.")
    return name


def _seal(row_id: uuid.UUID, secret: dict[str, str], secret_key: str) -> str:
    return encrypt(json.dumps(secret), secret_key, owner=str(row_id))


def create(
    db: Session, kind: str, name: str, given: Mapping[str, str], *, secret_key: str, by: str
) -> Credential:
    if kind not in KINDS:
        raise CredentialError("Choose a kind of login from the list.")
    name = _check_name(db, name, None)
    public, secret = _split(kind, given, {})
    row_id = uuid.uuid4()
    row = Credential(
        id=row_id,
        name=name,
        kind=kind,
        public=public,
        secret=_seal(row_id, secret, secret_key),
        changed_by=by,
    )
    db.add(row)
    db.flush()
    return row


def update(
    db: Session, row: Credential, name: str, given: Mapping[str, str], *, secret_key: str, by: str
) -> None:
    name = _check_name(db, name, row.id)
    try:
        kept = read_secrets(row, secret_key)
    except DecryptionError:
        kept = {}  # then every secret has to be typed again
    public, secret = _split(row.kind, given, kept)
    row.name = name
    row.public = public
    row.secret = _seal(row.id, secret, secret_key)
    row.changed_by = by
    row.changed_at = utcnow()


def delete(db: Session, row: Credential) -> None:
    used = [exists().where(table.credential_id == row.id) for table in (Source, SourceWay)]
    used.append(exists().where(source_logins.c.credential_id == row.id))
    if db.scalar(select(or_(*used))):
        raise CredentialError("A source still uses this login. Give the source another one first.")
    db.delete(row)


def read_secrets(row: Credential, secret_key: str) -> dict[str, str]:
    return json.loads(decrypt(row.secret, secret_key, owner=str(row.id)))


def readable(row: Credential, secret_key: str) -> bool:
    """Whether the current secret key still opens this login."""
    try:
        read_secrets(row, secret_key)
    except DecryptionError:
        return False
    return True
