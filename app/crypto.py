"""Encryption for the logins held in the database.

AES-GCM with a key derived from the secret key file, which is kept on its own
volume and never in the database. Losing or changing that file makes every
stored login unreadable; they then have to be entered again.
"""

from __future__ import annotations

import base64
import os

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

# Keeps this use of the secret key apart from form tokens (app/security.py).
_KEY_INFO = b"infraledger-stored-login-v1"
_NONCE_BYTES = 12


class DecryptionError(RuntimeError):
    """The value was altered, or was encrypted with a different secret key."""


def _cipher(secret_key: str) -> AESGCM:
    hkdf = HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=_KEY_INFO)
    return AESGCM(hkdf.derive(secret_key.encode("utf-8")))


def encrypt(plaintext: str, secret_key: str, *, owner: str) -> str:
    """Encrypt for storage. ``owner`` ties the result to one database row, so a
    value copied onto another row does not decrypt there."""
    nonce = os.urandom(_NONCE_BYTES)
    sealed = _cipher(secret_key).encrypt(nonce, plaintext.encode("utf-8"), owner.encode("utf-8"))
    return base64.b64encode(nonce + sealed).decode("ascii")


def decrypt(stored: str, secret_key: str, *, owner: str) -> str:
    try:
        raw = base64.b64decode(stored, validate=True)
        nonce, sealed = raw[:_NONCE_BYTES], raw[_NONCE_BYTES:]
        return _cipher(secret_key).decrypt(nonce, sealed, owner.encode("utf-8")).decode("utf-8")
    except (InvalidTag, ValueError) as exc:
        raise DecryptionError("cannot decrypt with the current secret key") from exc
