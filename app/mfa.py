"""Multi-factor authentication: what an account asks for after the password.

Each person chooses for their own account: codes from an app on a phone (TOTP, RFC 6238),
security keys and passkeys (WebAuthn), or both. Any one of them is enough to sign in, and so
is a recovery code, once. Without any of these the password alone signs in.
"""

from __future__ import annotations

import base64
import datetime as dt
import hashlib
import hmac
import json
import logging
import re
import secrets
from collections.abc import Mapping, Sequence
from typing import Any
from urllib.parse import quote, urlsplit

import segno
from fido2.server import Fido2Server, reject_cross_origin
from fido2.utils import websafe_decode, websafe_encode
from fido2.webauthn import (
    AttestedCredentialData,
    AuthenticationResponse,
    PublicKeyCredentialRpEntity,
    PublicKeyCredentialUserEntity,
    RegistrationResponse,
    ResidentKeyRequirement,
    UserVerificationRequirement,
)
from sqlalchemy import delete, func, select, update
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.config import Settings
from app.crypto import DecryptionError, decrypt, encrypt
from app.models import MfaStep, RecoveryCode, SecondFactor, User
from app.security import end_user_sessions, token_hash, utcnow

SECOND_COOKIE = "infraledger_second"
# How long someone has for the page after the password, and for adding an app or a key.
STEP_LIFE = dt.timedelta(minutes=10)

KINDS = {"app": "Authenticator app", "key": "Security key or passkey"}
MAX_FACTORS = 10
MAX_NAME = 64

_ISSUER = "InfraLedger"
_CODE_SECONDS = 30
_CODE = re.compile(r"[0-9]{6}")
_RECOVERY_CODES = 10
# Without letters and digits that look alike.
_RECOVERY_LETTERS = "abcdefghjkmnpqrstuvwxyz23456789"

log = logging.getLogger("infraledger.mfa")


class MfaError(ValueError):
    """It cannot be done or was not right; the message is shown to the person."""


# ---- what an account has ----


def factors(db: Session, user: User) -> Sequence[SecondFactor]:
    query = select(SecondFactor).where(SecondFactor.user_id == user.id)
    return db.scalars(query.order_by(SecondFactor.id)).all()


def users_with_mfa(db: Session) -> set[int]:
    return set(db.scalars(select(SecondFactor.user_id).distinct()))


def recovery_codes_left(db: Session, user: User) -> int:
    query = select(func.count()).select_from(RecoveryCode)
    return db.scalar(query.where(RecoveryCode.user_id == user.id)) or 0


def remove(db: Session, user: User, factor: SecondFactor) -> bool:
    """Remove one. True if it was the last, so that the password alone signs in again."""
    _lock(db, user)
    db.execute(delete(SecondFactor).where(SecondFactor.id == factor.id))
    if factors(db, user):
        return False
    turn_off(db, user)
    return True


def turn_off(db: Session, user: User) -> None:
    for table in (SecondFactor, RecoveryCode, MfaStep):
        db.execute(delete(table).where(table.user_id == user.id))


def _lock(db: Session, user: User) -> None:
    """One change at a time for an account."""
    db.execute(select(User.id).where(User.id == user.id).with_for_update())


def _add(db: Session, user: User, *, keep_session: str, name: str, **values: Any) -> list[str]:
    """Add one. The first also makes recovery codes, which are returned, and signs the account
    out everywhere else: those browsers were let in by the password alone."""
    _lock(db, user)
    before = len(factors(db, user))
    _room(before)
    name = " ".join(name.split())[:MAX_NAME] or KINDS[values["kind"]]
    db.add(SecondFactor(user_id=user.id, name=name, **values))
    try:
        db.flush()
    except IntegrityError as exc:
        raise MfaError("This key or passkey is already in use here.") from exc
    if before:
        return []
    end_user_sessions(db, user, keep=keep_session)
    return new_recovery_codes(db, user)


def _room(count: int) -> None:
    if count >= MAX_FACTORS:
        raise MfaError(f"An account can have {MAX_FACTORS} of these. Remove one first.")


# ---- from one page to the next ----


def begin(db: Session, user: User, token: str, purpose: str, state: Mapping[str, Any]) -> None:
    """Remember what the next page needs, in place of what this cookie had begun before."""
    if purpose != "sign-in":
        _room(len(factors(db, user)))
    new = {
        "user_id": user.id,
        "purpose": purpose,
        "state": dict(state),
        "expires_at": utcnow() + STEP_LIFE,
    }
    query = insert(MfaStep).values(token_hash=token_hash(token), **new)
    db.execute(query.on_conflict_do_update(index_elements=[MfaStep.token_hash], set_=new))


def begin_sign_in(db: Session, user: User) -> str:
    """The password was right. Returns the cookie for the page that asks for the rest."""
    token = secrets.token_urlsafe(32)
    begin(db, user, token, "sign-in", {})
    return token


def begun(db: Session, token: str | None, purpose: str) -> MfaStep | None:
    if not token:
        return None
    step = db.get(MfaStep, token_hash(token), populate_existing=True)
    if step is None or step.purpose != purpose or step.expires_at <= utcnow():
        return None
    return None if step.user.disabled else step


def finish(db: Session, step: MfaStep) -> bool:
    """End it. False if it had ended already, such as by the same form sent twice."""
    query = delete(MfaStep).where(MfaStep.token_hash == step.token_hash)
    return db.scalar(query.returning(MfaStep.token_hash)) is not None


# ---- codes from an app ----


def _owner(user: User) -> str:
    return f"second-factor:{user.id}"


def begin_app(db: Session, user: User, token: str, settings: Settings) -> None:
    secret = base64.b32encode(secrets.token_bytes(20)).decode("ascii")
    sealed = encrypt(secret, settings.secret_key, owner=_owner(user))
    begin(db, user, token, "app", {"secret": sealed})


def app_secret(step: MfaStep, settings: Settings) -> str:
    return decrypt(step.state["secret"], settings.secret_key, owner=_owner(step.user))


def app_address(user: User, secret: str) -> str:
    """What the QR code says. Every authenticator app knows this form."""
    label = quote(f"{_ISSUER}:{user.username}", safe="")
    return f"otpauth://totp/{label}?secret={secret}&issuer={_ISSUER}"


def qr_code(words: str) -> str:
    """An SVG for in a page. Black on white in the dark theme too: some apps read no other."""
    code = segno.make(words, error="m", micro=False)
    return code.svg_inline(scale=5, border=4, dark="#000", light="#fff", svgclass="qr")


def code_at(secret: str, step: int) -> str:
    """The code of one half minute (RFC 6238 with SHA-1 and six digits, as the apps do)."""
    digest = hmac.digest(base64.b32decode(secret), step.to_bytes(8, "big"), hashlib.sha1)
    start = digest[-1] & 0x0F
    number = int.from_bytes(digest[start : start + 4], "big") & 0x7FFFFFFF
    return f"{number % 1_000_000:06d}"


def _step_of(secret: str, typed: str) -> int | None:
    """The half minute this code is of: this one, or one beside it for a clock that is off."""
    code = "".join(typed.split())
    if not _CODE.fullmatch(code):
        return None
    now = int(utcnow().timestamp()) // _CODE_SECONDS
    for step in (now, now - 1, now + 1):
        if hmac.compare_digest(code, code_at(secret, step)):
            return step
    return None


def add_app(
    db: Session, step: MfaStep, typed: str, name: str, settings: Settings, *, keep_session: str
) -> list[str]:
    """Add the app once it gives the right code. Returns the recovery codes, if it is the first."""
    at = _step_of(app_secret(step, settings), typed)
    if at is None:
        raise MfaError(
            "That code is not right. Type the newest one. If it keeps failing, check that the "
            "clocks of the phone and of the machine InfraLedger is installed on are right."
        )
    sealed = step.state["secret"]
    return _add(
        db, step.user, keep_session=keep_session, kind="app", name=name, secret=sealed, counter=at
    )


def code_attempts_of(user: User) -> str:
    """What wrong codes are counted under besides the address. Six digits can be guessed from
    many addresses at once by someone who has the password."""
    return f"account {user.id}"


def check_app(db: Session, user: User, typed: str, settings: Settings) -> SecondFactor | None:
    """The app that gave this code, if it is right and was not used before."""
    for factor in factors(db, user):
        if factor.kind != "app":
            continue
        try:
            secret = decrypt(factor.secret, settings.secret_key, owner=_owner(user))
        except DecryptionError as exc:
            log.warning("the app codes of %r cannot be checked: %s", user.username, exc)
            raise MfaError(
                "The codes of your app cannot be checked, because InfraLedger's key file is not "
                "the one they were set up with. Use a recovery code, or ask an admin."
            ) from exc
        step = _step_of(secret, typed)
        if step is not None and _use(db, factor, step):
            return factor
    return None


def _use(db: Session, factor: SecondFactor, counter: int) -> bool:
    """Write down that it was used. False if it was already used at this count, also by a
    request at the same moment."""
    query = update(SecondFactor).where(SecondFactor.id == factor.id)
    if counter or factor.counter:
        query = query.where(SecondFactor.counter < counter)
    done = query.values(counter=counter, used_at=utcnow()).returning(SecondFactor.id)
    return db.scalar(done) is not None


# ---- security keys and passkeys ----


def _server(site: str) -> Fido2Server:
    return Fido2Server(
        PublicKeyCredentialRpEntity(name=_ISSUER, id=site),
        verify_origin=lambda origin: _site_of(origin) == site,
        verify_top_origin=reject_cross_origin,
    )


def _site_of(origin: str) -> str | None:
    """The name in the address the browser has open, if keys work there."""
    try:
        parts = urlsplit(origin)
        name = parts.hostname
    except ValueError:
        return None
    return name if parts.scheme == "https" or name == "localhost" else None


def begin_key(db: Session, user: User, token: str) -> None:
    begin(db, user, token, "key", {})


def key_to_add(db: Session, step: MfaStep, settings: Settings) -> dict[str, Any]:
    """What the browser needs to make a new key for this account."""
    user = step.user
    # The same for every key of an account, and says nothing about it.
    handle = hmac.digest(settings.secret_key.encode(), f"passkey:{user.id}".encode(), "sha256")
    options, state = _server("localhost").register_begin(
        PublicKeyCredentialUserEntity(id=handle, name=user.username, display_name=user.username),
        credentials=[_key(factor) for factor in factors(db, user) if factor.kind == "key"],
        resident_key_requirement=ResidentKeyRequirement.PREFERRED,
        user_verification=UserVerificationRequirement.PREFERRED,
    )
    step.state = dict(state)
    asked = dict(options.public_key)
    # The browser fills in the name it has open. Behind a proxy that name may not reach us.
    asked["rp"] = {"name": _ISSUER}
    return asked


def add_key(db: Session, step: MfaStep, answer: str, name: str, *, keep_session: str) -> list[str]:
    """Add the key the browser made. Returns the recovery codes, if it is the first."""
    try:
        given = RegistrationResponse.from_dict(json.loads(answer))
        # Whatever name it was opened with: the person is signed in and just gave the password.
        site = _site_of(given.response.client_data.origin)
        if site is None:
            raise ValueError("not a site where keys work")
        made = _server(site).register_complete(step.state, given)
    except Exception as exc:  # the library raises all sorts on an answer that makes no sense
        log.info("a new key of %r was refused: %s", step.user.username, exc)
        raise MfaError("The key or passkey was not accepted. Try again.") from exc
    return _add(
        db,
        step.user,
        keep_session=keep_session,
        kind="key",
        name=name,
        secret=websafe_encode(made.credential_data),
        credential_id=websafe_encode(made.credential_data.credential_id),
        site=site,
        counter=made.counter,
    )


def _key(factor: SecondFactor) -> AttestedCredentialData:
    return AttestedCredentialData(websafe_decode(factor.secret))


def keys_to_use(db: Session, step: MfaStep) -> dict[str, Any] | None:
    """What the browser needs to ask for one of the account's keys, or None if it has none."""
    keys = [factor for factor in factors(db, step.user) if factor.kind == "key"]
    if not keys:
        return None
    options, state = _server("localhost").authenticate_begin(
        user_verification=UserVerificationRequirement.DISCOURAGED
    )
    step.state = dict(state)
    asked = dict(options.public_key)
    del asked["rpId"]
    return {"options": asked, "keys": [{"id": key.credential_id, "site": key.site} for key in keys]}


def check_key(db: Session, step: MfaStep, answer: str) -> SecondFactor | None:
    """The key that gave this answer, if it is right and was not used before."""
    # Good for one try: the next page asks something else.
    asked, step.state = step.state, {}
    try:
        given = AuthenticationResponse.from_dict(json.loads(answer))
        used = websafe_encode(given.raw_id)
        factor = next(one for one in factors(db, step.user) if one.credential_id == used)
        # The name it was added under, not the one in the answer: that may be another site's,
        # made to look like this one.
        _server(factor.site or "").authenticate_complete(asked, [_key(factor)], given)
    except Exception as exc:  # as in add_key
        log.info("a key of %r was refused: %s", step.user.username, exc or "not one of its keys")
        return None
    return factor if _use(db, factor, given.response.authenticator_data.counter) else None


# ---- recovery codes ----


def _recovery_hash(user: User, typed: str) -> str:
    plain = re.sub(r"[^a-z0-9]", "", typed.lower())
    return hashlib.sha256(f"{user.id}:{plain}".encode()).hexdigest()


def new_recovery_codes(db: Session, user: User) -> list[str]:
    """Make them, in place of the ones there were. They cannot be shown again."""
    db.execute(delete(RecoveryCode).where(RecoveryCode.user_id == user.id))
    codes = [
        "-".join("".join(secrets.choice(_RECOVERY_LETTERS) for _ in range(4)) for _ in range(4))
        for _ in range(_RECOVERY_CODES)
    ]
    db.add_all(
        RecoveryCode(code_hash=_recovery_hash(user, code), user_id=user.id) for code in codes
    )
    db.flush()
    return codes


def use_recovery_code(db: Session, user: User, typed: str) -> bool:
    query = delete(RecoveryCode).where(
        RecoveryCode.code_hash == _recovery_hash(user, typed), RecoveryCode.user_id == user.id
    )
    return db.scalar(query.returning(RecoveryCode.code_hash)) is not None
