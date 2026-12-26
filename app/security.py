"""Passwords, sessions, form tokens and the limit on failed sign-ins."""

from __future__ import annotations

import datetime as dt
import hashlib
import hmac
import ipaddress
import secrets

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError
from fastapi import Request
from fastapi.responses import Response
from sqlalchemy import delete, func, select
from sqlalchemy.orm import Session

from app.config import Settings
from app.models import LoginAttempt, MfaStep, User, UserSession

SESSION_COOKIE = "infraledger_session"
# Tells that an account signed in with this browser before. It lets nobody in.
_KNOWN_COOKIE = "infraledger_known_"
_KNOWN_FOR = dt.timedelta(days=180)
# So many times the tries of one address are for all unknown browsers together, for one account.
_FROM_ANYWHERE = 4

# A page opened moments ago already moved the expiry; no need to write it again.
_TOUCH_EVERY = dt.timedelta(minutes=1)

# For so long, a password that was given again counts in that browser.
CONFIRMED_MINUTES = 10

_hasher = PasswordHasher()

# Checked when there is no such account, so a wrong name and a wrong password
# take the same time and cannot be told apart from outside.
DUMMY_HASH = _hasher.hash(secrets.token_urlsafe(16))


def utcnow() -> dt.datetime:
    return dt.datetime.now(dt.UTC)


def day_of(moment: dt.datetime, settings: Settings) -> dt.date:
    """The date it was then, in the zone dates are shown in."""
    return moment.astimezone(settings.timezone).date()


def today(settings: Settings) -> dt.date:
    return day_of(utcnow(), settings)


def hash_password(plain: str) -> str:
    return _hasher.hash(plain)


def verify_password(plain: str, stored_hash: str) -> bool:
    try:
        return _hasher.verify(stored_hash, plain)
    except (VerificationError, InvalidHashError):
        return False


# ---- sessions ----


def token_hash(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def create_session(db: Session, user: User, settings: Settings) -> str:
    """Start a session and return the cookie value; only its hash is stored."""
    token = secrets.token_urlsafe(32)
    now = utcnow()
    db.add(
        UserSession(
            token_hash=token_hash(token),
            user_id=user.id,
            created_at=now,
            expires_at=now + dt.timedelta(hours=settings.session_hours),
        )
    )
    return token


def session_user(db: Session, token: str, settings: Settings) -> User | None:
    """The account a cookie belongs to, or None. Use moves the expiry forward, up to
    the longest life a session may have. Commits when it changes something."""
    found = db.get(UserSession, token_hash(token))
    if found is None:
        return None
    now = utcnow()
    last_moment = found.created_at + dt.timedelta(hours=settings.session_max_hours)
    if found.expires_at <= now or last_moment <= now or found.user.disabled:
        # Not db.delete(found): two pages loading at once may both get here.
        db.execute(delete(UserSession).where(UserSession.token_hash == found.token_hash))
        db.commit()
        return None
    expires = min(now + dt.timedelta(hours=settings.session_hours), last_moment)
    if expires - found.expires_at > _TOUCH_EVERY:
        found.expires_at = expires
        db.commit()
    return found.user


def confirmed(db: Session, token: str) -> bool:
    """Whether the password was given again in this session a moment ago."""
    found = db.get(UserSession, token_hash(token))
    if found is None or found.confirmed_at is None:
        return False
    return utcnow() - found.confirmed_at < dt.timedelta(minutes=CONFIRMED_MINUTES)


def confirm(db: Session, token: str) -> None:
    """The password was given again in this session, and it was right."""
    found = db.get(UserSession, token_hash(token))
    if found is not None:
        found.confirmed_at = utcnow()


def end_session(db: Session, token: str) -> None:
    db.execute(delete(UserSession).where(UserSession.token_hash == token_hash(token)))


def end_user_sessions(db: Session, user: User, *, keep: str | None = None) -> None:
    """Sign an account out everywhere, except the session with the cookie ``keep``. A sign-in
    that still waits for its second factor ends too."""
    for table in (UserSession, MfaStep):
        query = delete(table).where(table.user_id == user.id)
        if keep:
            query = query.where(table.token_hash != token_hash(keep))
        db.execute(query)


def purge_expired(db: Session, settings: Settings) -> None:
    """Drop sessions and failed sign-ins that no longer matter. Run by the worker."""
    now = utcnow()
    db.execute(delete(UserSession).where(UserSession.expires_at <= now))
    db.execute(delete(MfaStep).where(MfaStep.expires_at <= now))
    window = dt.timedelta(minutes=settings.login_lockout_minutes)
    db.execute(delete(LoginAttempt).where(LoginAttempt.attempted_at <= now - window))


# ---- failed sign-ins ----


def _address(text: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    """The address that this is, or None. An IPv6 one can end with % and any text: left out."""
    try:
        address = ipaddress.ip_address(text)
    except ValueError:
        return None
    if address.version == 4:
        return address
    return address.ipv4_mapped or ipaddress.IPv6Address(int(address))


def client_ip(request: Request) -> str:
    """The address failed sign-ins are counted against. Behind a proxy named in
    INFRALEDGER_TRUSTED_PROXIES, uvicorn has already put the visitor's address here. It takes
    any text for one, so what is no address is "unknown": made-up text must not get tries of
    its own, or pass for an account."""
    address = _address(request.client.host) if request.client else None
    return str(address) if address else "unknown"


def _counted(who: str) -> str:
    """What tries from this address are counted under. One visitor has a whole IPv6 network
    (/64) to choose addresses from. What is no address, such as an account, stays as it is."""
    address = _address(who)
    if address is None or address.version == 4:
        return str(address or who)
    return str(ipaddress.IPv6Network((int(address), 64), strict=False))


def _known_sign(user: User, browser: str, settings: Settings) -> str:
    words = f"known-browser:{user.id}:{browser}".encode()
    return hmac.digest(settings.secret_key.encode(), words, "sha256").hex()


def remember_browser(response: Response, user: User, settings: Settings) -> None:
    """This browser signed in to this account, so guesses from elsewhere cannot keep it out."""
    browser = secrets.token_hex(16)
    response.set_cookie(
        f"{_KNOWN_COOKIE}{user.id}",
        f"{browser}.{_known_sign(user, browser, settings)}",
        max_age=int(_KNOWN_FOR.total_seconds()),
        httponly=True,
        samesite="lax",
        secure=settings.secure_cookies,
        path="/login",
    )


def password_attempts_of(
    request: Request, username: str, user: User | None, settings: Settings
) -> tuple[str, int]:
    """What wrong passwords are counted under besides the address, and how many there may be. A
    password can be guessed from many addresses at once.

    A browser that signed in to the account before has tries of its own. All others share
    theirs, also for a name that has no account, so that the answer does not tell which exist.
    """
    if user is not None:
        given = request.cookies.get(f"{_KNOWN_COOKIE}{user.id}", "")
        browser, _, sign = given.partition(".")
        if hmac.compare_digest(sign.encode(), _known_sign(user, browser, settings).encode()):
            return f"browser {token_hash(browser)}", settings.login_max_attempts
    return f"username {token_hash(username.lower())}", settings.login_max_attempts * _FROM_ANYWHERE


def start_attempt(
    db: Session, ip: str, settings: Settings, *, most: int | None = None
) -> LoginAttempt | None:
    """Count one try from ``ip``; None when it has used up its tries. ``most``: how many those
    are, when not as many as for an address.

    The try is stored before the password is checked, so many tries sent at the
    same moment cannot all slip past the limit. Commits.
    """
    ip = _counted(ip)
    attempt = LoginAttempt(ip=ip)
    db.add(attempt)
    db.commit()
    since = utcnow() - dt.timedelta(minutes=settings.login_lockout_minutes)
    tries = db.scalar(
        select(func.count())
        .select_from(LoginAttempt)
        .where(LoginAttempt.ip == ip, LoginAttempt.attempted_at > since)
    )
    if tries <= (most or settings.login_max_attempts):
        return attempt
    # A refused try does not make the wait longer.
    db.delete(attempt)
    db.commit()
    return None


def first_refusal(db: Session, who: str, settings: Settings) -> bool:
    """Whether a refused try from ``who`` is the first for a while. Only that one goes in the
    activity log: a visitor without an account could fill the disk with the others."""
    key = f"refused {_counted(who)}"
    since = utcnow() - dt.timedelta(minutes=settings.login_lockout_minutes)
    seen = select(LoginAttempt.id).where(LoginAttempt.ip == key, LoginAttempt.attempted_at > since)
    if db.scalar(seen.limit(1)) is not None:
        return False
    db.add(LoginAttempt(ip=key))
    return True


def take_back(db: Session, attempt: LoginAttempt) -> None:
    """The try was right, so it does not count. The wrong ones before it still do: they may
    have been guesses at someone else's password, by a person with an account of their own."""
    db.execute(delete(LoginAttempt).where(LoginAttempt.id == attempt.id))


# ---- form tokens ----


def csrf_token(session_token: str, settings: Settings) -> str:
    """What every form of this session must send back; another site cannot know it."""
    message = f"csrf:{session_token}".encode()
    return hmac.new(settings.secret_key.encode(), message, hashlib.sha256).hexdigest()
