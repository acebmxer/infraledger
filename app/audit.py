"""The activity log: sign-ins, exports, and changes to users, stored logins, sources and
the check for updates."""

from __future__ import annotations

import logging

from sqlalchemy.orm import Session

from app.models import AuditEvent

log = logging.getLogger("infraledger.activity")


def record(db: Session, event: str, *, username: str, ip: str, detail: str = "") -> None:
    """Add one entry, and the same line to the container log. The caller commits.

    ``username`` may be whatever someone typed on the sign-in page: it is cut
    short, and quoted in the log so it cannot fake another line. Never pass a
    password or any other secret.
    """
    username = username[:64]
    db.add(AuditEvent(event=event, username=username, ip=ip, detail=detail))
    log.info("%s user=%r ip=%s %r", event, username, ip, detail)
