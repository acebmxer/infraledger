"""passwords and SNMP communities of group policies that were stored are taken out"""

from __future__ import annotations

import re

import sqlalchemy as sa
from alembic import op

revision = "0013"
down_revision = "0012"
branch_labels = None
depends_on = None

# As they were when this was written. Later versions of the program may say it otherwise.
HIDDEN = "Set, but not shown: it may be a password"
_SECRET = re.compile(r"passw|pwd|secret|credential|passphrase|psk|apikey|token", re.I)
# What was let through: text of only digits, and bytes, which can end with a comma because a
# long value was cut off. A number says how passwords are handled, and those are mostly short.
# The next sync puts a longer one back.
_LET_THROUGH = re.compile(r"\d{4,}|\d+(,\s*\d*)+")
_LATER = ", only when nothing is set yet"
_REMOVED = ("Removed from the registry", "Everything else in this key is removed")
_COMMUNITY = re.compile(r"(\\SNMP\\Parameters\\ValidCommunities\\)(.+)", re.I | re.S)
_TRAPS = re.compile(r"(\\SNMP\\Parameters\\TrapConfiguration\\)[^\\]+", re.I)


def _name(name: str) -> str:
    """Without a community of SNMP. A policy only has a short number there."""
    name = _TRAPS.sub(r"\1(not shown)", name)
    found = _COMMUNITY.search(name)
    if found and found[2] != "*" and not re.fullmatch(r"\d{1,3}", found[2]):
        name = f"{name[: found.end(1)]}(not shown)"
    return name


def _value(name: str, value: str) -> str:
    if _COMMUNITY.search(name):
        return HIDDEN if value and value not in _REMOVED else value
    if "\\" not in name or not _SECRET.search(re.split(r"[\\/]", name)[-1]):
        return value
    alone = value.removesuffix(_LATER)
    return HIDDEN + value[len(alone) :] if _LET_THROUGH.fullmatch(alone) else value


def clean(conn: sa.Connection) -> None:
    parts = conn.execute(
        sa.text(
            "SELECT id, asset_id, source_id, external_id, name, model, details, removed_on "
            "FROM components WHERE kind = 'setting' ORDER BY id"
        )
    ).all()
    taken = {(p.asset_id, p.source_id, p.external_id) for p in parts if p.removed_on is None}
    for part in parts:
        name, details = _name(part.name), _value(part.name, part.details)
        if (name, details) == (part.name, part.details):
            continue
        key = part.external_id
        if name != part.name:
            # Two communities would have the same name now: numbered, as a sync does it.
            alone, number = name, 1
            key = f"{part.model}|{name}"
            while (part.asset_id, part.source_id, key) in taken:
                number += 1
                name = f"{alone} ({number})"
                key = f"{part.model}|{name}"
            if part.removed_on is None:
                taken.add((part.asset_id, part.source_id, key))
        conn.execute(
            sa.text(
                "UPDATE components SET name = :n, details = :d, external_id = :k WHERE id = :i"
            ),
            {"n": name, "d": details, "k": key, "i": part.id},
        )
    # The one time that entries are altered: what was written should never have been.
    conn.execute(sa.text("ALTER TABLE changes DISABLE TRIGGER changes_append_only"))
    changes = conn.execute(
        sa.text(
            "SELECT id, action, subject, old_value, new_value FROM changes "
            "WHERE subject LIKE 'Setting %'"
        )
    ).all()
    for change in changes:
        subject, old, new = change.subject, change.old_value, change.new_value
        if change.action == "changed":
            name, _, field = subject.removeprefix("Setting ").rpartition(": ")
            subject = f"Setting {_name(name)}: {field}"
            if field == "value":
                old, new = _value(name, old), _value(name, new)
        else:
            name = subject.removeprefix("Setting ")
            subject = f"Setting {_name(name)}"
            if change.action == "part added":
                # The area, such as "Computer, registry", and the value.
                area = re.match(r"(?:Computer|User), \w+, ", new)
                at = area.end() if area else 0
                new = new[:at] + _value(name, new[at:])
        if (subject, old, new) != (change.subject, change.old_value, change.new_value):
            conn.execute(
                sa.text(
                    "UPDATE changes SET subject = :s, old_value = :o, new_value = :n WHERE id = :i"
                ),
                {"s": subject, "o": old, "n": new, "i": change.id},
            )
    conn.execute(sa.text("ALTER TABLE changes ENABLE TRIGGER changes_append_only"))


def upgrade() -> None:
    clean(op.get_bind())


def downgrade() -> None:
    raise NotImplementedError("restore a backup to go back to an older version")
