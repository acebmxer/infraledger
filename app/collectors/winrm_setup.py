"""How a Windows computer is set up: its accounts, services and scheduled tasks.

Each function gets the rows of a question (winrm.py) and gives a part for each of them.
Nothing here is about the moment: not whether a service runs, nor when a task runs next.
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Iterator
from typing import Any

from app.collectors.base import Part
from app.collectors.setup import mark

# These have the same number on every Windows, whatever they are called in its language.
ADMINS = "S-1-5-32-544"
REMOTE = "S-1-5-32-555"
# Guest, and two that only Windows itself uses.
_BUILT_IN = {"501", "503", "504"}


def many(value: Any) -> list[Any]:
    """What can be there once, more often or not at all."""
    return value if isinstance(value, list) else [] if value in (None, "") else [value]


# ---- accounts ----


def member(row: dict[str, Any]) -> tuple[str, str]:
    """Domain or computer, and name, of a member of a group."""
    told = row.get("PartComponent", {}).get("ReferenceParameters", {}).get("SelectorSet", {})
    return told.get("Domain", ""), told.get("Name", "")


def accounts(
    users: list[dict[str, Any]], within: dict[str, set[tuple[str, str]]], names: dict[str, str]
) -> list[Part]:
    """``within`` has the members of the groups ADMINS and REMOTE, and ``names`` what those
    groups are called."""
    found = []
    here = set()
    for row in users:
        who = row.get("Domain", ""), row.get("Name", "")
        here.add(who)
        number = row.get("SID", "").rpartition("-")[2]
        rights = "System" if number in _BUILT_IN else "Normal"
        about = [f"ID {number}", "turned off" if row.get("Disabled") == "true" else ""]
        about += [f"groups {names[REMOTE]}"] if who in within.get(REMOTE, ()) else []
        if who in within[ADMINS]:
            rights = "Administrator"
        details = ", ".join(filter(None, about))
        # An account that is made again under the same name is another one.
        found.append(Part(f"account:{number}", "account", who[1], rights, details=details))
    # Those of a domain, and groups, that have rights here.
    for sid in (ADMINS, REMOTE):
        for who in sorted(within.get(sid, set()) - here):
            name = "\\".join(filter(None, who))
            if any(part.name == name for part in found):
                continue
            rights = "Administrator" if sid == ADMINS else "Normal"
            about = f"not of this computer, groups {names[sid]}"
            found.append(Part(f"account:{name}", "account", name, rights, details=about))
    return found


# ---- services ----

_STARTS = {"Auto": "Automatic", "Manual": "Manual", "Disabled": "Disabled"}


def services(rows: list[dict[str, Any]]) -> list[Part]:
    found = []
    for row in rows:
        name, account = row.get("Name", ""), row.get("StartName", "")
        # Windows makes a copy of some services for each person who signs in, and gives it a
        # new name every time.
        if not name or (not account and re.search(r"_[0-9a-f]{3,8}$", name)):
            continue
        start = _STARTS.get(row.get("StartMode", ""), row.get("StartMode", ""))
        if start == "Automatic" and row.get("DelayedAutoStart") == "true":
            start = "Automatic, delayed"
        # Windows itself writes these in several ways.
        account = re.sub(r"^NT AUTHORITY\\", "", account, flags=re.IGNORECASE)
        account = "LocalSystem" if account.lower() == "localsystem" else account
        shown = row.get("DisplayName") or name
        found.append(Part(f"service:{name}", "service", shown, start, details=account))
    return found


# ---- scheduled tasks ----

# Windows adds, moves and removes the tasks in these all the time.
_RESTLESS = tuple(
    f"\\Microsoft\\Windows\\{folder}\\"
    for folder in (
        "Flighting",
        "InstallService",
        "SoftwareProtectionPlatform",
        "UpdateOrchestrator",
        "WaaSMedic",
        "WindowsUpdate",
    )
)
_WHEN = {
    "Boot": "at startup",
    "Logon": "when someone signs in",
    "Idle": "when the computer is idle",
    "Event": "after something in the log of Windows",
    "Registration": "when the task is made or changed",
    "SessionStateChange": "when someone locks, unlocks, connects or disconnects",
}
_DAYS = ("Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat")
_SCRIPT = r"\.(?:ps1|psm1|bat|cmd|vbs|js|py|pl)"


def _length(words: str) -> str:
    """PT1H30M becomes 1h 30min."""
    told = re.fullmatch(r"P(?:(\d+)D)?(?:T(?:(\d+)H)?(?:(\d+)M)?(?:(\d+)S)?)?", words)
    units = zip(told.groups(), ("d", "h", "min", "s"), strict=True) if told else ()
    return " ".join(f"{number}{unit}" for number, unit in units if number) or words


def _moment(trigger: dict[str, Any], own: bool) -> str:
    """When a trigger starts its task. ``own``: it is one of Windows itself, which moves the
    time of those now and then, so that is left out."""
    kind = trigger.get("type", "").removeprefix("MSFT_Task").removesuffix("Trigger")
    start = re.match(r"(\d{4}-\d\d-\d\d)T(\d\d):(\d\d)", trigger.get("StartBoundary", ""))
    clock = f" at {start[2]}:{start[3]}" if start and not own else ""
    if kind == "Daily":
        days = trigger.get("DaysInterval", "1")
        words = ("every day" if days == "1" else f"every {days} days") + clock
    elif kind == "Weekly":
        chosen = int(trigger.get("DaysOfWeek") or 0)
        days = ", ".join(day for place, day in enumerate(_DAYS) if chosen >> place & 1)
        weeks = trigger.get("WeeksInterval", "1")
        words = f"every {days or 'week'}{clock}"
        words += f", once in {weeks} weeks" if weeks != "1" else ""
    elif kind == "Time":
        words = f"once, on {start[1]}{clock}" if clock and start else "at a set time"
    else:
        words = _WHEN.get(kind, "at certain moments")
    again = (trigger.get("Repetition") or {}).get("Interval")
    if not again or own:
        return words
    return f"every {_length(again)}" if kind == "Time" else f"{words}, then every {_length(again)}"


def _program(action: dict[str, Any]) -> str:
    """What a task runs. Not its options, as those can hold a password."""
    if "Execute" not in action:
        return "a part of Windows" if action.get("ClassId") else "something else"
    program, options = action["Execute"].strip().strip('"'), action.get("Arguments", "")
    if joined := re.match(r"(.+?\.(?:exe|com|bat|cmd|ps1|vbs))\"?\s+(.+)", program, re.IGNORECASE):
        program, options = joined[1], f"{joined[2]} {options}"
    script = re.search(rf'"([^"]+{_SCRIPT})"|([^\s"\']+{_SCRIPT})(?![\w.])', options, re.IGNORECASE)
    if script:
        program += f" {script[1] or script[2]}"
        options = options.replace(script[0], "", 1)
    return program + (f" with options {mark(options)}" if options.strip() else "")


def tasks(rows: list[dict[str, Any]]) -> Iterator[Part]:
    for row in rows:
        folder, task = row.get("TaskPath", "\\"), row.get("TaskName", "")
        if not task or folder.startswith(_RESTLESS):
            continue
        settings, principal = row.get("Settings") or {}, row.get("Principal") or {}
        own = folder.startswith("\\Microsoft\\")
        when = [
            _moment(one, own) for one in many(row.get("Triggers")) if one.get("Enabled") != "false"
        ]
        if settings.get("MaintenanceSettings"):
            when.append("while Windows looks after itself")
        words = ", ".join(dict.fromkeys(when)) or "When needed"
        if row.get("State") == "1" or settings.get("Enabled") == "false":
            words = "Off"
        who = principal.get("UserId") or principal.get("GroupId") or ""
        runs = "; ".join(map(_program, many(row.get("Actions"))))
        name = f"{folder}{task}".lstrip("\\")
        about = f"{who}: {runs}" if who else runs
        yield Part(f"task:{name}", "job", name, words, details=about)


def groups(rows: Iterable[dict[str, Any]]) -> dict[str, tuple[str, str]]:
    """The computer and the name of each group that gives rights, by its number."""
    return {
        row["SID"]: (row.get("Domain", ""), row.get("Name", ""))
        for row in rows
        if row.get("SID") in (ADMINS, REMOTE)
    }


def members_of(group: tuple[str, str]) -> str:
    """The question for the members of one group. Asked for all of them, Windows would go
    through the whole domain."""
    domain, name = (re.sub(r"(['\\])", r"\\\1", one) for one in group)
    return (
        "SELECT PartComponent FROM Win32_GroupUser "
        f"WHERE GroupComponent=\"Win32_Group.Domain='{domain}',Name='{name}'\""
    )
