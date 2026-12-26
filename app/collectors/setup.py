"""How a Linux or FreeBSD computer is set up: its services, the disks it connects at startup,
its scheduled jobs and its network settings.

Each function gets what one of the commands printed and gives a part for every line of the
list, or None when the list could not be read. Nothing here is about the moment: not whether
a service runs, nor when a job runs next. What can hold a password is not passed on.
"""

from __future__ import annotations

import hashlib
import re
import shlex
from collections.abc import Iterable
from itertools import takewhile

from app.collectors.base import Part
from app.collectors.values import INSIDE

# ---- services ----

# "openrc" and "freebsd" come first, so that the reader knows how the rest is written. The
# instances of a service such as getty@ are only in the folders of what starts them.
SERVICES = (
    "if [ -d /run/systemd/system ]; then "
    "systemctl list-unit-files --type=service --no-legend --no-pager --full || exit 1; "
    "for f in /etc/systemd/system/*.wants/*@?*.service; do "
    '[ -L "$f" ] && echo "${f##*/} enabled"; done; true; '
    "elif command -v rc-update >/dev/null; then echo openrc; rc-update -v show; "
    "else exit 1; fi"
)
FREEBSD_SERVICES = "echo freebsd; service -l && echo == && service -e"
_STARTS = {
    "enabled": "Automatic",
    "static": "When needed",
    "indirect": "When needed",
    "disabled": "Off",
    "linked": "Off",
    "masked": "Blocked",
}
# Other names for a service, and what exists only until the next restart.
_NO_SERVICE = {"alias", "transient", "generated"}


def services(out: str) -> list[Part] | None:
    """Each with how it starts."""
    first, _, rest = out.partition("\n")
    if first == "openrc":
        rows = [line.split("|") for line in rest.splitlines() if "|" in line]
        told = [(row[0].strip(), "Automatic" if row[1].strip() else "Off") for row in rows]
    elif first == "freebsd":
        every, _, on = rest.partition("==\n")
        started = {line.rpartition("/")[2].strip() for line in on.splitlines()}
        names = [line.strip() for line in every.splitlines()]
        told = [(name, "Automatic" if name in started else "Off") for name in names]
    else:
        told = []
        for line in out.splitlines():
            unit, state = (line.split() + ["", ""])[:2]
            if unit.endswith(".service") and state not in _NO_SERVICE:
                state, _, runtime = state.partition("-")
                how = _STARTS.get(state, state.capitalize())
                told.append(
                    (
                        unit.removesuffix(".service"),
                        f"{how} until restart" if runtime == "runtime" else how,
                    )
                )
    found: dict[str, Part] = {}
    for name, how in told:
        if name:
            found.setdefault(name, Part(f"service:{name}", "service", name, how))
    return list(found.values()) or None


# ---- disks at startup ----

MOUNTS = "cat /etc/fstab"
# These name a file that has it.
_SECRET_FILE = re.compile(r"cred(ential)?s?|.*file", re.IGNORECASE)
_SECRET = re.compile(r"pass|secret|(?<!no)key(?!file)", re.IGNORECASE)
_LONGEST_ADDRESS = 1000
_LOGIN_IN_ADDRESS = re.compile(r"(?<=[/@:])([^/@:\s]+):[^/@\s]+@|^([^/@:\s]+):[^/@\s]+@")


def _option(words: str) -> str:
    """An option of /etc/fstab without the password that it can hold."""
    name, sign, value = words.partition("=")
    if sign and _SECRET.search(name) and not _SECRET_FILE.fullmatch(name):
        return f"{name}=(hidden)"
    if sign and name in ("user", "username") and "%" in value:
        return f"{name}={value.partition('%')[0]}%(hidden)"
    return words


def _without_login(address: str) -> str:
    """nas:/export stays as it is, and //name:password@nas/share loses the password."""
    if len(address) > _LONGEST_ADDRESS:
        return "(too long to show)"
    return _LOGIN_IN_ADDRESS.sub(lambda hit: f"{hit[1] or hit[2]}:(hidden)@", address)


def mounts(out: str) -> list[Part]:
    """What /etc/fstab connects at startup."""
    found: dict[str, Part] = {}
    for line in out.splitlines():
        cells = [
            re.sub(r"\\([0-7]{3})", lambda hit: chr(int(hit[1], 8)), one) for one in line.split()
        ]
        if len(cells) < 3 or cells[0].startswith("#"):
            continue
        source, place, kind = _without_login(cells[0]), cells[1], cells[2]
        options = [_option(one) for one in cells[3].split(",")] if len(cells) > 3 else []
        name = place if place.startswith("/") else kind
        key = f"mount:{name}"
        if key in found or not place.startswith("/"):
            key = f"{key}:{source}"
        about = ", ".join([kind, *(one for one in options if one and one != "defaults")])
        found.setdefault(key, Part(key, "mount", name, source, details=about))
    return list(found.values())


# ---- scheduled jobs ----

TIMERS = (
    "[ -d /run/systemd/system ] || exit 0; "
    "t=$(systemctl list-unit-files --type=timer --no-legend --no-pager --full) || exit 1; "
    "set -- $(echo \"$t\" | while read -r n s; do case $n in *@.timer|'') ;; *) echo $n;; esac; "
    "done); [ $# = 0 ] || systemctl show --no-pager "
    '-p Id,TimersCalendar,TimersMonotonic,UnitFileState,Unit "$@"'
)
# "== file" and its lines, "=- file number" for a program in a folder such as cron.daily, or
# "=! file" for what this user may not read. The number tells that the program changed.
CRON = (
    "for d in /etc/cron.d /usr/local/etc/cron.d /etc/crontabs /etc/cron.hourly /etc/cron.daily "
    "/etc/cron.weekly /etc/cron.monthly /etc/periodic/15min /etc/periodic/hourly "
    "/etc/periodic/daily /etc/periodic/weekly /etc/periodic/monthly; do "
    '[ -d $d ] && ! ls $d >/dev/null 2>&1 && echo "=! $d"; done; '
    "for f in /etc/crontab /etc/anacrontab /etc/cron.d/* /usr/local/etc/cron.d/* "
    '/etc/crontabs/root; do [ -f "$f" ] || continue; '
    'if [ -r "$f" ]; then echo "== $f"; cat "$f"; echo; else echo "=! $f"; fi; done; '
    "for f in /etc/cron.hourly/* /etc/cron.daily/* /etc/cron.weekly/* /etc/cron.monthly/* "
    "/etc/periodic/15min/* /etc/periodic/hourly/* /etc/periodic/daily/* /etc/periodic/weekly/* "
    '/etc/periodic/monthly/*; do [ -f "$f" ] && '
    'echo "=- $f $(cksum 2>/dev/null < "$f")"; done; true'
)
_DAYS = ("Sunday", "Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday", "Sunday")
_SHORT = {day[:3].lower(): day for day in _DAYS}
_NICKNAMES = {
    "@reboot": "at startup",
    "@yearly": "every year",
    "@annually": "every year",
    "@monthly": "every month",
    "@weekly": "every week",
    "@daily": "every day",
    "@midnight": "every day at 00:00",
    "@hourly": "every hour",
}
_FOLDERS = {
    "15min": "every 15 minutes",
    "hourly": "every hour",
    "daily": "every day",
    "weekly": "every week",
    "monthly": "every month",
}
_SINCE = {
    "OnBoot": "{} after startup",
    "OnStartup": "{} after startup",
    "OnActive": "{} after the timer starts",
    "OnUnitActive": "every {}",
    "OnUnitInactive": "{} after the last run",
}
# Copies that editors and package managers leave behind. Nothing runs them.
_LEFT_BEHIND = re.compile(r"/\.|~$|\.(bak|old|orig|swp|rpmsave|rpmnew|rpmorig|dpkg-\w+|apk-new)$")
_UNREADABLE = "Only root may read it"
_SHELLS = {"sh", "bash", "dash", "zsh", "python", "python3", "perl", "php", "ruby", "node"}
# What only decides whether, or how, the program after it runs.
_AROUND = {
    "env",
    "exec",
    "nice",
    "ionice",
    "nohup",
    "time",
    "command",
    "chronic",
    "sudo",
    "doas",
    "then",
    "else",
    "do",
}
# Jobs that are the same in everything count this often at most.
_MOST_ALIKE = 100
_CHECKS = {"test", "[", "[[", "cd", "if", "fi", "done", "sleep", "true", "umask", "export", "set"}


def timers(out: str) -> list[Part]:
    """What systemd starts by the clock."""
    found: dict[str, Part] = {}
    for block in out.split("\n\n"):
        row: dict[str, list[str]] = {}
        for line in block.splitlines():
            name, _, value = line.partition("=")
            row.setdefault(name, []).append(value)
        name = row.get("Id", [""])[0].removesuffix(".timer")
        state = row.get("UnitFileState", [""])[0]
        if not name or state in _NO_SERVICE:
            continue
        told = " ".join(row.get("TimersCalendar", []))
        when = [_calendar(one) for one in re.findall(r"OnCalendar=([^;=]*) ;", told)]
        told = " ".join(row.get("TimersMonotonic", []))
        for kind, value in re.findall(r"\b(On\w+?)USec=([^;=]*) ;", told):
            when.append(_SINCE.get(kind, "{}").format(value))
        words = "Off" if state in ("disabled", "masked") else ", ".join(dict.fromkeys(when))
        unit = row.get("Unit", [""])[0]
        # One that has a second name is told twice.
        found.setdefault(name, Part(f"timer:{name}", "job", name, words, details=unit))
    return list(found.values())


def _calendar(words: str) -> str:
    """A moment as systemd writes it, in plain words when it is a simple one."""
    if words == "*-*-* *:00:00":
        return "every hour"
    simple = re.fullmatch(r"(?:([A-Z][a-z]{2}) )?\*-\*-(\*|\d\d) (\d\d):(\d\d):00", words)
    if not simple or (simple[1] and simple[2] != "*"):
        return words
    return at(simple[1] or "*", simple[2], int(simple[3]), int(simple[4]))


def at(weekday: str, day: str, hour: int, minute: int) -> str:
    """In words. A * stands for every one."""
    clock = f"at {hour:02}:{minute:02}"
    if day != "*":
        return f"day {int(day)} of every month {clock}"
    if weekday == "*":
        return f"every day {clock}"
    name = _DAYS[int(weekday)] if weekday.isdigit() else _SHORT[weekday[:3].lower()]
    return f"every {name} {clock}"


def _cron_words(fields: list[str]) -> str:
    """The five fields of cron, in plain words when it is a simple one."""
    minute, hour, day, month, weekday = fields
    raw = " ".join(fields)
    if month != "*" or (day != "*" and weekday != "*"):
        return raw
    step = re.fullmatch(r"\*/(\d+)", minute)
    if [hour, day, weekday] == ["*"] * 3 and (minute == "*" or step):
        return f"every {step[1]} minutes" if step else "every minute"
    if not minute.isdigit() or int(minute) > 59:
        return raw
    step = re.fullmatch(r"\*/(\d+)", hour)
    if [day, weekday] == ["*", "*"] and (hour == "*" or step):
        return f"every {step[1] + ' hours' if step else 'hour'} at minute {int(minute)}"
    known = weekday in ("*", *"01234567") or weekday.lower() in _SHORT
    if not hour.isdigit() or int(hour) > 23 or not known or not (day == "*" or day.isdigit()):
        return raw
    return at(weekday, day, int(hour), int(minute))


def mark(words: str) -> str:
    """Too short to find out what it was made of, and enough to see that it changed."""
    return hashlib.sha256(words.encode()).hexdigest()[:3]


def _program(command: str) -> str:
    """What a command runs. Not its options, as those can hold a password."""
    best = ""
    for piece in re.split(r"&&|\|\||[;{}()|]", command):
        try:
            words = shlex.split(piece)
        except ValueError:
            words = piece.split()
        around = takewhile(lambda one: one in _AROUND or one.startswith("-") or "=" in one, words)
        words = words[sum(1 for _ in around) :]
        if not words or words[0] in _CHECKS:
            continue
        best = words[0]
        script = next((one for one in words[1:] if not one.startswith("-")), "")
        if best == "run-parts" and re.fullmatch(r"/etc/[\w./-]+", script):
            return f"{best} {script}"
        if best.rpartition("/")[2] in _SHELLS and re.fullmatch(r"/[\w./-]+", script):
            best = script
        break
    best = best if re.fullmatch(r"[\w./+-]{1,200}", best) else "a command"
    return best if command.strip() == best else f"{best} with options {mark(command)}"


def cron(out: str) -> list[Part]:
    """What cron runs for the system. The jobs of a single user are for root alone."""
    found: dict[str, Part] = {}

    def add(key: str, name: str, when: str, about: str) -> None:
        for _ in range(_MOST_ALIKE):
            if key not in found:
                break
            key += "+"
        else:
            return
        found[key] = Part(key, "job", name, when, details=about)

    file = ""
    for line in out.splitlines():
        sign, _, rest = line.partition(" ")
        if sign in ("==", "=!", "=-"):
            file = "" if _LEFT_BEHIND.search(rest.split(" ")[0]) else rest.strip()
            if file and sign == "=!":
                add(f"cron:{file}", file, _UNREADABLE, "")
            elif file and sign == "=-":
                name, _, number = file.rpartition(" ")[0].rpartition(" ")
                name = name or file.split(" ")[0]
                when = _FOLDERS.get(re.split(r"[./]", name.rpartition("/")[0])[-1], "")
                add(f"cron:{name}", name, when, f"root: version {mark(number)}" if number else "")
            continue
        line = line.strip()
        if not file or not line or line.startswith("#") or re.match(r"\w+\s*=", line):
            continue
        if file == "/etc/anacrontab":
            cells = line.split(None, 3)
            if len(cells) == 4:
                days = f"every {cells[0]} days" if cells[0].isdigit() else ""
                when = "every day" if cells[0] == "1" else _NICKNAMES.get(cells[0], days)
                about = f"root: {_program(cells[3])}"
                add(f"cron:{file}:{cells[2]}", f"{file} {cells[2]}", when, about)
            continue
        named = line.startswith("@")
        # Each user's own file does not name the user.
        own = file.startswith("/etc/crontabs/")
        cells = line.lstrip("-").split(None, (1 if named else 5) + (not own))
        if len(cells) < (2 if named else 6) + (not own):
            continue
        when = _NICKNAMES.get(cells[0], cells[0]) if named else _cron_words(cells[:5])
        user = file.rpartition("/")[2] if own else cells[-2]
        about = f"{user}: {_program(cells[-1])}"
        add(f"cron:{file}:{mark(cells[-1])}", file, when, about)
    return list(found.values())


# ---- network settings ----

# systemd-resolved answers on the computer itself. The servers it asks are in its own file.
NETWORK = (
    "f=/run/systemd/resolve/resolv.conf; [ -r $f ] || f=/etc/resolv.conf; cat $f 2>/dev/null; "
    "echo; echo ==; ip route show || exit 1; ip -6 route show 2>/dev/null; true"
)
FREEBSD_NETWORK = "cat /etc/resolv.conf 2>/dev/null; echo; echo ==; netstat -rn"
# Who made a route that a person or DHCP set. The others come and go by themselves.
_SET = {"", "static", "dhcp", "boot"}


def network(out: str) -> list[Part] | None:
    """The name servers, gateways and other routes that were set."""
    names, middle, routes = out.partition("\n==\n")
    if not middle:
        return None
    servers: list[str] = []
    domains: list[str] = []
    for line in names.splitlines():
        words = line.split()
        if words[:1] == ["nameserver"] and len(words) > 1:
            servers.append(words[1].partition("%")[0])
        elif words[:1] in (["search"], ["domain"]):
            domains = [word for word in words[1:] if word != "."]
    table = _netstat(routes) if "Netif" in routes else _ip_route(routes)
    ways: dict[tuple[str, str, str], list[str]] = {}
    for goal, port, by in table:
        kind = ("IPv6 gateway" if ":" in by else "Gateway") if goal == "default" else "Route"
        ways.setdefault((kind, "" if goal == "default" else goal, port), []).append(by)
    found = [
        Part(f"network:{name}", "network", name, details=", ".join(dict.fromkeys(values)))
        for name, values in (("Name servers", servers), ("Search domains", domains))
        if values
    ]
    for (kind, goal, port), by in sorted(ways.items()):
        name = f"{kind} to {goal}" if goal else kind
        about = ", ".join(sorted(set(by)))
        found.append(Part(f"network:{name}:{port}", "network", name, port, details=about))
    return found


def _ip_route(out: str) -> Iterable[tuple[str, str, str]]:
    """(where to, the port, by way of)"""
    goal = ""
    for line in out.splitlines():
        words = line.split()
        if not words:
            continue
        told = dict(zip(words, words[1:], strict=False))
        if words[0] == "nexthop":
            # More gateways for the route in the line above.
            if goal and "via" in told:
                yield goal, told.get("dev", ""), told["via"]
            continue
        closed = words[0] in ("blackhole", "unreachable", "prohibit")
        goal = words[1] if closed and len(words) > 1 else words[0]
        maker, port, by = told.get("proto", ""), told.get("dev", ""), told.get("via", "")
        if by == "inet6":  # an IPv4 route by way of an IPv6 address
            by = told.get("inet6", "")
        # Routers tell IPv6 computers of routes all the time; only the gateway is a setting.
        wanted = maker in _SET or (maker == "ra" and goal == "default")
        # DHCP also sets the way to the gateway itself, which says nothing more.
        inside = INSIDE.match(port) or port == "lo" or (maker == "dhcp" and not by)
        if not wanted or (port and inside):
            goal = ""
        elif by or port or closed:
            metric = f" (metric {told['metric']})" if told.get("metric") else ""
            yield goal, port, (words[0] if closed else by or "directly") + metric


def _netstat(out: str) -> Iterable[tuple[str, str, str]]:
    for line in out.splitlines():
        cells = line.split()
        if len(cells) > 3 and {"G", "S"} <= set(cells[2]) and not cells[3].startswith("lo"):
            yield cells[0], cells[3], cells[1].partition("%")[0]
