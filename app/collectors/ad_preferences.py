"""The Preferences of a group policy: drive mappings, printers, shortcuts, registry items,
local users and groups, scheduled tasks and so on.

Every kind has an XML file with the same build: items with their properties, perhaps in
folders, and perhaps with conditions ("item-level targeting"). What is known by name gets
plain words, everything else that is filled in is listed under its own name, so that a
change to it is noticed.

Old policies can hold passwords here, in a form that anyone can undo. They are never
passed on, nor are the parameters of programs, which can have one in them.
"""

from __future__ import annotations

import re
from collections import Counter
from collections.abc import Iterator
from xml.etree import ElementTree
from xml.etree.ElementTree import Element

HIDDEN = "Set, but not shown: it may be a password"
SOUNDS_SECRET = re.compile(r"passw|pwd|secret|credential|passphrase|psk|apikey|token", re.I)
# The keys of the registry with the communities of SNMP, which are its passwords.
COMMUNITIES = re.compile(r"\\SNMP\\Parameters\\ValidCommunities$", re.I)
_TRAPS = re.compile(r"(\\SNMP\\Parameters\\TrapConfiguration\\)[^\\]+", re.I)
NOT_SHOWN = "(not shown)"

_NUMBERS = ("REG_DWORD", "REG_QWORD")
_ACTIONS = {"C": "Create", "R": "Replace", "U": "Update", "D": "Delete"}
_KINDS = {
    "Drive": "Drive",
    "SharedPrinter": "Shared printer",
    "PortPrinter": "TCP/IP printer",
    "LocalPrinter": "Local printer",
    "Shortcut": "Shortcut",
    "File": "File",
    "Folder": "Folder",
    "Ini": "INI file",
    "Registry": "Registry",
    "EnvironmentVariable": "Environment variable",
    "Group": "Local group",
    "User": "Local user",
    "NTService": "Service",
    "Task": "Scheduled task",
    "TaskV2": "Scheduled task",
    "ImmediateTask": "Immediate task",
    "ImmediateTaskV2": "Immediate task",
    "DataSource": "Data source",
    "Device": "Device",
    "NetShare": "Network share",
}
_LABELS = {
    "userName": "user name",
    "runAs": "runs as",
    "persistent": "reconnect",
    "fromPath": "from",
    "targetPath": "target",
    "shortcutPath": "place",
    "appName": "program",
    "startupType": "startup",
    "accountName": "account",
    "ipAddress": "IP address",
}
_YES_NO = {"persistent"}
# Parameters of a program: only that there are some.
_PARAMETERS = {"args", "arguments"}
# Said in the item's name, or in words of their own.
_SAID = {
    "Drive": {"letter", "useLetter"},
    "Registry": {"hive", "key", "name", "type", "value", "default", "displayDecimal"},
    "Ini": {"path", "section", "property", "value"},
    "EnvironmentVariable": {"name", "value"},
    "Group": {"groupName", "groupSid"},
    "User": {"userName"},
    "NTService": {"serviceName"},
}
_ABOUT_ITEM = {
    "userContext": "with the rights of the user",
    "removePolicy": "removed when it no longer applies",
}


def items(text: str) -> list[tuple[str, str]]:
    """What a file of Preferences sets, as (name, value). Items that share a name, as for
    one drive letter that differs per group, are numbered."""
    if "<!DOCTYPE" in text:
        raise ValueError("not a file of Preferences")
    try:
        found = list(_items(ElementTree.fromstring(text), [], False))
    except (ElementTree.ParseError, RecursionError) as exc:
        raise ValueError("damaged") from exc
    seen: Counter[str] = Counter()
    numbered = []
    for name, value in found:
        seen[name] += 1
        numbered.append((f"{name} ({seen[name]})" if seen[name] > 1 else name, value))
    return numbered


def _items(parent: Element, conditions: list[str], off: bool) -> Iterator[tuple[str, str]]:
    for item in parent:
        if not isinstance(item.tag, str) or item.tag == "Filters":
            continue
        filters = item.find("Filters")
        wanted = _conditions(filters) if filters is not None else ""
        all_of = [*conditions, wanted] if wanted else conditions
        disabled = off or item.get("disabled") == "1"
        given = item.find("Properties")
        if given is None:
            yield from _items(item, all_of, disabled)
            continue
        name = _name(item, given)
        about = [words for key, words in _ABOUT_ITEM.items() if item.get(key) == "1"]
        about += [f"only for {one}" for one in all_of]
        if item.get("desc"):
            about.append(f"note: {item.get('desc')}")
        # In front, so that it is not what gets cut off when the value is long.
        first = ["Turned off"] if disabled else []
        if action := _ACTIONS.get(given.get("action", "")):
            first.append(action)
        yield name, "; ".join([*first, *_special(item.tag, given), *about, *_rest(item.tag, given)])
        for reg in given.iter("Reg"):
            if reg.get("disabled") != "1":
                yield f"{name}: {reg.get('id') or reg.get('name', '')}", _value(reg)


def shown_at(key: str, name: str, number: bool) -> str:
    """Where a value is in the registry, without a community of SNMP. A policy numbers those,
    and the service itself has each as the name of a number, or of a key for its traps."""
    if name and number and COMMUNITIES.search(key):
        name = NOT_SHOWN
    return "\\".join(filter(None, (_TRAPS.sub(rf"\1{NOT_SHOWN}", key), name)))


def _name(item: Element, given: Element) -> str:
    own = item.get("name", "")
    match item.tag:
        case "Drive":
            own = given.get("letter") or own.rstrip(":")
        case "Registry":
            number = given.get("type", "") in _NUMBERS or given.get("action") == "D"
            path = shown_at(given.get("key", ""), given.get("name", ""), number)
            own = "\\".join(filter(None, (given.get("hive"), path)))
        case "Ini":
            place = f"{given.get('path', '')} [{given.get('section', '')}]"
            own = f"{place} {given.get('property', '')}".strip()
        case "EnvironmentVariable":
            own = given.get("name") or own
        case "Group":
            own = given.get("groupName") or own
        case "User":
            own = given.get("userName") or own
        case "NTService":
            own = given.get("serviceName") or own
    if item.tag.startswith("IE") and own:
        return own  # "Internet Explorer 10"
    return f"{_KINDS.get(item.tag) or _words(item.tag).capitalize()} {own}".strip()


def _special(kind: str, given: Element) -> Iterator[str]:
    """What needs more than the name of the property in front of it."""
    match kind:
        case "Drive":
            if given.get("useLetter") == "0":
                yield "the first free letter from there"
        case "Registry" | "EnvironmentVariable" | "Ini":
            if given.get("action") != "D":
                yield f"value: {_value(given)}"
        case "Group":
            for one in given.iter("Member"):
                does = "removes" if one.get("action") == "REMOVE" else "adds"
                yield f"{does} {one.get('name') or one.get('sid', '')}"


def _value(given: Element) -> str:
    kind, value = given.get("type", ""), given.get("value", "")
    if kind == "REG_MULTI_SZ":
        lines = [one.text or "" for one in given.iter("Value")]
        value = ", ".join(filter(None, lines)) or value
    if kind in _NUMBERS:
        # Numbers say how passwords are handled; text may be one.
        try:
            return str(int(value, 16))
        except ValueError:
            pass
    if not value:
        return "Empty"
    if COMMUNITIES.search(given.get("key", "")):
        return HIDDEN
    called = " ".join(given.get(key, "") for key in ("id", "name", "property", "variableName"))
    return HIDDEN if SOUNDS_SECRET.search(called) else value


def _rest(kind: str, given: Element) -> Iterator[str]:
    """Everything else that is filled in."""
    yield from _filled(given, _SAID.get(kind, set()) | {"action"})
    waiting = [one for one in given if one.tag not in ("Members", "Reg", "Values")]
    # Of a task, what it runs and when comes first.
    waiting.sort(key=lambda one: _tag(one) != "Task")
    for child in waiting:
        inside = list(child.iter())
        inside.sort(key=lambda one: _tag(one) not in ("Command", "StartBoundary"))
        for one in inside:
            if one.tag == "Reg":
                continue
            tag, words = _tag(one), (one.text or "").strip()
            if tag.lower() in _PARAMETERS:
                if words:
                    yield "with parameters"
            elif words:
                yield f"{_words(tag)}: {HIDDEN if SOUNDS_SECRET.search(tag) else words}"
            elif about := ", ".join(_filled(one, {"version"})):
                yield f"{_words(tag)} ({about})"


def _filled(one: Element, said: set[str]) -> Iterator[str]:
    for key, value in one.attrib.items():
        if key in said or value in ("", "NOCHANGE"):
            continue
        if key in _YES_NO:
            value = "yes" if value == "1" else "no"
        elif value == "0":
            continue
        if key.lower() in _PARAMETERS:
            yield "with parameters"
        elif SOUNDS_SECRET.search(key):
            yield f"password: {HIDDEN}" if key == "cpassword" else f"{_words(key)}: {HIDDEN}"
        elif key == "value":
            yield f"value: {_value(one)}"
        else:
            yield f"{_LABELS.get(key) or _words(key)}: {value}"


def _conditions(filters: Element) -> str:
    """Item-level targeting: "group EXAMPLE\\Sales and not computer PC1"."""
    words = ""
    for one in filters:
        if one.tag == "FilterCollection":
            inside = _conditions(one)
            about = f"({inside})" if inside else ""
        else:
            name = one.get("name", "")
            said = {"name", "bool", "not", "sid", "hidden", "userContext"}
            more = ", ".join(_filled(one, said))
            about = " ".join(filter(None, (_words(_tag(one).removeprefix("Filter")), name)))
            about += f" ({more})" if more else ""
        if not about:
            continue
        if one.get("not") == "1":
            about = f"not {about}"
        joint = "or" if one.get("bool") == "OR" else "and"
        words = f"{words} {joint} {about}" if words else about
    return words


def _tag(one: Element) -> str:
    return one.tag.rpartition("}")[2] if isinstance(one.tag, str) else ""


def _words(name: str) -> str:
    """startMenu as "start menu"."""
    return re.sub(r"(?<=[a-z0-9])(?=[A-Z])", " ", name).lower()
