"""What every collector does with a value it was given, and how things are recognised."""

from __future__ import annotations

import datetime as dt
import hashlib
import json
import re
import uuid


def text(value: object) -> str:
    return value.strip() if isinstance(value, str) else ""


def size_text(size: object) -> str:
    """12884901888 as "12 GiB"; empty for anything that is not a size."""
    if not isinstance(size, int | float) or size <= 0:
        return ""
    for unit in ("bytes", "KiB", "MiB", "GiB", "TiB"):
        if size < 1024 or unit == "TiB":
            break
        size /= 1024
    return f"{size:.1f}".removesuffix(".0") + f" {unit}"


def moment_text(seconds: object) -> str:
    """Seconds since 1970 as "2026-12-01 09:30 UTC"; empty for anything that is no moment."""
    if not isinstance(seconds, int | float) or seconds <= 0:
        return ""
    try:
        return dt.datetime.fromtimestamp(seconds, dt.UTC).strftime("%Y-%m-%d %H:%M UTC")
    except (ValueError, OverflowError, OSError):
        return ""


def digest(value: object) -> str:
    """Tells whether a setting is still the same, without keeping it."""
    return hashlib.sha256(json.dumps(value, sort_keys=True).encode()).hexdigest()[:32]


# What boards report when nobody filled the value in.
_PLACEHOLDERS = re.compile(
    r"default string|to be filled.*|system (product name|manufacturer|version|serial number)"
    r"|not (specified|available|applicable)|none|null|n/?a|unknown|oem|o\.e\.m\."
    r"|chassis serial number|base board serial number|0+|x+|\.+|1?234567890?|0123456789"
    r"|no (dimm|asset information|module installed)|undefined|empty",
    re.IGNORECASE,
)


def real(value: object) -> str:
    """A maker, model or serial number, or empty when it is only a placeholder."""
    found = text(value)
    return "" if _PLACEHOLDERS.fullmatch(found) else found


# The first word tells most makers apart; these write theirs in more than one way.
_MAKERS = {
    "hewlett": "hp",
    "hpe": "hp",
    "asustek": "asus",
    "ubnt": "ubiquiti",
    "ibm": "lenovo",
    "lnvo": "lenovo",
    "micro": "msi",
}


def maker_key(maker: str) -> str:
    """The same for "Dell Inc." and "DELL", so that two sources can be compared."""
    words = re.findall(r"[a-z0-9]+", real(maker).lower())
    return _MAKERS.get(words[0], words[0]) if words else ""


def serial_key(maker: str, serial: str) -> str:
    """The identifier for a serial number: only one maker's numbers are unique. Empty
    when either is missing."""
    number, by = real(serial).upper(), maker_key(maker)
    return f"{by}:{number}" if number and by else ""


def id_orders(raw: str) -> set[str]:
    """The ID in a mainboard or virtual machine. Half of it can be written in two orders of
    bytes, and what tells it does not agree on which it is."""
    try:
        one = uuid.UUID(raw)
    except ValueError:
        return set()
    # Boards without one of their own repeat a few characters.
    if len(set(one.hex)) <= 3 or one.hex.startswith("030002000400"):
        return set()
    return {str(one), str(uuid.UUID(bytes_le=one.bytes))}


# How the maker or model of a virtual machine is written.
HYPERVISORS = re.compile(
    r"xen|qemu|kvm|vmware|innotek|virtualbox|bochs|parallels|bhyve|openstack|amazon ec2"
    r"|google compute|virtual machine|hvm domu|red hat.{0,60}rhev|standard pc",
    re.IGNORECASE,
)
# Network ports that exist only inside a computer: those of its containers and guests.
INSIDE = re.compile(r"docker|br-|veth|virbr|cni|podman|lxc|incus|flannel|cali")


# ---- MAC addresses ----

# Used by many devices at once: router redundancy and containers.
_SHARED = ("00:00:5e:00:01:", "00:00:5e:00:02:", "00:00:0c:07:ac:", "00:00:0c:9f:f", "02:42:")
# Handed out by hypervisors: Xen, KVM, VMware, VirtualBox, Hyper-V.
_VIRTUAL = ("00:16:3e:", "52:54:00:", "00:50:56:", "00:0c:29:", "00:05:69:", "08:00:27:")
_VIRTUAL += ("00:15:5d:",)


def mac(raw: bytes | str) -> str:
    """As aa:bb:cc:dd:ee:ff, or empty when it is no device's address."""
    digits = raw.hex() if isinstance(raw, bytes) else re.sub(r"[:.\-\s]", "", raw.lower())
    if not re.fullmatch(r"[0-9a-f]{12}", digits) or digits in ("0" * 12, "f" * 12):
        return ""
    if int(digits[1], 16) & 1:  # for a group, not for one device
        return ""
    return ":".join(digits[i : i + 2] for i in range(0, 12, 2))


def made_up(address: str) -> bool:
    """Whether software chose this address, rather than the maker of a network card."""
    return bool(int(address[1], 16) & 2) or address.startswith(_VIRTUAL)


def contradict(one: set[tuple[str, str]], other: set[tuple[str, str]], kind: str) -> bool:
    """Whether two sets of identifiers, as (kind, value), belong to different things. ``kind``
    is what they are taken for."""
    told: list[dict[str, set[str]]] = []
    for ids in (one, other):
        found: dict[str, set[str]] = {}
        for name, value in ids:
            if name != "mac" or tells_apart(value, kind):
                found.setdefault(name, set()).add(value)
        told.append(found)
    first, second = told
    both = [name for name in ("smbios", "serial", "uuid") if name in first and name in second]
    # Network cards get replaced, so they only count when there is nothing better.
    both = both or [name for name in ("mac",) if name in first and name in second]
    return bool(both) and not any(first[name] & second[name] for name in both)


def tells_apart(address: str, kind: str) -> bool:
    """Whether a MAC address says which device or virtual machine this is."""
    if not address or address.startswith((*_SHARED, "fe:ff:ff:ff:ff:ff")):
        return False
    return kind == "vm" or not made_up(address)
