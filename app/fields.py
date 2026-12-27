"""What can be recorded about each kind of asset, and how a typed value is checked."""

from __future__ import annotations

import datetime as dt
import ipaddress
import re
from dataclasses import dataclass


class FieldError(ValueError):
    """A value cannot be used; the message is shown to the person."""


@dataclass(frozen=True)
class Field:
    key: str
    label: str
    # text, long, date, number, units, addresses, macs, subnet, vlan or choice
    type: str = "text"
    options: tuple[str, ...] = ()
    hint: str = ""
    # Another field. When that one changes too, the history has only that.
    told_by: str = ""
    # What a sync changes in it is not worth a line in the history.
    quiet: bool = False


NAME = Field("name", "Name")
_ADDRESSES = Field("ip_address", "IP address", "addresses", hint="Several: put commas between.")
_MACS = Field("mac_address", "MAC address", "macs", hint="Several: put commas between.")
_OS = Field("os", "Operating system")
_MEMORY = Field("memory", "Memory", hint="For example 8 GiB.")

# Only a person knows these; no sync ever fills them in.
_PERSON = (
    Field("purpose", "Purpose"),
    Field("owner", "Owner"),
    Field("location", "Location"),
)
_BOUGHT = (
    Field("purchase_date", "Purchase date", "date"),
    Field("warranty_until", "Warranty until", "date"),
)
_NOTES = (Field("notes", "Notes", "long"),)


@dataclass(frozen=True)
class Kind:
    label: str
    plural: str
    icon: str
    fields: tuple[Field, ...]
    # Of a directory: only a sync adds one. The list of them shows these fields.
    columns: tuple[str, ...] = ()
    # Only a sync adds one, though it is not of a directory.
    found: bool = False

    @property
    def directory(self) -> bool:
        return bool(self.columns)

    @property
    def by_hand(self) -> bool:
        """Whether a person can add one."""
        return not (self.directory or self.found)

    @property
    def dates(self) -> tuple[str, str]:
        """What the first and the last day of its time in service are called."""
        if self.found:
            return ("Added", "Removed")
        return ("Created", "Deleted") if self.directory else ("Installed", "Removed")


KINDS: dict[str, Kind] = {
    "device": Kind(
        "Physical device",
        "Physical devices",
        "device",
        (
            NAME,
            Field(
                "device_type",
                "Type",
                "choice",
                options=(
                    "Server",
                    "Switch",
                    "Router",
                    "Firewall",
                    "Access point",
                    "NAS",
                    "UPS",
                    "PDU",
                    "Printer",
                    "Camera",
                    "Computer",
                    "Other",
                ),
            ),
            Field("manufacturer", "Manufacturer"),
            Field("model", "Model"),
            Field("serial_number", "Serial number"),
            Field("asset_tag", "Asset tag"),
            _OS,
            Field("firmware", "Firmware", hint="For example the BIOS version."),
            _MEMORY,
            _ADDRESSES,
            _MACS,
            *_PERSON,
            *_BOUGHT,
            *_NOTES,
        ),
    ),
    "vm": Kind(
        "Virtual machine",
        "Virtual machines",
        "vm",
        (
            NAME,
            _OS,
            Field("cpus", "CPUs", "number"),
            _MEMORY,
            Field("disk", "Disk", hint="For example 100 GiB."),
            _ADDRESSES,
            _MACS,
            Field("uuid", "UUID"),
            Field("description", "Description"),
            Field("tags", "Tags", hint="Several: put commas between."),
            *_PERSON[:2],
            *_NOTES,
        ),
    ),
    "container": Kind(
        "Container",
        "Containers",
        "container",
        (
            NAME,
            Field("container_type", "Type"),
            Field("computer", "Runs on", quiet=True),
            Field("project", "Project"),
            Field("image", "Image"),
            Field("image_id", "Image ID", told_by="image"),
            Field("version", "Version"),
            Field("open_ports", "Open ports"),
            *_PERSON[:2],
            *_NOTES,
        ),
        found=True,
    ),
    "network": Kind(
        "Network",
        "Networks",
        "network",
        (
            NAME,
            Field("vlan", "VLAN", "vlan"),
            Field("subnet", "Subnet", "subnet", hint="For example 192.0.2.0/24."),
            Field("gateway", "Gateway", "addresses"),
            *_PERSON[:2],
            *_NOTES,
        ),
    ),
    "storage": Kind(
        "Storage",
        "Storage",
        "storage",
        (
            NAME,
            Field("storage_type", "Type", hint="For example NFS, iSCSI or local."),
            Field("capacity", "Capacity", hint="For example 4 TB."),
            Field("address", "Address"),
            *_PERSON,
            *_NOTES,
        ),
    ),
    "rack": Kind(
        "Rack",
        "Racks",
        "rack",
        (
            NAME,
            Field("height", "Height in units", "units", hint="Left empty: 42."),
            Field("manufacturer", "Manufacturer"),
            Field("model", "Model"),
            Field("serial_number", "Serial number"),
            *_PERSON[1:],
            *_BOUGHT,
            *_NOTES,
        ),
    ),
}

_DESCRIPTION = Field("description", "Description")
_LOGIN = Field("login", "Login name")
_ACCOUNT = (
    Field("account", "Account"),
    Field("account_options", "Account options"),
    Field("account_expires", "Account expires"),
)
_POLICIES = Field("policies", "Linked group policies", "long", hint="In the order they win.")

KINDS |= {
    "ad_user": Kind(
        "User account",
        "User accounts",
        "users",
        (
            NAME,
            _LOGIN,
            Field("display_name", "Display name"),
            Field("principal_name", "User principal name"),
            Field("mail", "Email"),
            Field("title", "Job title"),
            Field("department", "Department"),
            _DESCRIPTION,
            *_ACCOUNT,
            *_PERSON[:2],
            *_NOTES,
        ),
        ("login", "department", "account"),
    ),
    "ad_group": Kind(
        "Group",
        "Groups",
        "group",
        (
            NAME,
            _LOGIN,
            Field("group_type", "Type"),
            Field("mail", "Email"),
            _DESCRIPTION,
            *_PERSON[:2],
            *_NOTES,
        ),
        ("group_type", "description"),
    ),
    "ad_computer": Kind(
        "Computer account",
        "Computer accounts",
        "computer",
        (
            NAME,
            Field("dns_name", "Name in DNS"),
            _OS,
            Field("role", "Role"),
            _LOGIN,
            _DESCRIPTION,
            *_ACCOUNT,
            *_PERSON,
            *_NOTES,
        ),
        ("os", "role", "account"),
    ),
    "ad_ou": Kind(
        "Organisational unit",
        "Organisational units",
        "folder",
        (
            NAME,
            Field("place_type", "Type"),
            _DESCRIPTION,
            _POLICIES,
            Field("inheritance", "Policies from above"),
            *_PERSON[:2],
            *_NOTES,
        ),
        ("place_type", "description"),
    ),
    "ad_gpo": Kind(
        "Group policy",
        "Group policies",
        "policy",
        (
            NAME,
            Field("policy_status", "Status"),
            Field("applies_to", "Applies to", "long"),
            Field("wmi_filter", "WMI filter"),
            _DESCRIPTION,
            *_PERSON[:2],
            *_NOTES,
        ),
        ("policy_status", "applies_to"),
    ),
    "dns_zone": Kind(
        "DNS zone",
        "DNS zones",
        "dns",
        (
            NAME,
            Field("zone_type", "Type"),
            Field("updates", "Updates by devices"),
            Field("old_records", "Old records of devices"),
            Field("kept_by", "Kept by"),
            Field("forwards_to", "Asks these servers"),
            *_PERSON[:2],
            *_NOTES,
        ),
        ("zone_type", "updates"),
    ),
    "ad_site": Kind(
        "Site",
        "Sites",
        "site",
        (
            NAME,
            Field("subnets", "Subnets", "long"),
            _DESCRIPTION,
            _POLICIES,
            *_PERSON[2:],
            *_NOTES,
        ),
        ("subnets", "description"),
    ),
    "ad_domain": Kind(
        "Domain",
        "Domains",
        "domain",
        (
            NAME,
            Field("short_name", "Short name"),
            Field("level", "Domain level"),
            Field("forest", "Forest"),
            Field("forest_level", "Forest level"),
            _POLICIES,
            *_PERSON[:2],
            *_NOTES,
        ),
        ("short_name", "level"),
    ),
}

# What describes people. Only editors and admins see it.
PRIVATE_KINDS = ("ad_user",)
# An account of a computer, which can be one with the machine itself.
MACHINE_KINDS = ("device", "vm")
MACHINE_ACCOUNT = "ad_computer"
# It is made anew all the time, so once it is not listed any more it is gone.
CONTAINER = "container"

COMPONENT_KINDS = {
    "cpu": "CPU",
    "memory": "Memory module",
    "disk": "Disk",
    "port": "Network port",
    "psu": "Power supply",
    "transceiver": "Transceiver",
    "other": "Other part",
}

# Parts that only a sync reports. What is in them has other names than for hardware.
LISTED_PARTS = {"setting": "Setting", "record": "DNS record", "trust": "Trust"}
LISTED_PARTS |= {
    "account": "Local account",
    "service": "Service",
    "mount": "Disk at startup",
    "job": "Scheduled job",
    "network": "Network setting",
    "ssh": "SSH setting",
    "firewall": "Firewall rule",
    "sudo": "Sudo rule",
    "snapshot": "Snapshot",
}
# What a list of them is called, and its columns for a part's name, model and details.
LISTED_HEADS = {
    "setting": ("Settings", "Setting", "Area", "Value"),
    "record": ("DNS records", "Name", "Type", "Value"),
    "trust": ("Trusts", "Domain", "Type", "Direction"),
    "account": ("Local accounts", "Account", "Rights", "Details"),
    "service": ("Services", "Service", "Start", "Runs as"),
    "mount": ("Disks at startup", "Connected at", "Disk or share", "Type and options"),
    "job": ("Scheduled jobs", "Job", "When", "Runs"),
    "network": ("Network settings", "Setting", "Port", "Value"),
    "ssh": ("SSH settings", "Setting", "Value", "File"),
    "firewall": ("Firewall rules", "Rule", "Where", "File"),
    "sudo": ("Sudo rules", "Who", "May", "File"),
    "snapshot": ("Snapshots", "Snapshot", "Made on", "Description"),
}
# These name people, as PRIVATE_KINDS do. Settings of SSH can say who may sign in.
PRIVATE_PARTS = ("account", "ssh", "sudo")
# How a computer is set up, and the snapshots of a virtual machine. The first list of these is
# what was there already, so it is not written to the history.
SETUP_PARTS = ("account", "service", "mount", "job", "network", "ssh", "firewall", "sudo")
SETUP_PARTS += ("snapshot",)
# What is only on the page of its source, and has a history there.
ON_SOURCE = {"template": "Template", "backup_job": "Backup job"}

RACK = "rack"
# The kind of asset that has a place in a rack.
RACKED = "device"
# How high a rack is as long as nobody said, and the highest one there can be.
USUAL_UNITS = 42
MOST_UNITS = 100
# What fills units of a rack without being a device. Only a patch panel has ports.
PANELS = {
    "patch": "Patch panel",
    "blank": "Blank panel",
    "passthrough": "Passthrough panel",
}
MOST_PORTS = 1000
# The sides of a rack. A device can be on both, a panel is on one.
FACES = {"front": "Front", "back": "Back"}
SIDES = FACES | {"both": "Front and back"}

# The kinds of asset that a person can add parts to.
WITH_PARTS = ("device", "vm")

# kind: (read from the first asset, read from the second)
LINK_KINDS = {
    "runs_on": ("Runs on", "Runs"),
    "stored_on": ("Stored on", "Stores"),
    "connected_to": ("Connected to", "Connected to"),
    "part_of": ("Part of", "Contains"),
    "related_to": ("Related to", "Related to"),
}
# A person can make these.
HAND_LINKS = tuple(LINK_KINDS)
# These are only read from a directory.
LINK_KINDS |= {
    "member_of": ("Member of", "Has member"),
    "managed_by": ("Managed by", "Manages"),
    "policy_on": ("Linked to", "Has policy"),
}
# The field "Linked group policies" of the other end already tells the history of these.
TOLD_ONCE = ("policy_on",)
# In the history of something else, these name a person.
PRIVATE_SUBJECTS = ("Has member", "Managed by")

MAX_TEXT = 500
MAX_LONG = 10_000
_MAC = re.compile(r"[0-9a-f]{12}")


def parse_date(raw: str, label: str) -> dt.date:
    try:
        return dt.date.fromisoformat(raw.strip())
    except ValueError as exc:
        raise FieldError(f"{label} is not a date.") from exc


def parse_time(raw: str, label: str) -> dt.time:
    """Hours and minutes."""
    try:
        return dt.time.fromisoformat(raw.strip()).replace(second=0, microsecond=0, tzinfo=None)
    except ValueError as exc:
        raise FieldError(f"{label} is not a time.") from exc


def parse_units(raw: str, label: str, most: int = MOST_UNITS) -> int:
    value = raw.strip()
    known = value.isascii() and value.isdigit() and len(value) < 10
    if not known or not 1 <= int(value) <= most:
        raise FieldError(f"{label} must be a whole number from 1 to {most}.")
    return int(value)


def _mac(raw: str, label: str) -> str:
    digits = re.sub(r"[:.\-]", "", raw.lower())
    if not _MAC.fullmatch(digits):
        raise FieldError(f"{label}: {raw} is not a MAC address.")
    return ":".join(digits[i : i + 2] for i in range(0, 12, 2))


def _address(raw: str, label: str) -> str:
    try:
        return str(ipaddress.ip_address(raw))
    except ValueError as exc:
        raise FieldError(f"{label}: {raw} is not an IP address.") from exc


def clean(field: Field, raw: str) -> str:
    """The value as it is stored, or FieldError. An empty value is always allowed here."""
    value = raw.replace("\r\n", "\n").strip()
    if not value:
        return ""
    limit = MAX_LONG if field.type == "long" else MAX_TEXT
    if len(value) > limit:
        raise FieldError(f"{field.label} is longer than {limit} characters.")
    match field.type:
        case "date":
            return parse_date(value, field.label).isoformat()
        case "choice" if value not in field.options:
            raise FieldError(f"Choose the {field.label.lower()} from the list.")
        case "number":
            if not (value.isascii() and value.isdigit()) or not 1 <= int(value) <= 1_000_000:
                raise FieldError(f"{field.label} must be a whole number of 1 or more.")
            return str(int(value))
        case "units":
            return str(parse_units(value, field.label))
        case "vlan":
            if not (value.isascii() and value.isdigit()) or not 1 <= int(value) <= 4094:
                raise FieldError("A VLAN is a number from 1 to 4094.")
            return str(int(value))
        case "subnet":
            try:
                return str(ipaddress.ip_network(value, strict=False))
            except ValueError as exc:
                raise FieldError(f"{field.label}: {value} is not a subnet.") from exc
        case "addresses" | "macs":
            check = _address if field.type == "addresses" else _mac
            parts = [part.strip() for part in value.split(",")]
            return ", ".join(dict.fromkeys(check(part, field.label) for part in parts if part))
    return value
