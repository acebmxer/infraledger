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
    # text, long, date, number, addresses, macs, subnet, vlan or choice
    type: str = "text"
    options: tuple[str, ...] = ()
    hint: str = ""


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
            Field("height", "Height in units", "number"),
            Field("manufacturer", "Manufacturer"),
            Field("model", "Model"),
            Field("serial_number", "Serial number"),
            *_PERSON[1:],
            *_BOUGHT,
            *_NOTES,
        ),
    ),
}

COMPONENT_KINDS = {
    "cpu": "CPU",
    "memory": "Memory module",
    "disk": "Disk",
    "port": "Network port",
    "psu": "Power supply",
    "transceiver": "Transceiver",
    "other": "Other part",
}

# The kinds of asset that have parts.
WITH_PARTS = ("device", "vm")

# kind: (read from the first asset, read from the second)
LINK_KINDS = {
    "runs_on": ("Runs on", "Runs"),
    "stored_on": ("Stored on", "Stores"),
    "connected_to": ("Connected to", "Connected to"),
    "part_of": ("Part of", "Contains"),
    "related_to": ("Related to", "Related to"),
}

MAX_TEXT = 500
MAX_LONG = 10_000
_MAC = re.compile(r"[0-9a-f]{12}")


def parse_date(raw: str, label: str) -> dt.date:
    try:
        return dt.date.fromisoformat(raw.strip())
    except ValueError as exc:
        raise FieldError(f"{label} is not a date.") from exc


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
