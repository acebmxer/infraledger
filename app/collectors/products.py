"""Makers and their systems: how each is recognised, and where it keeps what the standard
tables lack.

Another maker or product is another entry here. The collectors know none of them by name.
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from dataclasses import dataclass, field


@dataclass(frozen=True)
class Product:
    name: str
    # Who builds the hardware. Empty for a system that runs on any.
    maker: str = ""
    # The maker's number in the ID that a device gives itself over SNMP.
    number: int = 0
    # What everything with that number, or with a system named like ``system``, is.
    device_type: str = ""
    # How the name of its operating system starts.
    system: str = ""
    # Single values over SNMP: model, serial_number, os or firmware, and the OID.
    snmp: Mapping[str, str] = field(default_factory=dict)
    # Finds ``model`` and ``version`` in the description that a device gives itself.
    about: re.Pattern | None = None
    # The start of such a model, and what that is.
    types: Mapping[str, str] = field(default_factory=dict)
    # (in that description, the name of the operating system), the first that fits.
    systems: tuple[tuple[str, str], ...] = ()


PRODUCTS = (
    Product(
        "Cisco",
        "Cisco",
        9,
        systems=(
            (r"\(NXOS|NX-OS", "NX-OS"),
            (r"IOS[- ]XE", "IOS XE"),
            (r"Cisco IOS", "IOS"),
        ),
    ),
    Product(
        "UniFi",
        "Ubiquiti",
        41112,
        snmp={
            "model": "1.3.6.1.4.1.41112.1.6.3.3.0",
            "firmware": "1.3.6.1.4.1.41112.1.6.3.6.0",
        },
        about=re.compile(
            r"(?:Ubiquiti UniFi )?"
            r"(?P<model>(?:U[67]|UAP|USW|USP|USG|UDM|UDR|UXG|UCG|UX|UBB)\b[\w-]*),? "
            r"(?P<version>\d+\.\d+[\d.]*\d)"
        ),
        types={
            "USW": "Switch",
            "USP": "PDU",
            "USG": "Router",
            "UDM": "Router",
            "UDR": "Router",
            "UXG": "Router",
            "UCG": "Router",
            "U6": "Access point",
            "U7": "Access point",
            "UAP": "Access point",
            "UX": "Router",
        },
    ),
    Product(
        "Synology",
        "Synology",
        6574,
        "NAS",
        system="DSM",
        snmp={
            "model": "1.3.6.1.4.1.6574.1.5.1.0",
            "serial_number": "1.3.6.1.4.1.6574.1.5.2.0",
            "os": "1.3.6.1.4.1.6574.1.5.3.0",
        },
    ),
    Product("TrueNAS", "", 50536, "NAS", system="TrueNAS", systems=((r"TrueNAS", "TrueNAS"),)),
    Product("FreeNAS", "", 0, "NAS", system="FreeNAS"),
    Product("QNAP", "QNAP", 24681, "NAS"),
    Product("OpenMediaVault", "", 0, "NAS", system="OpenMediaVault"),
    Product("Unraid", "", 0, "NAS", system="Unraid"),
    Product("OPNsense", "", 0, "Firewall", system="OPNsense"),
    Product("pfSense", "", 0, "Firewall", system="pfSense"),
    Product("MikroTik", "MikroTik", 14988, systems=((r"RouterOS", "RouterOS"),)),
    Product("Juniper", "Juniper", 2636, systems=((r"JUNOS", "Junos"),)),
    Product("Arista", "Arista", 30065, systems=((r"EOS version", "EOS"),)),
    Product("HP", "HP", 11),
    Product("Xerox", "Xerox", 253),
    Product("APC", "APC", 318),
    Product("Ricoh", "Ricoh", 367),
    Product("Lexmark", "Lexmark", 641),
    Product("Dell", "Dell", 674),
    Product("Zyxel", "Zyxel", 890),
    Product("Epson", "Epson", 1248),
    Product("Kyocera", "Kyocera", 1347),
    Product("Canon", "Canon", 1602),
    Product("Ruckus", "Ruckus", 1991),
    Product("Huawei", "Huawei", 2011),
    Product("Brother", "Brother", 2435),
    Product("Netgear", "Netgear", 4526),
    Product("TP-Link", "TP-Link", 11863),
    Product("Fortinet", "Fortinet", 12356),
    Product("H3C", "H3C", 25506),
)
# Systems of many makers. Asked last: a product's own description often names them too.
_PLAIN_SYSTEMS = ((r"FreeBSD", "FreeBSD"), (r"Windows", "Windows"), (r"\bLinux\b", "Linux"))


def by_number(number: int) -> Product | None:
    return next((one for one in PRODUCTS if number and one.number == number), None)


def by_description(about: str) -> tuple[Product, re.Match] | None:
    for one in PRODUCTS:
        if one.about and (found := one.about.match(about)):
            return one, found
    return None


def type_of_model(name: str, model: str) -> str:
    """What a model of the product ``name`` is, by how it starts, or empty."""
    types = next(one.types for one in PRODUCTS if one.name == name)
    return types.get(re.split(r"[\s-]", model.strip().upper())[0], "")


def type_of_system(os: str) -> str:
    """The kind of device that an operating system is made for, or empty."""
    for one in PRODUCTS:
        if one.system and os.lower().startswith(one.system.lower()):
            return one.device_type
    return ""


def system_in(about: str) -> str:
    """The operating system named in a device's description of itself."""
    named = [pair for one in PRODUCTS for pair in one.systems]
    return next((name for how, name in (*named, *_PLAIN_SYSTEMS) if re.search(how, about)), "")
