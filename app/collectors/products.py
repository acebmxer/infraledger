"""Makers and their systems: how each is recognised, and where it keeps what the standard
tables lack.

Another maker or product is another entry here. The collectors know none of them by name.
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from dataclasses import dataclass, field

from app.collectors.values import maker_key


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
    # Some of its devices give themselves the number of the software they are made with, so
    # those values are asked of every device, and not only of those with its number.
    hidden: bool = False
    # Finds ``model`` and ``version`` in the description that a device gives itself.
    about: re.Pattern | None = None
    # The start of such a model, and what that is.
    types: Mapping[str, str] = field(default_factory=dict)
    # (what, by what) is replaced in its model, for the name that people know.
    tidy: tuple[tuple[str, str], ...] = ()
    # (in that description, the name of the operating system), the first that fits.
    systems: tuple[tuple[str, str], ...] = ()


def _comware(maker: str) -> re.Pattern:
    return re.compile(
        rf"{maker} Comware .*?Software Version (?P<version>[\d.]+),? Release \S+ "
        rf"{maker} (?:FF )?(?P<model>\S+(?: \w+)?) Switch"
    )


PRODUCTS = (
    Product(
        "Cisco",
        "Cisco",
        9,
        types={
            **dict.fromkeys(("WS-C", "C92", "C93", "C94", "C95", "C96", "N2K", "N3K"), "Switch"),
            **dict.fromkeys(("N5K", "N6K", "N7K", "N9K", "C1200", "C1300", "CBS", "SG"), "Switch"),
            **dict.fromkeys(("ISR", "ASR", "C82", "C83", "C85", "C11", "CISCO", "NCS"), "Router"),
            **dict.fromkeys(("ASA", "FPR"), "Firewall"),
            **dict.fromkeys(("AIR-", "C91", "CW9", "WAP"), "Access point"),
        },
        systems=(
            (r"\(NXOS|NX-OS", "NX-OS"),
            (r"IOS[- ]?XR", "IOS XR"),
            (r"IOS[-_ ]?XE|LINUX_IOSD|CAT[39]K", "IOS XE"),
            (r"Adaptive Security Appliance", "ASA"),
            (r"Cisco IOS|IOS \(tm\)", "IOS"),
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
        hidden=True,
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
            "UDW": "Router",
            "EF": "Router",
            "UGW": "Router",
            # A console tells the full name of some.
            **dict.fromkeys(("DREAM ", "CLOUD GATEWAY", "SECURITY GATEWAY", "GATEWAY"), "Router"),
            **dict.fromkeys(("EXPRESS", "ENTERPRISE FIREWALL"), "Router"),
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
        hidden=True,
    ),
    Product("TrueNAS", "", 50536, "NAS", system="TrueNAS", systems=((r"TrueNAS", "TrueNAS"),)),
    Product("FreeNAS", "", 0, "NAS", system="FreeNAS"),
    Product("QNAP", "QNAP", 24681, "NAS"),
    Product("OpenMediaVault", "", 0, "NAS", system="OpenMediaVault"),
    Product("Unraid", "", 0, "NAS", system="Unraid"),
    # They run on any hardware, so the description holds no model.
    Product(
        "OPNsense",
        "",
        0,
        "Firewall",
        system="OPNsense",
        about=re.compile(r"(?P<model>)OPNsense (?:\S+ )?(?P<version>\d+\.\d[\d.]*)"),
    ),
    Product(
        "pfSense",
        "",
        0,
        "Firewall",
        system="pfSense",
        about=re.compile(r"(?P<model>)pfSense (?:\S+ )?(?P<version>\d+\.\d[\d.]*)"),
    ),
    Product(
        "MikroTik",
        "MikroTik",
        14988,
        snmp={
            "firmware": "1.3.6.1.4.1.14988.1.1.4.4.0",
            "serial_number": "1.3.6.1.4.1.14988.1.1.7.3.0",
        },
        types={
            **dict.fromkeys(("CRS", "CSS"), "Switch"),
            **dict.fromkeys(("CCR", "RB", "HEX", "L009"), "Router"),
            **dict.fromkeys(("CAP", "WAP", "HAP"), "Access point"),
        },
        about=re.compile(r"RouterOS (?P<model>\S+)(?: (?P<version>\d+\.\d++\S*) \([^)]+\))?$"),
        systems=((r"RouterOS", "RouterOS"),),
    ),
    Product(
        "Juniper",
        "Juniper",
        2636,
        snmp={
            "model": "1.3.6.1.4.1.2636.3.1.2.0",
            "serial_number": "1.3.6.1.4.1.2636.3.1.3.0",
        },
        about=re.compile(
            r"Juniper Networks, Inc\. (?P<model>\S+) .*kernel JUNOS (?P<version>[^\s,]+)"
        ),
        types={
            **dict.fromkeys(("EX", "QFX"), "Switch"),
            **dict.fromkeys(("MX", "PTX", "ACX", "VMX"), "Router"),
            **dict.fromkeys(("SRX", "VSRX"), "Firewall"),
        },
        tidy=(
            (r"^Juniper ", ""),
            (r"(?i) (ethernet |internet )?(switch|router|backbone)( router)?$", ""),
        ),
        systems=((r"JUNOS", "Junos"),),
    ),
    Product(
        "Arista",
        "Arista",
        30065,
        types=dict.fromkeys(("DCS", "CCS"), "Switch"),
        systems=((r"EOS version", "EOS"),),
    ),
    Product(
        "HP",
        "HP",
        11,
        snmp={
            "firmware": "1.3.6.1.4.1.11.2.14.11.5.1.1.3.0",
            "serial_number": "1.3.6.1.4.1.11.2.36.1.1.2.9.0",
        },
        about=re.compile(
            r"(?:HPE? |ProCurve |Aruba ){1,4}(?P<model>J\w{1,20} [^,]{1,100}?)(?: Switch)?"
            r", revision (?P<version>[^ ,]+)"
        ),
    ),
    Product("Xerox", "Xerox", 253),
    Product("APC", "APC", 318),
    Product("Ricoh", "Ricoh", 367),
    Product("Lexmark", "Lexmark", 641),
    Product(
        "Dell",
        "Dell",
        674,
        about=re.compile(
            r"(?:Dell (?:EMC )?Networking |Power[Cc]onnect )(?P<model>\w+), (?P<version>[\d.]+)"
        ),
        types={"N": "Switch", **dict.fromkeys("23456789", "Switch")},
    ),
    Product(
        "Zyxel",
        "Zyxel",
        890,
        snmp={
            "model": "1.3.6.1.4.1.890.1.15.3.1.11.0",
            "serial_number": "1.3.6.1.4.1.890.1.15.3.1.12.0",
            "firmware": "1.3.6.1.4.1.890.1.15.3.1.6.0",
        },
        about=re.compile(r"(?P<model>(?:X?[GM]S|XS|USG|ZyWALL|NWA|WAX)[\w -]*)$(?P<version>)"),
        types={
            **dict.fromkeys(("GS", "XGS", "XS", "MGS"), "Switch"),
            **dict.fromkeys(("USG", "ZYWALL"), "Firewall"),
            **dict.fromkeys(("NWA", "WAX"), "Access point"),
        },
    ),
    Product("Epson", "Epson", 1248),
    Product("Kyocera", "Kyocera", 1347),
    Product("Canon", "Canon", 1602),
    Product("Ruckus", "Ruckus", 1991),
    Product(
        "Huawei",
        "Huawei",
        2011,
        about=re.compile(
            r"(?:Huawei )?(?P<model>[A-Z]+\d[\w-]*) Huawei Versatile Routing Platform.*?"
            r"Version (?P<version>[\d.]+)"
        ),
        types={
            **dict.fromkeys(("S", "CE"), "Switch"),
            **dict.fromkeys(("AR", "NE"), "Router"),
            **dict.fromkeys(("USG",), "Firewall"),
            **dict.fromkeys(("AP",), "Access point"),
        },
        systems=((r"Versatile Routing Platform", "VRP"),),
    ),
    Product("Brother", "Brother", 2435),
    Product(
        "Netgear",
        "Netgear",
        4526,
        about=re.compile(
            r"(?:NETGEAR )?(?P<model>[A-Z]+\d\w*(?:-\w+)?) .*?(?:, (?P<version>\d+\.[\d.]+),.*)?$"
        ),
        types=dict.fromkeys(("GS", "GSM", "M4", "XS", "FS", "MS"), "Switch"),
    ),
    Product(
        "TP-Link",
        "TP-Link",
        11863,
        snmp={
            "model": "1.3.6.1.4.1.11863.6.1.1.5.0",
            "firmware": "1.3.6.1.4.1.11863.6.1.1.6.0",
            "serial_number": "1.3.6.1.4.1.11863.6.1.1.8.0",
        },
    ),
    Product(
        "Fortinet",
        "Fortinet",
        12356,
        "Firewall",
        system="FortiOS",
        snmp={"firmware": "1.3.6.1.4.1.12356.101.4.1.1.0"},
        tidy=((r"^FGR_", "FortiGate Rugged "), (r"^FGT_", "FortiGate "), (r"^FWF_", "FortiWiFi ")),
    ),
    Product(
        "Palo Alto",
        "Palo Alto Networks",
        25461,
        "Firewall",
        system="PAN-OS",
        snmp={
            "firmware": "1.3.6.1.4.1.25461.2.1.2.1.1.0",
            "serial_number": "1.3.6.1.4.1.25461.2.1.2.1.3.0",
        },
        about=re.compile(r"Palo Alto Networks (?P<model>PA-\S+(?: series)?)(?P<version>)"),
    ),
    Product(
        "SonicWall",
        "SonicWall",
        8741,
        "Firewall",
        system="SonicOS",
        snmp={
            "model": "1.3.6.1.4.1.8741.2.1.1.1.0",
            "serial_number": "1.3.6.1.4.1.8741.2.1.1.2.0",
            "firmware": "1.3.6.1.4.1.8741.2.1.1.3.0",
        },
        # Newer ones give themselves a number that belongs to nobody.
        hidden=True,
    ),
    Product(
        "Aruba CX",
        "Aruba",
        47196,
        "Switch",
        system="AOS-CX",
        about=re.compile(
            r"(?:HPE ANW|Aruba|HPE) (?P<model>\w+ \d{4,}+.*?) (?:Swch|Switch) "
            r"(?P<version>[A-Z]{2}\.\d+\.\d+\.\w+)"
        ),
    ),
    Product(
        "ArubaOS",
        "Aruba",
        14823,
        about=re.compile(r"ArubaOS \(MODEL: (?P<model>[^)]+)\), Version (?P<version>[\d.]+)"),
        systems=((r"ArubaOS", "ArubaOS"),),
    ),
    # Shares its number with switches of other makers that use the same software.
    Product(
        "EdgeSwitch",
        "Ubiquiti",
        about=re.compile(
            r"(?P<model>Edge(?:Point )?Switch [^,]+|US-[\w-]+), (?:firmware )?(?P<version>[\d.]+)"
        ),
        types={"EDGE": "Switch", "US": "Switch"},
    ),
    Product(
        "EdgeRouter",
        "Ubiquiti",
        about=re.compile(r"(?P<model>EdgeRouter[ \w-]*|EdgeOS)(?: v(?P<version>\d+\.\d+\.\d+))?"),
        types={"EDGE": "Router"},
        tidy=((r"^EdgeOS$", ""),),
        systems=((r"EdgeOS", "EdgeOS"),),
    ),
    Product(
        "ExtremeXOS",
        "Extreme Networks",
        1916,
        "Switch",
        system="ExtremeXOS",
        about=re.compile(r"ExtremeXOS \((?P<model>[^)]+)\) version (?P<version>[\d.]+)"),
    ),
    Product(
        "Check Point",
        "Check Point",
        2620,
        "Firewall",
        snmp={
            "model": "1.3.6.1.4.1.2620.1.6.16.7.0",
            "serial_number": "1.3.6.1.4.1.2620.1.6.16.3.0",
        },
        tidy=((r"^Check Point ", ""),),
    ),
    Product(
        "Dell Networking",
        "Dell",
        6027,
        "Switch",
        system="Dell Networking OS",
        about=re.compile(
            r"Dell.* Application Software Version: (?P<version>\S+) Series: (?P<model>\S+)"
        ),
    ),
    # The same system and number, sold under two names.
    Product("HP Comware", "HP", about=_comware("HPE?"), systems=((r"Comware", "Comware"),)),
    Product("H3C", "H3C", 25506, about=_comware("H3C"), systems=((r"Comware", "Comware"),)),
)
# Systems of many makers. Asked last: a product's own description often names them too.
_PLAIN_SYSTEMS = ((r"FreeBSD", "FreeBSD"), (r"Windows", "Windows"), (r"\bLinux\b", "Linux"))


def by_number(number: int) -> Product | None:
    return next((one for one in PRODUCTS if number and one.number == number), None)


def by_description(about: str, number: int = 0) -> tuple[Product, re.Match] | None:
    """The product a device describes. A description can look like that of another maker, so
    one with a number of its own counts only for that number, or where none is known."""
    for one in PRODUCTS:
        theirs = one.hidden or not one.number or by_number(number) in (None, one)
        if theirs and one.about and (found := one.about.match(about)):
            return one, found
    return None


def model_of(product: Product | None, model: str) -> str:
    """The model as people know it."""
    for what, by in product.tidy if product else ():
        model = re.sub(what, by, model)
    return model


def asked_of(number: int) -> list[Product]:
    """The products whose own values a device with this number can have."""
    return [one for one in PRODUCTS if one.snmp and (one.hidden or one.number == number)]


def type_of_model(name: str, model: str) -> str:
    """What a model of the product ``name`` is, by how it starts, or empty. The name of the
    product may be in front of it."""
    types = next(one.types for one in PRODUCTS if one.name == name)
    model = model.strip().upper().removeprefix(f"{name.upper()} ")
    starts = [start for start in types if model.startswith(start)]
    return types[max(starts, key=len)] if starts else ""


def type_of_maker(maker: str, model: str) -> str:
    """The same where only the maker is known."""
    named = [one.name for one in PRODUCTS if maker and maker_key(one.maker) == maker_key(maker)]
    return next(filter(None, (type_of_model(name, model) for name in named)), "")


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
