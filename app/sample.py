"""A sample of what a device answers, for whoever works on reading that kind of device.

Names, addresses, serial numbers and logins are taken out, and the same thing gets the same
stand-in everywhere, so the answers still fit together. What to take out is found in three
ways: by what the reading understood, by the name that a value stands under, and by how it
looks, as a MAC address does. No program finds everything: a person reads it before it goes
anywhere. Nothing is sent from here.
"""

from __future__ import annotations

import ipaddress
import json
import re
from collections.abc import Iterable, Mapping, Set
from typing import Any
from urllib.parse import quote

from app import __version__
from app.collectors import device, recorder, snmp
from app.collectors.base import CollectorError, Observed, WayRead
from app.collectors.products import PRODUCTS
from app.collectors.recorder import Exchange
from app.fields import COMPONENT_KINDS

_REMOVED = "(removed)"
_LONGEST_ANSWER = 200_000
_LONGEST = 5_000_000

# ---- what a value is, by the name it stands under ----

_SECRET = set(
    "password passwd pwd passphrase secret token sid synotoken key psk community credential "
    "credentials hash cookie session command cmd args env".split()
)
_SERIAL = set(
    "serial serialnumber serialnum serialno sn uuid guid wwn eui asset license imei".split()
)
_NAME = set(
    "name names hostname host sysname fqdn domain workgroup user username owner account contact "
    "email mail location address street city ssid essid alias label title description descr desc "
    "comment comments note notes neighbor neighbour peer pool share guest dataset project group "
    "distinguishedname caption".split()
)
# With one of these in front, a name is that of a product.
_PRODUCT = set(
    "product model platform pretty vendor mfg manufacturer maker brand chip driver package "
    "firmware".split()
)
_VERSION = set("version ver firmware release build software kernel revision".split())
# A name made only of such words says what something is, and not whose. Numbers do not count.
_PLAIN = set(
    "a ac adapter admin administrator aggregate amd array ata backplane bank base bay bios block "
    "board bond boot bridge broadcom bus cache card channel chassis cisco computer console "
    "controller core cpu data dc default device dimm disk dns down drive dual duplex eno enp ens "
    "epyc eth ethernet expander fabric false fan fc fiber flash front gb gbe gbit ghz gi gigabit "
    "gigabitethernet gpu group hdd hdmi host hundredgige igb in inlet inside instance intel "
    "interface internal io ipmi irb ixl lacp lan left link lo local loopback m management marvell "
    "mb mbit mellanox memory mgmt microsoft mlx module n none normal null nvidia nvme off on "
    "onboard optical other out outlet pch pci pcie physical pluggable pool port portchannel power "
    "ps psu quad raid ram realtek rear reuse right root router ryzen sas sata sd sda sensor "
    "server sfp slot socket speed ssd stack status storage supply switch sys system te temp "
    "temperature tengigabitethernet thermal to total transceiver true tunnel twentyfivegige unit "
    "unknown up uplink upper usb user virtual vlan vlans voltage volume wan wifi with workgroup x "
    "xe xeon yes".split()
)
_DEVICE_NAME = re.compile(
    r"(?:ovs_)?(?:sd[a-z]{1,2}|hd[a-z]|x?vd[a-z]|a?da|nvme|nvd|nda|md|dm|sata|en[ospx]\w*+|eth|em|"
    r"igb|ixl?|bge|vmx|vmnic|wlan|ath|br|bond|team|vlan|lo|po|gi|te|fa|et|eth|xe|ge|ae|ha)"
    r"[\d/.:_npsf-]*",
    re.IGNORECASE,
)


# "dnsHostName" as dns, Host and Name.
_PARTS = re.compile(r"[A-Z]+(?![a-z])|[A-Z]?[a-z]+|[^\W\d_]")
_WORD = re.compile(r"\w[\w.-]*")


def _key_words(key: str) -> set[str]:
    """Each word of it, and all of it as one."""
    parts = _PARTS.findall(key)
    return {part.lower() for part in parts} | {re.sub(r"[^a-z]", "", key.lower())}


def _kind(key: str) -> str:
    words = _key_words(key)
    if words & _PRODUCT:
        words = words - _NAME
    for kind, known in (("secret", _SECRET), ("serial", _SERIAL), ("name", _NAME)):
        if words & known:
            return kind
    return ""


def _names_a_field(key: str) -> bool:
    """Not one that is itself a name, as in a list of networks by name."""
    known = _SECRET | _SERIAL | _NAME | _VERSION | _PRODUCT | _PLAIN
    return all(part.lower() in known for part in _PARTS.findall(key))


def _is_plain(value: str, kept: Set[str] = frozenset()) -> bool:
    if _DEVICE_NAME.fullmatch(value):
        return True
    left = [one for one in _WORD.findall(value) if one.lower() not in kept]
    return all(
        word.lower() in _PLAIN
        or all(len(part) == 1 or part.lower() in _PLAIN for part in _PARTS.findall(word))
        for word in re.findall(r"[^\W\d_]+", " ".join(left))
    )


# ---- what a value is, by how it looks ----

_PEM = re.compile(r"-----BEGIN [^-]+-----.*?(?:-----END [^-]+-----|\Z)", re.DOTALL)
_BLOB = re.compile(r"(?<![\w+/])(?:[0-9a-fA-F]{40,}|[A-Za-z0-9+/]{64,}={0,2})(?![\w+/])")
_MAC = re.compile(
    r"(?<![\w:.-])(?:[0-9a-f]{2}(?:([:-])[0-9a-f]{2})(?:\1[0-9a-f]{2}){4}"
    r"|[0-9a-f]{4}([.-])[0-9a-f]{4}\2[0-9a-f]{4})(?![\w:]|[.-]\w)",
    re.IGNORECASE,
)
# The number that a disk or network card has for storage networks.
_WWN = re.compile(
    r"(?<!\w)(?:(?:0x|naa\.|wwn-0x|eui\.)(?:[0-9a-f]{16}|[0-9a-f]{32})"
    r"|(?=\d*[a-f])(?:[0-9a-f]{16}|[0-9a-f]{32})|5 [0-9a-f]{6} [0-9a-f]{9}"
    # and that of a ZFS pool
    r"|\d{17,20})(?!\w)",
    re.IGNORECASE,
)
_UUID = re.compile(r"(?<!\w)[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}(?!\w)", re.IGNORECASE)
_IPV6 = re.compile(r"(?<![\w:.])(?:[0-9a-f]{0,4}:){2,7}[0-9a-f]{0,4}(?![\w:])", re.IGNORECASE)
_IPV4 = re.compile(r"(?<![\w.])\d{1,3}(?:\.\d{1,3}){3}(?!\w|\.\d)")
_VERSION_BEFORE = re.compile(
    r"(?:version|ver|firmware|release|revision|rev|build|\bv)[\"'>:=.\s]*$", re.IGNORECASE
)
# Not "Members@odata.count", which is how Redfish names a field.
_MAIL = re.compile(r"(?<![\w.+-])[\w.+-]+@(?!(?:odata|Redfish|Message)\.)[\w-]+(?:\.[\w-]+)+")
_HOME = re.compile(r"(/home/|/Users/|\\Users\\)[^/\\\s\"'<>:]+")
_INSIDE = re.compile(
    r"(?<![\w.-])(?:[\w-]+\.)+(?:local|localdomain|lan|home|internal|intranet|intra|corp|private)"
    r"(?![\w-]|\.\w)",
    re.IGNORECASE,
)
# Without anything between: only with a letter in it, or a size in bytes would be one too.
_BARE_MAC = re.compile(r"(?<!\w)(?=\d*[a-f])[0-9a-f]{12}(?!\w)", re.IGNORECASE)
_WHOLE_MAC = re.compile(r"[0-9a-f]{12}", re.IGNORECASE)
# What a DHCP client calls itself, in hex: often its name. Also the digest of a key.
_HEX_ROW = re.compile(
    r"(?<![\w.:-])(?:[0-9a-f]{2}(?:[:-][0-9a-f]{2}){6,}"
    r"|[0-9a-f]{4}(?:\.[0-9a-f]{4}){2,}(?:\.[0-9a-f]{2,4}|\.(?=\s|$)))(?![\w:-]|\.\w)",
    re.IGNORECASE,
)
# The rest of one, on a line of its own.
_HEX_REST = re.compile(
    r"(?mi)^([ \t]{8,})(?=[\d.]*[a-f.])[0-9a-f]{2,4}(?:\.[0-9a-f]{2,4})*\.?(?=[ \t\r]*$)"
)
# How Cisco numbers what it makes: place, year and week, and four more.
_CISCO_SERIAL = re.compile(r"(?<![A-Za-z0-9])[A-Z]{3}\d{4}[A-Z0-9]{4}(?![A-Za-z0-9])")
_ONVIF = re.compile(r"(onvif\.org/(?:name|location)/)[^\s<>\"']+", re.IGNORECASE)
# "--password=X", "SN: X", wherever it stands
_SECRET_INSIDE = re.compile(
    r"(?<![\w-])([\w-]{0,40}?(?:password|passwd|passphrase|secret|token|api_?key)[\"']?\s*[=:]\s*[\"']?)"
    r"[^\s\"'<>&,;]+",
    re.IGNORECASE,
)
_SERIAL_INSIDE = re.compile(
    r"\b((?:SN|S/N|serial(?:[ _-]?(?:number|num|no))?)\s*[:=]\s*)([\w-]{4,})", re.IGNORECASE
)

_BY_LOOK = (_MAC, _BARE_MAC, _UUID, _IPV4, _IPV6)

# ---- where values stand in plain text ----

# "Serial Number: X", "hostname = X"
_LINE = re.compile(
    r"(?m)^([ \t|+*-]*[A-Za-z][\w /.()#-]{0,40}?)([ \t.]*[:=][ \t]*)"
    r"(\S(?:.*[^ \t\r\n])?)([ \t\r]*)$"
)
_QUOTED = re.compile(r"""(["'])([^"'\n]*)(["'].*)""")
# SERIAL="X", also in XML
_PAIR = re.compile(r"""(?<![\w:.-])([A-Za-z_][\w:.-]{0,80})(=["'])([^"'\n]+)(["'])""")
# <serial>X</serial>
_TAG = re.compile(r"(<(?:[\w-]+:)?([\w.-]+)(?:\s[^<>]*)?>)([^<>]+)(?=</)")
# "hostname X", as in the settings of a switch
_COMMAND = re.compile(
    r"(?mi)^([ \t]*(?:hostname|sysname|host-name|description|name|contact|location|username|alias"
    r"|snmp-server (?:contact|location|community))[ \t]+)(\S(?:.*[^ \t\r\n])?)([ \t\r]*)$"
)

# ---- SNMP, where numbers stand for names ----

_COLUMNS = {oid: name for columns in snmp._TABLES.values() for name, oid in columns.items()}
_SINGLE = {oid: str(name) for name, oid in snmp._SYSTEM.items()}
_SINGLE |= {oid: key for product in PRODUCTS for key, oid in product.snmp.items()}
# In these the number of a row, or the bytes of a value, are an address.
_ADDRESSES = {"ip_port", "ip_mask", "arp", "seen_vlan", "seen_plain", "lldp_address"}
_ADDRESSES |= {"cdp_address"}
_SNMP_KINDS = {
    "contact": "name",
    "name": "name",
    "location": "name",
    "if_alias": "name",
    "lldp_id": "name",
    "lldp_name": "name",
    "lldp_port_descr": "name",
    "cdp_id": "name",
    "vlan_name": "name",
    "vlan_name_cisco": "name",
    "pool_name": "name",
    "part_serial": "serial",
    "printer_serial": "serial",
    "serial_number": "serial",
}
_SNMP_MACS = {"if_mac", "bridge"}

# Columns of the tables on an asset's page that say whose something is.
_TELLING = {"Serial number", "Description", "Neighbour", "Pool"}
_NAMED_TABLES = {
    "Containers",
    "DHCP leases",
    "Networks of containers",
    "Other servers on this board",
    "RAID volumes",
    "Shared folders",
    "VLANs",
    "Virtual machines",
    "Volumes",
    "Volumes of containers",
}


def _as_text(value: bytes, column: str = "") -> str:
    if len(value) == 6 and (column in _SNMP_MACS or not value.isascii() or min(value) < 32):
        return value.hex(":")
    try:
        found = value.rstrip(b"\0").decode("utf-8")
        if all(one.isprintable() or one in "\r\n\t" for one in found):
            return found
    except UnicodeDecodeError:
        pass
    return f"bytes {value.hex(' ')}"


class Cleaner:
    def __init__(self) -> None:
        # Literally, wherever they stand.
        self._secrets: set[str] = set()
        # In lower case: what stands in its place.
        self._known: dict[str, str] = {}
        self._made: dict[tuple[str, str], str] = {}
        self._counts: dict[str, int] = {}
        # What the device is, which has to stay readable.
        self._kept: set[str] = set()
        self._phrases: re.Pattern[str] | None = None

    # -- stand-ins --

    def _number(self, kind: str, value: str) -> int:
        """The same number for the same value."""
        key = (kind, value.lower())
        if key not in self._made:
            self._counts[kind] = self._counts.get(kind, 0) + 1
            self._made[key] = str(self._counts[kind])
        return int(self._made[key])

    def _stand_in(self, kind: str, value: str) -> str:
        if kind == "secret":
            return _REMOVED
        number = self._number(kind, value)
        return f"SERIAL{number:04}" if kind == "serial" else f"name-{number}"

    # -- learning --

    def keep(self, words: str) -> None:
        self._kept |= {one.lower() for one in [words, *_WORD.findall(words)] if one}

    def learn(self, kind: str, value: object) -> None:
        """Take this out wherever it stands, and not only here."""
        words = value.strip() if isinstance(value, str) else ""
        low = words.lower()
        if len(words) < 3 or low in self._known or low in self._kept or len(words) > 300:
            return
        if kind != "serial" and _is_plain(words, self._kept) or words.isdigit() and len(words) < 6:
            return
        if any(one.fullmatch(words) for one in _BY_LOOK) or words == _REMOVED:
            return  # found by how they look
        self._known[low] = self._known[quote(low).lower()] = self._stand_in(kind, words)
        if kind == "name" and re.fullmatch(r"[\w-]+(\.[\w-]+)+", words):
            host, _, domain = words.partition(".")
            self.learn("name", host)
            if "." in domain:
                self.learn("name", domain)

    def learn_login(self, login: Mapping[str, str]) -> None:
        for key, value in login.items():
            if key == "username":
                self.learn("name", value)
            elif not key.endswith("_protocol") and len(value) >= 3:
                self._secrets.add(value)

    def learn_device(self, objects: Iterable[Observed]) -> None:
        """All that the reading understood."""
        objects = list(objects)
        for one in objects:
            for key in ("manufacturer", "model", "os", "firmware"):
                self.keep(one.fields.get(key, ""))
            for part in one.parts:
                # That of the disk of a virtual machine is the file it is in.
                file = "\\" in part.model or part.model.startswith("/")
                if not file and part.kind in COMPONENT_KINDS:
                    self.keep(part.model)
            for table in one.tables:
                if table.title == "Packages":
                    self._kept |= {row[0].lower() for row in table.rows}
        for one in objects:
            self.learn("name", one.name)
            self.learn("name", one.fields.get("name"))
            self.learn("name", one.fields.get("location"))
            self.learn("serial", one.fields.get("serial_number"))
            for part in one.parts:
                self.learn("serial", part.serial_number)
            for line in one.neighbours:
                self.learn("name", line.name)
            for table in one.tables:
                for place, column in enumerate(table.columns):
                    if column in _TELLING or column == "Name" and table.title in _NAMED_TABLES:
                        kind = "serial" if column == "Serial number" else "name"
                        for row in table.rows:
                            self.learn(kind, row[place])

    def _learn_from(self, value: object, key: str = "") -> None:
        if isinstance(value, Mapping):
            for name, one in value.items():
                self._learn_from(one, str(name))
        elif isinstance(value, list | tuple):
            for one in value:
                self._learn_from(one, key)
        elif isinstance(value, str):
            if "\n" in value:
                self._learn_from_text(value)
            elif (kind := _kind(key)) and kind != "secret":
                self.learn(kind, value)

    def _learn_from_text(self, words: str) -> None:
        for key, value in _in_text(words):
            value = _QUOTED.sub(r"\2", value)
            if (kind := _kind(key)) and kind != "secret" and not _WWN.search(value):
                self.learn(kind, value.split()[0] if kind == "serial" else value)

    # -- taking out --

    def _address(self, found: re.Match[str]) -> str:
        raw = found[0]
        try:
            one = ipaddress.ip_address(raw)
        except ValueError:
            return raw
        if one.version == 6:
            if one.is_unspecified or one.is_loopback or one.is_multicast:
                return raw
            start = "fe80" if one.is_link_local else "2001:db8"
            return f"{start}::{self._number('ipv6', one.compressed):x}"
        mask = raw.startswith(("255.", "0."))
        if mask or one.is_loopback or one.is_multicast:
            return raw
        if _VERSION_BEFORE.search(found.string[max(found.start() - 24, 0) : found.start()]):
            return raw
        # A range for tests, which is nobody's network.
        return str(ipaddress.ip_address("198.18.0.0") + self._number("ipv4", raw))

    def _card(self, found: re.Match[str]) -> str:
        """The first half stays: it says who made the network card."""
        raw = found[0]
        digits = re.sub(r"[^0-9a-f]", "", raw.lower())
        if digits in ("0" * 12, "f" * 12) or int(digits[1], 16) & 1:
            return raw
        new = iter(digits[:6] + f"{self._number('mac', digits):06x}")
        return "".join(next(new) if one.isalnum() else one for one in raw)

    def _word(self, found: re.Match[str]) -> str:
        raw = found[0]
        whole = raw.rstrip(".-")
        if whole.lower() in self._known:
            return self._known[whole.lower()] + raw[len(whole) :]
        parts = re.split(r"([.])", raw)
        return "".join(self._known.get(part.lower(), part) for part in parts)

    def hide(self, words: str, *, version: bool = False) -> str:
        """``version``: it stands where a version does, which can look like an address."""
        for secret in sorted(self._secrets, key=len, reverse=True):
            words = words.replace(secret, _REMOVED)
        words = _PEM.sub(_REMOVED, words)
        words = _MAIL.sub("someone@example.com", words)
        words = _HEX_ROW.sub(_REMOVED, words)
        words = _HEX_REST.sub(rf"\1{_REMOVED}", words)
        words = _MAC.sub(self._card, words)
        words = _BARE_MAC.sub(self._card, words)
        words = _ONVIF.sub(rf"\1{_REMOVED}", words)
        words = _SECRET_INSIDE.sub(rf"\1{_REMOVED}", words)
        words = _SERIAL_INSIDE.sub(lambda found: found[1] + self._serial(found[2]), words)
        words = _CISCO_SERIAL.sub(lambda found: self._serial(found[0]), words)
        words = _UUID.sub(
            lambda found: f"00000000-0000-4000-8000-{self._number('uuid', found[0]):012x}", words
        )
        words = _WWN.sub(lambda found: f"WWN{self._number('wwn', found[0]):04}", words)
        words = _BLOB.sub(_REMOVED, words)
        words = _IPV6.sub(self._address, words)
        if not version:
            words = _IPV4.sub(self._address, words)
        words = _HOME.sub(lambda found: f"{found[1]}someone", words)
        words = _INSIDE.sub(lambda found: self._stand_in("name", found[0]), words)
        if self._phrases:
            words = self._phrases.sub(lambda found: self._known[found[0].lower()], words)
        return _WORD.sub(self._word, words)

    def _serial(self, value: str) -> str:
        if value.lower() in self._kept or re.fullmatch(r"SERIAL\d{4,}", value):
            return value
        return self._known.get(value.lower()) or self._stand_in("serial", value)

    def _value(self, kind: str, value: str) -> str:
        """What stands under a name that gives it away."""
        words = value.strip()
        if not words or words == _REMOVED:
            return value
        if kind == "secret":
            return _REMOVED
        if kind == "name" and (found := _WHOLE_MAC.fullmatch(words)):
            return self._card(found)
        if kind == "name" and _is_plain(words, self._kept):
            return self.hide(value)
        if any(one.fullmatch(words) for one in _BY_LOOK):
            return self.hide(value)
        if words.lower() in self._kept:
            return value
        return self._known.get(words.lower()) or self._stand_in(kind, words)

    def _clean(self, value: object, key: str = "") -> object:
        if isinstance(value, Mapping):
            return {
                key if _names_a_field(key) else self.hide(key): self._clean(one, key)
                for key, one in ((str(name), one) for name, one in value.items())
            }
        if isinstance(value, list | tuple):
            return [self._clean(one, key) for one in value]
        kind = _kind(key)
        if isinstance(value, bytes):
            value = _as_text(value)
        if isinstance(value, str):
            if "\n" in value and kind != "secret":
                return self._clean_text(value)
            if kind:
                return self._value(kind, value)
            return self.hide(value, version=bool(_key_words(key) & _VERSION))
        if kind in ("secret", "serial") and isinstance(value, int) and abs(value) > 1:
            return self._stand_in(kind, str(value))
        return value

    def _clean_text(self, words: str) -> str:
        def under(key: str, value: str) -> str:
            kind = _kind(key)
            if not kind:
                return value
            if found := _QUOTED.fullmatch(value):
                # What follows has names of its own: NAME="sda" TYPE="disk"
                return found[1] + under(key, found[2]) + found[3]
            if kind != "serial":
                return self._value(kind, value)
            if _WWN.search(value):
                return value  # hide() knows it by how it looks
            # More can follow on the line.
            first, space, rest = value.partition(" ")
            return self._value(kind, first) + space + rest

        words = _LINE.sub(lambda f: f[1] + f[2] + under(f[1], f[3]) + f[4], words)
        words = _PAIR.sub(lambda f: f[1] + f[2] + under(f[1], f[3]) + f[4], words)
        words = _TAG.sub(lambda f: f[1] + under(f[2], f[3]), words)
        words = _COMMAND.sub(lambda f: f[1] + under(f[1], f[2]) + f[3], words)
        return self.hide(words)

    # -- whole answers --

    def answers(self, exchanges: Iterable[Exchange]) -> list[tuple[str, str]]:
        """Each question with its answer, as text. First learns from all of them, because one
        answer can tell the name that another only uses."""
        read = [(asked, _opened(asked, answered)) for asked, answered in exchanges]
        for _, answered in read:
            if isinstance(answered, str):
                self._learn_from_text(answered)
            else:
                self._learn_from(answered)
        phrases = [one for one in self._known if not _WORD.fullmatch(one)]
        phrases.sort(key=len, reverse=True)
        if phrases:
            every = "|".join(map(re.escape, phrases[:2000]))
            self._phrases = re.compile(rf"(?<!\w)(?:{every})(?!\w)", re.IGNORECASE)
        found = []
        for asked, answered in read:
            if isinstance(answered, str):
                words = self._clean_text(answered[: 2 * _LONGEST_ANSWER])
            else:
                words = json.dumps(self._clean(answered), indent=1, ensure_ascii=False)
            if len(words) > _LONGEST_ANSWER:
                words = words[:_LONGEST_ANSWER] + "\n(the rest is left out)"
            found.append((self.hide(asked), words))
        return found


def _in_text(words: str) -> Iterable[tuple[str, str]]:
    for found in _LINE.finditer(words):
        yield found[1], found[3]
    for found in _PAIR.finditer(words):
        yield found[1], found[3]
    for found in _TAG.finditer(words):
        yield found[2], found[3]
    for found in _COMMAND.finditer(words):
        yield found[1], found[2]


def _opened(asked: str, answered: object) -> object:
    """JSON as what it holds, and SNMP with the names of what was asked. The rest as it is."""
    if isinstance(answered, str):
        if answered.lstrip()[:1] in ("{", "["):
            try:
                return json.loads(answered)
            except ValueError:
                pass
        return answered
    if isinstance(answered, Mapping) and asked == "get":
        return {
            f"{oid} {_SINGLE.get(oid, '')}".strip(): _snmp(_SINGLE.get(oid, ""), value)
            for oid, value in answered.items()
        }
    if isinstance(answered, Mapping) and asked.startswith("walk "):
        column = _COLUMNS.get(asked.removeprefix("walk "), "")
        if column in _ADDRESSES:
            return f"{column}: {len(answered)} rows, left out because they are addresses"
        rows = {number: _snmp(column, value) for number, value in answered.items()}
        # Under one name, so that the name says what the values are.
        return {column or "rows": rows}
    return answered


class _Under(dict[str, object]):
    """One value with the name that gives it away."""


def _snmp(column: str, value: object) -> object:
    value = _as_text(value, column) if isinstance(value, bytes) else value
    kind = _SNMP_KINDS.get(column)
    return _Under({kind: value}) if kind and isinstance(value, str) else value


def write(
    source_words: str,
    cleaner: Cleaner,
    exchanges: list[Exchange],
    about: Observed | None,
    error: str,
) -> str:
    """The whole file."""
    fields = about.fields if about else {}
    device = " ".join(filter(None, (fields.get("manufacturer"), fields.get("model"))))
    lines = [
        "A sample of what a device answers, made by InfraLedger.",
        "",
        "READ THIS THROUGH BEFORE YOU GIVE IT TO ANYONE. Names, addresses, serial numbers and",
        "logins were replaced by a program, which can miss some. Remove what is still yours.",
        "",
        f"InfraLedger: {__version__}",
        f"Read as: {source_words}",
        f"Device: {device or 'not recognised'}",
        f"System: {fields.get('os') or fields.get('firmware') or 'not recognised'}",
    ]
    cleaned = cleaner.answers(exchanges)
    if error:
        lines.append(f"What went wrong: {cleaner.hide(error)}")
    size = 0
    for number, (asked, words) in enumerate(cleaned, 1):
        size += len(words)
        if size > _LONGEST:
            lines += ["", f"The other {len(cleaned) - number + 1} answers are left out."]
            break
        lines += ["", f"===== {number}. {asked}", "", words.rstrip() or "(empty)"]
    return "\n".join(lines) + "\n"


def make(
    source_words: str,
    exchanges: list[Exchange],
    objects: list[Observed],
    about: Observed | None,
    logins: Iterable[Mapping[str, Any]],
    names: Iterable[str],
    error: str = "",
) -> str:
    """``names``: what the source and its address are called here."""
    cleaner = Cleaner()
    cleaner.learn_device(objects)
    for login in logins:
        cleaner.learn_login(login)
    for name in names:
        cleaner.learn("name", name)
    return write(source_words, cleaner, exchanges, about, error)


def take(
    client: device.Client,
    source_words: str,
    before: list[Observed],
    logins: Iterable[Mapping[str, Any]],
    names: Iterable[str],
) -> tuple[str, dict[str, WayRead]]:
    """Reads a device, and gives the sample and the ways whose login was refused. All of it is
    for app/reading.py: going through long answers keeps Python busy too. ``before``: what the
    device told earlier, which helps to know what to take out."""
    objects: list[Observed] = []
    with recorder.recording() as kept:
        try:
            listing = device.read(client)
            objects, error, ways = listing.objects, " ".join(listing.problems), listing.ways
        except CollectorError as exc:
            error, ways = str(exc), exc.ways or {}
    refused = {way: one for way, one in ways.items() if one.refused}
    if not kept:
        failed = CollectorError(error or "The device answered nothing.")
        failed.ways = refused
        raise failed
    for outcome in ways.values():
        objects += outcome.said or []
    objects += before
    about = next((one for one in objects if one.external_id == device.SELF), None)
    return make(source_words, kept, objects, about, logins, names, error), refused
