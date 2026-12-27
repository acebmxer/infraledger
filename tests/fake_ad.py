"""A pretend Active Directory domain: entries in memory that answer the searches the
collector makes. What a real server does is tested against Samba (tests/test_samba.py)."""

from __future__ import annotations

import ipaddress
import struct
import uuid

import sansldap
from sansldap import SearchScope

from app.collectors.base import CollectorError
from app.collectors.ldap import Entry, Missing, Refused, parent, same

DN = "DC=ad,DC=example,DC=test"
CONFIG = f"CN=Configuration,{DN}"
DOMAIN_SID = "S-1-5-21-1-2-3"
APPLY = uuid.UUID("edacfd8f-ffb3-11d1-b41d-00a0c968f939")


def sid(text: str) -> bytes:
    _, _, authority, *parts = text.split("-")
    numbers = [int(part) for part in parts]
    head = bytes([1, len(numbers)]) + int(authority).to_bytes(6, "big")
    return head + struct.pack(f"<{len(numbers)}I", *numbers)


def allows(*who: str, denied: tuple[str, ...] = ()) -> bytes:
    """A security descriptor that lets these apply a policy."""
    entries = b""
    for kind, people in ((6, denied), (5, who)):
        for one in people:
            body = struct.pack("<II", 0x100, 1) + APPLY.bytes_le + sid(one)
            entries += struct.pack("<BBH", kind, 0, 4 + len(body)) + body
    count = len(who) + len(denied)
    acl = struct.pack("<BBHHH", 4, 0, 8 + len(entries), count, 0) + entries
    return struct.pack("<BBHIIII", 1, 0, 0x8004, 0, 0, 0, 20) + acl


def dns_name(name: str) -> bytes:
    labels = [part.encode() for part in name.rstrip(".").split(".")]
    data = b"".join(bytes([len(one)]) + one for one in labels) + b"\0"
    return bytes([len(data), len(labels)]) + data


def dns_record(kind: int, data: bytes, hours: int = 0) -> bytes:
    return struct.pack("<HHBBHIIII", len(data), kind, 5, 240, 0, 1, 0, 0, hours) + data


def address(value: str, hours: int = 0) -> bytes:
    one = ipaddress.ip_address(value)
    return dns_record(1 if one.version == 4 else 28, one.packed, hours)


def zone_property(kind: int, data: bytes) -> bytes:
    return struct.pack("<5I", len(data), 0, 0, 1, kind) + data


def _fits(entry: dict[str, list[bytes]], wanted: sansldap.LDAPFilter) -> bool:
    if isinstance(wanted, sansldap.FilterAnd):
        return all(_fits(entry, one) for one in wanted.filters)
    if isinstance(wanted, sansldap.FilterOr):
        return any(_fits(entry, one) for one in wanted.filters)
    if isinstance(wanted, sansldap.FilterPresent):
        # Every object has a class, also one that does not show it.
        return wanted.attribute.lower() == "objectclass" or wanted.attribute.lower() in entry
    assert isinstance(wanted, sansldap.FilterEquality), wanted
    given = [value.lower() for value in entry.get(wanted.attribute.lower(), ())]
    return wanted.value.lower() in given


class FakeDirectory:
    def __init__(self) -> None:
        self.entries: dict[str, dict[str, list[bytes]]] = {}
        # Per policy, its files. A text in place of them is why they cannot be read.
        self.shared: dict[str, dict[str, bytes | None] | str] = {}
        self.refused: set[str] = set()
        self.files = self
        self._numbers = iter(range(1100, 100_000))
        self._basics()

    # -- filling it --

    def add(self, dn: str, classes: str, **attributes: object) -> str:
        """An object. Numbers and texts become what LDAP sends; bytes stay."""
        name = dn.split(",")[0].partition("=")[2]
        given = {"objectClass": classes.split(), "name": name, "whenCreated": "20260301120000.0Z"}
        given["objectGUID"] = uuid.uuid5(uuid.NAMESPACE_DNS, dn).bytes_le
        self.entries[dn] = {}
        self.set(dn, **given | {k.replace("_", "-"): v for k, v in attributes.items()})
        return dn

    def set(self, dn: str, **attributes: object) -> None:
        for key, value in attributes.items():
            values = value if isinstance(value, list) else [value]
            self.entries[dn][key.replace("_", "-").lower()] = [
                one if isinstance(one, bytes) else str(one).encode() for one in values
            ]
            if value is None:
                del self.entries[dn][key.replace("_", "-").lower()]

    def guid(self, dn: str) -> str:
        return str(uuid.UUID(bytes_le=self.entries[dn]["objectguid"][0]))

    def person(self, name: str, place: str = f"OU=Staff,{DN}", **more: object) -> str:
        given = {
            "objectCategory": "person",
            "objectSid": sid(f"{DOMAIN_SID}-{next(self._numbers)}"),
            "sAMAccountName": name.lower(),
            "userAccountControl": 0x200,
            "primaryGroupID": 513,
        }
        return self.add(f"CN={name},{place}", "top person user", **given | more)

    def computer(self, name: str, place: str = f"CN=Computers,{DN}", **more: object) -> str:
        given = {
            "objectCategory": "computer",
            "objectSid": sid(f"{DOMAIN_SID}-{next(self._numbers)}"),
            "sAMAccountName": f"{name}$",
            "userAccountControl": 0x1000,
            "primaryGroupID": 515,
            "dNSHostName": f"{name.lower()}.ad.example.test",
        }
        return self.add(f"CN={name},{place}", "top person user computer", **given | more)

    def group(self, name: str, *members: str, number: int = 0, **more: object) -> str:
        given = {
            "objectSid": sid(f"{DOMAIN_SID}-{number or next(self._numbers)}"),
            "sAMAccountName": name,
            "groupType": -2147483646,
        }
        dn = self.add(f"CN={name},OU=Staff,{DN}", "top group", **given | more)
        self.join(dn, *members)
        return dn

    def join(self, group: str, *members: str) -> None:
        for member in members:
            self.entries[group].setdefault("member", []).append(member.encode())
            if member in self.entries:
                self.entries[member].setdefault("memberof", []).append(group.encode())

    def leave(self, group: str, member: str) -> None:
        self.entries[group]["member"].remove(member.encode())
        self.entries[member]["memberof"].remove(group.encode())

    def policy(self, name: str, files: dict[str, bytes | None], **more: object) -> str:
        guid = uuid.uuid5(uuid.NAMESPACE_URL, name)
        given = {
            "displayName": name,
            "flags": 0,
            "versionNumber": 65537,
            "nTSecurityDescriptor": allows("S-1-5-11"),
        }
        dn = f"CN={{{str(guid).upper()}}},CN=Policies,CN=System,{DN}"
        self.add(dn, "top container groupPolicyContainer", **given | more)
        self.shared[str(guid)] = files
        return dn

    def link(self, place: str, *policies: tuple[str, int]) -> None:
        """The last one wins, as in the attribute itself."""
        self.set(place, gPLink="".join(f"[LDAP://{dn.lower()};{how}]" for dn, how in policies))

    def zone(self, name: str, *settings: bytes) -> str:
        dn = f"DC={name},CN=MicrosoftDNS,DC=DomainDnsZones,{DN}"
        return self.add(dn, "top dnsZone", dNSProperty=list(settings) or None)

    def record(self, zone: str, name: str, *records: bytes, **more: object) -> str:
        return self.add(f"DC={name},{zone}", "top dnsNode", dnsRecord=list(records), **more)

    def drop(self, dn: str) -> None:
        del self.entries[dn]

    def _basics(self) -> None:
        self.add(
            "",
            "top",
            defaultNamingContext=DN,
            rootDomainNamingContext=DN,
            configurationNamingContext=CONFIG,
            schemaNamingContext=f"CN=Schema,{CONFIG}",
            dnsHostName="DC1.ad.example.test",
            domainFunctionality=7,
            forestFunctionality=7,
            supportedCapabilities=["1.2.840.113556.1.4.800"],
        )
        master = f"CN=NTDS Settings,CN=DC1,CN=Servers,CN=Main,CN=Sites,{CONFIG}"
        self.add(
            DN,
            "top domain domainDNS",
            objectSid=sid(DOMAIN_SID),
            minPwdLength=7,
            pwdHistoryLength=24,
            maxPwdAge=-42 * 864_000_000_000,
            minPwdAge=-864_000_000_000,
            pwdProperties=1,
            lockoutThreshold=5,
            lockoutDuration=-18_000_000_000,
            fSMORoleOwner=master,
        )
        for dn in (
            f"CN=RID Manager$,CN=System,{DN}",
            f"CN=Infrastructure,{DN}",
            f"CN=Partitions,{CONFIG}",
            f"CN=Schema,{CONFIG}",
        ):
            self.add(dn, "top", fSMORoleOwner=master)
        self.add(
            f"CN=EXAMPLE,CN=Partitions,{CONFIG}", "top crossRef", nCName=DN, nETBIOSName="EXAMPLE"
        )
        for name in ("System", "Computers", "Users", "Policies,CN=System", "Program Data"):
            self.add(f"CN={name},{DN}", "top container")
        for name in ("Staff", "Servers"):
            self.add(f"OU={name},{DN}", "top organizationalUnit")
        self.add(f"CN=Password Settings Container,CN=System,{DN}", "top")
        for zones in (f"DC=DomainDnsZones,{DN}", f"DC=ForestDnsZones,{DN}", f"CN=System,{DN}"):
            self.add(f"CN=MicrosoftDNS,{zones}", "top")
        site = self.add(f"CN=Main,CN=Sites,{CONFIG}", "top site")
        self.add(f"CN=Sites,{CONFIG}", "top")
        self.add(f"CN=192.0.2.0/24,CN=Subnets,CN=Sites,{CONFIG}", "top subnet", siteObject=site)
        controller = self.computer("DC1", f"OU=Servers,{DN}", primaryGroupID=516)
        self.add(
            f"CN=DC1,CN=Servers,CN=Main,CN=Sites,{CONFIG}", "top server", serverReference=controller
        )
        self.group("Domain Users", number=513)
        self.group("Domain Computers", number=515)
        self.group("Domain Controllers", number=516)

    # -- what the collector uses --

    def search(
        self, base, wanted, attributes, *, scope=SearchScope.SUBTREE, permissions=False
    ) -> list[Entry]:
        if base in self.refused:
            raise Refused("dc1 refused a search: insufficient access rights.")
        if base not in self.entries:
            raise Missing(f"dc1 has nothing at {base}.")
        look_for = sansldap.LDAPFilter.from_string(wanted)
        asked = {name.lower() for name in attributes}
        found = []
        for dn, values in self.entries.items():
            inside = {
                SearchScope.BASE: same(dn) == same(base),
                SearchScope.ONE_LEVEL: bool(dn) and same(parent(dn)) == same(base),
                SearchScope.SUBTREE: bool(dn) and f",{same(dn)}".endswith(f",{same(base)}"),
            }[scope]
            if inside and _fits(values, look_for):
                found.append(Entry(dn, {k: v for k, v in values.items() if k in asked}))
        return found

    def whole(self, entry: Entry, name: str) -> list[str]:
        return entry.all(name)

    def policy_files(self, guid: str) -> dict[str, bytes | None]:
        files = self.shared[guid]
        if isinstance(files, str):
            raise CollectorError(files)
        return files

    def sign_ins(self) -> list[tuple[str, str, str]]:
        return [("Sign-in to the directory", "Kerberos", "")]

    def __enter__(self) -> FakeDirectory:
        return self

    def __exit__(self, *_: object) -> None:
        pass


class FakeFiles:
    def __init__(self, directory: FakeDirectory) -> None:
        self.directory = directory

    def policy(self, domain: str, guid: str) -> dict[str, bytes | None]:
        return self.directory.policy_files(guid)


def example() -> FakeDirectory:
    """A small domain with something of everything."""
    one = FakeDirectory()
    one.files = FakeFiles(one)
    staff, servers = f"OU=Staff,{DN}", f"OU=Servers,{DN}"
    one.set(staff, description="People who work here")
    alice = one.person(
        "Alice",
        mail="alice@example.test",
        title="Engineer",
        department="IT",
        displayName="Alice Jansen",
        lastLogonTimestamp=134_100_000_000_000_000,
        pwdLastSet=134_000_000_000_000_000,
    )
    bob = one.person("Bob", userAccountControl=0x10202)
    one.person("TRUSTED$", f"CN=Users,{DN}", userAccountControl=0x820)
    engineers = one.group("Engineers", alice, bob, managedBy=alice, description="All engineers")
    one.group("Remote", engineers, f"CN=S-1-5-11,CN=ForeignSecurityPrincipals,{DN}")
    one.computer(
        "FILES01",
        servers,
        operatingSystem="Windows Server 2022 Standard",
        operatingSystemVersion="10.0 (20348)",
        managedBy=alice,
    )
    one.computer("DESK07")
    desktop = one.policy(
        "Desktop", {"machine/registry.pol": registry(("Soft\\Example", "Lock", 1))}
    )
    sales = one.policy("Sales", {}, flags=1, nTSecurityDescriptor=allows(f"{DOMAIN_SID}-513"))
    one.link(staff, (sales, 1), (desktop, 2))
    zone = one.zone(
        "ad.example.test",
        zone_property(1, struct.pack("<I", 1)),
        zone_property(2, b"\x02"),
        zone_property(0x40, struct.pack("<I", 0)),
    )
    server = dns_name("dc1.ad.example.test")
    one.record(zone, "@", dns_record(6, bytes(20) + server + dns_name("hostmaster.example.test")))
    one.record(zone, "files01", address("192.0.2.20"), address("2001:db8::20"))
    one.record(zone, "desk07", address("192.0.2.107", hours=3_734_000))
    one.record(zone, "www", dns_record(5, dns_name("files01.ad.example.test")))
    return one


def registry(*settings: tuple[str, str, int | str]) -> bytes:
    """A Registry.pol file."""
    data = b"PReg\x01\0\0\0"
    for key, name, value in settings:
        kind = 4 if isinstance(value, int) else 1
        raw = struct.pack("<I", value) if kind == 4 else f"{value}\0".encode("utf-16-le")
        head = f"[{key}\0;{name}\0;".encode("utf-16-le") + struct.pack("<I", kind)
        semi, end = ";".encode("utf-16-le"), "]".encode("utf-16-le")
        data += head + semi + struct.pack("<I", len(raw)) + semi + raw + end
    return data
