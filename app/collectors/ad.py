"""Active Directory: one domain, read at one of its domain controllers.

An ordinary user of the domain may read all of this. The directory is read over LDAP
(app/collectors/ldap.py), and what is set in group policies from the files in SYSVOL
(app/collectors/ad_policy.py). Of people, only what tells accounts apart and says what
they can do is asked for: no phone numbers, addresses or pictures, and never a password
in any form.
"""

from __future__ import annotations

import datetime as dt
import ipaddress
import re
from collections import defaultdict
from collections.abc import Iterable, Mapping
from typing import Any

from sansldap import SearchScope

from app.collectors import ad_dns, ad_policy
from app.collectors.base import CollectorError, Listing, Observed, Part, Table
from app.collectors.ldap import (
    Connection,
    Entry,
    Missing,
    Refused,
    filetime,
    parent,
    same,
    sid_text,
    split_dn,
)

_ACTIVE_DIRECTORY = "1.2.840.113556.1.4.800"
_ROOT = (
    "defaultNamingContext",
    "configurationNamingContext",
    "schemaNamingContext",
    "rootDomainNamingContext",
    "dnsHostName",
    "domainFunctionality",
    "forestFunctionality",
    "supportedCapabilities",
)
_COMMON = ("objectGUID", "objectClass", "name", "whenCreated", "description")
_PRINCIPAL = (*_COMMON, "objectSid", "sAMAccountName", "memberOf", "primaryGroupID", "managedBy")
_ACCOUNT = (
    *_PRINCIPAL,
    "userAccountControl",
    "accountExpires",
    "lockoutTime",
    "pwdLastSet",
    "lastLogonTimestamp",
    "servicePrincipalName",
)
# What is read, how the connection test names it, the filter and the attributes.
_LISTS = {
    "users": (
        "Users",
        "(|(&(objectCategory=person)(objectClass=user))"
        "(objectClass=msDS-ManagedServiceAccount)(objectClass=msDS-GroupManagedServiceAccount))",
        (*_ACCOUNT, "userPrincipalName", "displayName", "mail", "title", "department"),
    ),
    "groups": ("Groups", "(objectClass=group)", (*_PRINCIPAL, "groupType", "mail", "member")),
    "computers": (
        "Computers",
        "(objectCategory=computer)",
        (*_ACCOUNT, "dNSHostName", "operatingSystem", "operatingSystemVersion"),
    ),
    "places": (
        "Organisational units",
        "(|(objectClass=organizationalUnit)(objectClass=container)(objectClass=builtinDomain))",
        (*_COMMON, "gPLink", "gPOptions", "managedBy"),
    ),
}
_LEVELS = {0: "2000", 1: "2003 interim", 2: "2003", 3: "2008", 4: "2008 R2", 5: "2012"}
_LEVELS |= {6: "2012 R2", 7: "2016", 10: "2025"}

# Bits of userAccountControl.
_DISABLED, _TRUST, _CONTROLLER = 0x2, 0x800, 0x2000
_OPTIONS = {
    0x20: "No password required",
    0x80: "Password stored with reversible encryption",
    0x10000: "Password never expires",
    0x40000: "Smart card required",
    0x80000: "Trusted for delegation to any service",
    0x100000: "Cannot be delegated",
    0x200000: "Only DES encryption",
    0x400000: "Signs in without Kerberos pre-authentication",
    0x1000000: "Trusted to sign in for others",
}
_KNOWN_SIDS = {
    "S-1-0-0": "Nobody",
    "S-1-1-0": "Everyone",
    "S-1-2-0": "Local",
    "S-1-3-0": "Creator Owner",
    "S-1-5-1": "Dialup",
    "S-1-5-2": "Network",
    "S-1-5-3": "Batch",
    "S-1-5-4": "Interactive",
    "S-1-5-6": "Service",
    "S-1-5-7": "Anonymous Logon",
    "S-1-5-9": "Enterprise Domain Controllers",
    "S-1-5-10": "Self",
    "S-1-5-11": "Authenticated Users",
    "S-1-5-13": "Terminal Server User",
    "S-1-5-14": "Remote Interactive Logon",
    "S-1-5-15": "This Organization",
    "S-1-5-17": "IUSR",
    "S-1-5-18": "System",
    "S-1-5-19": "Local Service",
    "S-1-5-20": "Network Service",
    "S-1-5-32-544": "Administrators",
    "S-1-5-32-545": "Users",
    "S-1-5-32-546": "Guests",
    "S-1-5-32-547": "Power Users",
    "S-1-5-32-548": "Account Operators",
    "S-1-5-32-549": "Server Operators",
    "S-1-5-32-550": "Print Operators",
    "S-1-5-32-551": "Backup Operators",
    "S-1-5-32-554": "Pre-Windows 2000 Compatible Access",
    "S-1-5-32-555": "Remote Desktop Users",
    "S-1-5-32-559": "Performance Log Users",
    "S-1-5-32-568": "IIS_IUSRS",
    "S-1-5-32-580": "Remote Management Users",
    "S-1-5-80-0": "All Services",
    "S-1-5-32-560": "Windows Authorization Access Group",
    "S-1-5-90-0": "Window Manager Group",
    "S-1-5-113": "Local account",
    "S-1-5-114": "Local account and member of Administrators group",
}
# What a policy needs to apply to someone: this right, on the policy.
_APPLY = "edacfd8f-ffb3-11d1-b41d-00a0c968f939"


class Client:
    def __init__(self, settings: Mapping[str, Any], login: Mapping[str, str]) -> None:
        self._line = Connection(
            settings["host"],
            settings["port"],
            settings["secure"],
            login["username"],
            login["password"],
            settings.get("certificate"),
            settings.get("only_kerberos", False),
        )
        self.search = self._line.search
        self.whole = self._line.whole
        self.files = ad_policy.Files(
            settings["host"],
            login["username"],
            login["password"],
            ticket=self._line.ticket,
            name=self._line.name,
            no_kerberos=self._line.no_kerberos,
            only_kerberos=settings.get("only_kerberos", False),
        )

    def __enter__(self) -> Client:
        return self

    def __exit__(self, *_: object) -> None:
        self.files.close()
        self._line.close()

    def sign_ins(self) -> list[tuple[str, str, str]]:
        """How it signed in where, as lines of the connection test."""
        found = [("Sign-in to the directory", self._line.signed_in, "")]
        if self.files.signed_in:
            found.append(("Sign-in to the files of policies", self.files.signed_in, ""))
        return found


def connect(settings: dict, login: dict[str, str]) -> Client:
    return Client(settings, login)


# ---- small things ----


def _domain_name(dn: str) -> str:
    return ".".join(name for kind, name in split_dn(dn) if kind == "DC").lower()


def _path(dn: str) -> str:
    """OU=Sales,OU=Staff,DC=example,DC=test as example.test/Staff/Sales."""
    places = [name.replace("/", "\\/") for kind, name in split_dn(dn) if kind != "DC"]
    return "/".join([_domain_name(dn), *reversed(places)])


def _moment(value: int | None) -> str:
    when = filetime(value)
    return when.strftime("%Y-%m-%d %H:%M UTC") if when else ""


def _level(value: int | None) -> str:
    return "" if value is None else f"Windows Server {_LEVELS.get(value, f'level {value}')}"


def _length(value: int | None, unit: int, word: str) -> str:
    """A time kept as a negative number of 100 nanoseconds."""
    if value is None:
        return ""
    if value <= -(2**63) or value == 0:
        return "Never" if value else "None"
    number = f"{-value / 10_000_000 / unit:g}"
    return f"{number} {word if number != '1' else word.removesuffix('s')}"


def _fsmo(dn: str) -> str:
    """The domain controller in CN=NTDS Settings,CN=DC1,CN=Servers,..."""
    names = split_dn(dn)
    return names[1][1] if len(names) > 1 else ""


def _links(raw: str) -> list[tuple[str, int]]:
    """gPLink as (ID of the policy, options), the one that goes first in front."""
    found = re.findall(r"\[LDAP://cn=\{([0-9a-f-]{36})\}[^;\[\]]*;(\d+)\]", raw, re.IGNORECASE)
    return [(guid.lower(), int(options)) for guid, options in reversed(found)]


def _may_apply(raw: bytes) -> tuple[list[str], list[str]]:
    """Of a security descriptor: whom the policy applies to, and whom it is denied, as
    security IDs. Layouts: MS-DTYP, sections 2.4.4 to 2.4.6."""
    allowed: list[str] = []
    denied: list[str] = []
    at = int.from_bytes(raw[16:20], "little")
    if len(raw) < 20 or not at or at + 8 > len(raw):
        return allowed, denied
    count = int.from_bytes(raw[at + 4 : at + 6], "little")
    at += 8
    for _ in range(count):
        kind, flags = raw[at : at + 1], raw[at + 1 : at + 2]
        size = int.from_bytes(raw[at + 2 : at + 4], "little")
        if size < 8 or at + size > len(raw):
            break
        mask = int.from_bytes(raw[at + 4 : at + 8], "little")
        body = raw[at + 8 : at + size]
        right = ""
        if kind in (b"\x05", b"\x06"):
            has = int.from_bytes(body[:4], "little")
            body = body[4:]
            if has & 1:
                raw_id, body = body[:16], body[16:]
                right = f"{raw_id[3::-1].hex()}-{raw_id[5:3:-1].hex()}-{raw_id[7:5:-1].hex()}"
                right += f"-{raw_id[8:10].hex()}-{raw_id[10:].hex()}"
            if has & 2:
                body = body[16:]
        # 0x100: rights with a name of their own. Without one, it is all of them.
        # Flag 0x08: only for what is inside, so not for the policy itself.
        if mask & 0x100 and right in ("", _APPLY) and not flags[0] & 0x08:
            if kind in (b"\x00", b"\x05"):
                allowed.append(sid_text(body))
            elif kind in (b"\x01", b"\x06"):
                denied.append(sid_text(body))
        at += size
    return list(dict.fromkeys(filter(None, allowed))), list(dict.fromkeys(filter(None, denied)))


# ---- reading ----


class _Domain:
    """Everything read from one domain, and what it means."""

    def __init__(self, client: Client) -> None:
        self.client = client
        self.problems: list[str] = []
        # What could not be read, by the names used in _LISTS and below.
        self.unread: set[str] = set()
        found = client.search("", "(objectClass=*)", _ROOT, scope=SearchScope.BASE)
        self.root = found[0] if found else Entry("", {})
        if _ACTIVE_DIRECTORY not in self.root.all("supportedCapabilities"):
            raise CollectorError("This is an LDAP server, but not of an Active Directory domain.")
        self.dn = self.root.text("defaultNamingContext")
        self.config = self.root.text("configurationNamingContext")
        self.forest = self.root.text("rootDomainNamingContext")
        self.name = _domain_name(self.dn)
        self.lists = {
            key: client.search(self.dn, wanted, attributes)
            for key, (_, wanted, attributes) in _LISTS.items()
        }
        # Accounts that stand for a trust with another domain are no users.
        self.lists["users"] = [
            one
            for one in self.lists["users"]
            if not (one.number("userAccountControl") or 0) & _TRUST
        ]
        self.head = self._one(
            self.dn,
            (*_COMMON, "objectSid", "gPLink", "gPOptions", "fSMORoleOwner", "minPwdLength")
            + ("pwdHistoryLength", "maxPwdAge", "minPwdAge", "pwdProperties", "lockoutThreshold")
            + ("lockoutDuration", "lockOutObservationWindow", "msDS-MachineAccountQuota"),
        )
        self.policies = self._some(
            "policies",
            "Group policies",
            f"CN=Policies,CN=System,{self.dn}",
            "(objectClass=*)",
            (*_COMMON, "displayName", "flags", "versionNumber", "gPCWQLFilter")
            + ("gPCMachineExtensionNames", "gPCUserExtensionNames", "nTSecurityDescriptor"),
            scope=SearchScope.ONE_LEVEL,
            permissions=True,
        )
        self._name_everything()

    def _one(self, dn: str, attributes: Iterable[str]) -> Entry:
        found = self.client.search(dn, "(objectClass=*)", attributes, scope=SearchScope.BASE)
        return found[0] if found else Entry(dn, {})

    def _some(
        self, key: str, what: str, base: str, wanted: str, attributes: Iterable[str], **more: Any
    ) -> list[Entry]:
        """A list that the rest can do without."""
        try:
            return self.client.search(base, wanted, attributes, **more)
        except Missing:
            return []
        except Refused as exc:
            self.unread.add(key)
            self.problems.append(f"{what}: {exc}")
            return []

    def _name_everything(self) -> None:
        self.ids = {
            same(entry.dn): entry.guid()
            for entries in (*self.lists.values(), [self.head])
            for entry in entries
        }
        sid = self.head.sid()
        self.names = dict(_KNOWN_SIDS)
        self.by_number: dict[int, str] = {}
        for key in ("users", "computers", "groups"):
            for entry in self.lists[key]:
                self.names[entry.sid()] = entry.text("sAMAccountName") or entry.text("name")
                if key == "groups" and entry.sid().startswith(f"{sid}-"):
                    self.by_number[int(entry.sid().rpartition("-")[2])] = entry.guid()
        self.policy_names = {
            self.policy_id(entry): entry.text("displayName")
            for entry in self.policies
            if entry.guid()
        }

    def name_of(self, sid: str) -> str:
        return self.names.get(sid, sid)

    @staticmethod
    def policy_id(entry: Entry) -> str:
        """The ID in the policy's own name, by which links refer to it. Two of them are the
        same in every domain, so it tells nothing apart outside this one."""
        return split_dn(entry.dn)[0][1].strip("{}").lower()

    # -- users, groups and computers --

    def _account(self, entry: Entry) -> tuple[dict[str, str], list[tuple[str, str]]]:
        bits = entry.number("userAccountControl") or 0
        fields = {
            "name": entry.text("name"),
            "login": entry.text("sAMAccountName"),
            "description": entry.text("description"),
            "account": "Disabled" if bits & _DISABLED else "Enabled",
            "account_options": ", ".join(w for bit, w in _OPTIONS.items() if bits & bit),
            "account_expires": _moment(entry.number("accountExpires")),
        }
        changed = entry.number("pwdLastSet")
        facts = [
            ("Place", _path(parent(entry.dn))),
            ("Password set", "Must be changed first" if changed == 0 else _moment(changed)),
            ("Last sign-in, about", _moment(entry.number("lastLogonTimestamp"))),
            ("Locked out since", _moment(entry.number("lockoutTime"))),
        ]
        return fields, facts

    def _belongs(self, entry: Entry) -> set[tuple[str, str]]:
        links = {("part_of", self.ids.get(same(parent(entry.dn)), ""))}
        links |= {("member_of", self.ids.get(same(dn), "")) for dn in entry.all("memberOf")}
        links.add(("member_of", self.by_number.get(entry.number("primaryGroupID") or 0, "")))
        links.add(("managed_by", self.ids.get(same(entry.text("managedBy")), "")))
        return {link for link in links if link[1] and link[1] != entry.guid()}

    def _observed(self, kind: str, entry: Entry, fields: dict[str, str], **more: Any) -> Observed:
        found = Observed(entry.guid(), kind, fields.get("name", ""), scope=self.name, **more)
        found.fields = {key: value for key, value in fields.items() if value}
        found.installed = entry.day()
        found.identifiers.add(("ad", entry.guid()))
        return found

    def users(self) -> list[Observed]:
        found = []
        for entry in self.lists["users"]:
            fields, facts = self._account(entry)
            fields |= {
                "display_name": entry.text("displayName"),
                "principal_name": entry.text("userPrincipalName"),
                "mail": entry.text("mail"),
                "title": entry.text("title"),
                "department": entry.text("department"),
            }
            if "msds" in "".join(entry.all("objectClass")).lower():
                facts.insert(0, ("Kind of account", "Managed service account"))
            services = sorted(entry.all("servicePrincipalName"), key=str.lower)
            facts.append(("Runs the services", ", ".join(services)))
            one = self._observed("ad_user", entry, fields, facts=facts)
            one.links = self._belongs(entry)
            found.append(one)
        return found

    def groups(self) -> list[Observed]:
        found = []
        for entry in self.lists["groups"]:
            bits = entry.number("groupType") or 0
            reach = "Universal" if bits & 8 else "Domain local" if bits & 4 else "Global"
            fields = {
                "name": entry.text("name"),
                "login": entry.text("sAMAccountName"),
                "group_type": f"{reach}, {'security' if bits & 0x80000000 else 'distribution'}",
                "mail": entry.text("mail"),
                "description": entry.text("description"),
            }
            # What is no account of this domain. By its own side, "Member of", it may not be
            # read, and of a person elsewhere only the number is told.
            outside, others = [], 0
            for dn in self.client.whole(entry, "member"):
                name = split_dn(dn)[0][1]
                if name.startswith("S-1-"):
                    outside.append(self.name_of(name))
                elif same(dn) not in self.ids:
                    others += 1
            facts = [
                ("Place", _path(parent(entry.dn))),
                # Tells which group is one of administrators, whatever it is called.
                ("Security ID", entry.sid()),
                ("Members from outside", ", ".join(sorted(outside, key=str.lower))),
                ("Contacts and other members", str(others or "")),
            ]
            one = self._observed("ad_group", entry, fields, facts=facts)
            one.links = self._belongs(entry)
            found.append(one)
        return found

    def computers(self, addresses: Mapping[str, list[str]]) -> list[Observed]:
        found = []
        for entry in self.lists["computers"]:
            fields, facts = self._account(entry)
            host = entry.text("dNSHostName").lower()
            system = (entry.text("operatingSystem"), entry.text("operatingSystemVersion"))
            number = entry.number("primaryGroupID")
            fields |= {
                "dns_name": host,
                "os": " ".join(filter(None, system)),
                "role": {516: "Domain controller", 521: "Read-only domain controller"}.get(
                    number or 0, ""
                ),
            }
            known = addresses.get(host, [])
            # Said here too: once it is one with a machine, only this is about the account.
            facts[:0] = [
                ("Account", fields["account"]),
                ("Role", fields["role"]),
                ("Name in DNS", host),
                ("Addresses in DNS", ", ".join(known)),
            ]
            one = self._observed("ad_computer", entry, fields, facts=facts)
            one.links = self._belongs(entry)
            if site := self.controllers.get(same(entry.dn)):
                one.links.add(("part_of", site))
            for name in (host.split(".")[0], entry.text("name").lower()):
                if name:
                    one.identifiers.add(("host", name))
            one.identifiers |= {("ip", address) for address in known}
            found.append(one)
        return found

    # -- places, and which policies are linked to them --

    def _linked(self, entry: Entry) -> tuple[str, set[tuple[str, str]]]:
        lines, links = [], set()
        for number, (guid, options) in enumerate(_links(entry.text("gPLink")), 1):
            name = self.policy_names.get(guid) or f"A policy that may not be read ({guid})"
            words = [w for bit, w in ((1, "link disabled"), (2, "enforced")) if options & bit]
            lines.append(f"{number}. {name}{f' ({", ".join(words)})' if words else ''}")
            if guid in self.policy_names:
                links.add((guid, entry.guid()))
        self.uses |= links
        return "\n".join(lines), links

    def places(self) -> list[Observed]:
        used = {
            same(parent(entry.dn)) for key in _LISTS if key != "places" for entry in self.lists[key]
        }
        found = []
        for entry in self.lists["places"]:
            unit = "organizationalUnit" in entry.all("objectClass")
            if not unit and same(entry.dn) not in used:
                # One of the many folders that only Windows itself uses, or an empty one.
                self.hidden.add(entry.guid())
                continue
            policies, _ = self._linked(entry)
            blocked = (entry.number("gPOptions") or 0) & 1
            fields = {
                "name": entry.text("name"),
                "place_type": "Organisational unit" if unit else "Built-in folder",
                "description": entry.text("description"),
                "policies": policies,
                "inheritance": "Blocked" if blocked else "",
            }
            one = self._observed("ad_ou", entry, fields, facts=[("Place", _path(parent(entry.dn)))])
            one.links = self._belongs(entry)
            found.append(one)
        return found

    def sites(self) -> list[Observed]:
        base = f"CN=Sites,{self.config}"
        # The computer account of each domain controller, and the site it is in.
        self.controllers: dict[str, str] = {}
        entries = self._some(
            "sites", "Sites", base, "(objectClass=site)", (*_COMMON, "gPLink", "gPOptions")
        )
        ids = {same(entry.dn): entry.guid() for entry in entries}
        subnets: dict[str, list[str]] = defaultdict(list)
        for entry in self._some(
            "sites", "Subnets", base, "(objectClass=subnet)", ("name", "siteObject")
        ):
            subnets[same(entry.text("siteObject"))].append(entry.text("name"))
        for entry in self._some(
            "sites", "Servers of sites", base, "(objectClass=server)", ("serverReference",)
        ):
            site = ids.get(same(parent(parent(entry.dn))))
            if site and entry.text("serverReference"):
                self.controllers[same(entry.text("serverReference"))] = site
        found = []
        for entry in entries:
            fields = {
                "name": entry.text("name"),
                "description": entry.text("description"),
                "subnets": ", ".join(sorted(subnets[same(entry.dn)])),
                "policies": self._linked(entry)[0],
            }
            found.append(self._observed("ad_site", entry, fields))
        return found

    # -- the domain itself --

    def domain(self) -> Observed:
        head = self.head
        names = self._some(
            "partitions",
            "Names of the domain",
            f"CN=Partitions,{self.config}",
            "(nETBIOSName=*)",
            ("nCName", "nETBIOSName"),
        )
        short = next((n for n in names if same(n.text("nCName")) == same(self.dn)), None)
        fields = {
            "name": self.name,
            "short_name": short.text("nETBIOSName") if short else "",
            "level": _level(self.root.number("domainFunctionality")),
            "forest": _domain_name(self.forest),
            "forest_level": _level(self.root.number("forestFunctionality")),
            "policies": self._linked(head)[0],
        }
        self.hidden_rules = 0
        parts = [*self._password_rules(head), *self._masters()]
        facts = [
            ("Security ID", head.sid()),
            ("Password rules for some that may not be read", str(self.hidden_rules or "")),
        ]
        one = self._observed("ad_domain", head, fields, facts=facts)
        one.parts = [
            Part(f"{area}|{name}", "setting", name, area, details=value)
            for area, name, value in parts
            if value
        ]
        one.parts += self._trusts()
        if self.unread & {"fine", "partitions", "trusts", "masters"}:
            one.keep_parts = {"setting", "trust"}
        return one

    def _password_rules(self, head: Entry) -> list[tuple[str, str, str]]:
        def rules(area: str, entry: Entry, name: Mapping[str, str]) -> list[tuple[str, str, str]]:
            tries = entry.number(name["tries"])
            found = [
                ("Minimum length", str(entry.number(name["length"]) or 0)),
                ("Passwords remembered", str(entry.number(name["history"]) or 0)),
                ("Longest use", _length(entry.number(name["oldest"]), 86400, "days")),
                ("Shortest use", _length(entry.number(name["youngest"]), 86400, "days")),
                ("Complexity", name["complex"]),
                ("Failed sign-ins before a lockout", str(tries) if tries else "No lockout"),
            ]
            if tries:
                lasts = _length(entry.number(name["lockout"]), 60, "minutes")
                lasts = "Until an administrator unlocks it" if lasts in ("Never", "None") else lasts
                found.append(("Lockout lasts", lasts))
            return [(area, label, value) for label, value in found]

        bits = head.number("pwdProperties") or 0
        found = rules(
            "Password rules",
            head,
            {
                "length": "minPwdLength",
                "history": "pwdHistoryLength",
                "oldest": "maxPwdAge",
                "youngest": "minPwdAge",
                "complex": "Required" if bits & 1 else "Not required",
                "tries": "lockoutThreshold",
                "lockout": "lockoutDuration",
            },
        )
        quota = head.number("msDS-MachineAccountQuota")
        if quota is not None:
            found.append(("Accounts", "Computers that any user may add", str(quota)))
        keys = {
            "length": "msDS-MinimumPasswordLength",
            "history": "msDS-PasswordHistoryLength",
            "oldest": "msDS-MaximumPasswordAge",
            "youngest": "msDS-MinimumPasswordAge",
            "tries": "msDS-LockoutThreshold",
            "lockout": "msDS-LockoutDuration",
        }
        for entry in self._some(
            "fine",
            "Password rules for some",
            f"CN=Password Settings Container,CN=System,{self.dn}",
            "(objectClass=*)",  # also what only shows its name
            (*_COMMON, *keys.values(), "msDS-PasswordComplexityEnabled", "msDS-PSOAppliesTo"),
            scope=SearchScope.ONE_LEVEL,
        ):
            if not entry.raw(keys["length"]):
                self.hidden_rules += 1
                continue
            needs = entry.text("msDS-PasswordComplexityEnabled") == "TRUE"
            name = f"Password rules {entry.text('name')}"
            whom = sorted(split_dn(dn)[0][1] for dn in entry.all("msDS-PSOAppliesTo"))
            found += [
                (area, f"{entry.text('name')}: {label.lower()}", value)
                for area, label, value in rules(
                    name, entry, keys | {"complex": "Required" if needs else "Not required"}
                )
            ]
            found.append((name, f"{entry.text('name')}: for", ", ".join(whom) or "Nobody"))
        return found

    def _masters(self) -> list[tuple[str, str, str]]:
        places = {
            "PDC emulator": self.dn,
            "RID master": f"CN=RID Manager$,CN=System,{self.dn}",
            "Infrastructure master": f"CN=Infrastructure,{self.dn}",
            "Domain naming master": f"CN=Partitions,{self.config}",
            "Schema master": self.root.text("schemaNamingContext"),
        }
        found = []
        for role, dn in places.items():
            try:
                owner = _fsmo(self._one(dn, ("fSMORoleOwner",)).text("fSMORoleOwner"))
            except Refused:
                self.unread.add("masters")
                continue
            found.append(("Domain controllers", role, owner))
        return found

    def _trusts(self) -> list[Part]:
        ways = {1: "They trust this domain", 2: "This domain trusts them", 3: "Both ways"}
        found = []
        for entry in self._some(
            "trusts",
            "Trusts",
            f"CN=System,{self.dn}",
            "(objectClass=trustedDomain)",
            (*_COMMON, "trustPartner", "trustDirection", "trustAttributes", "trustType"),
            scope=SearchScope.ONE_LEVEL,
        ):
            bits = entry.number("trustAttributes") or 0
            sort = "In the same forest" if bits & 0x20 else "Forest" if bits & 8 else "External"
            sort = "Kerberos realm" if entry.number("trustType") == 3 else sort
            way = ways.get(entry.number("trustDirection") or 0, "Turned off")
            found.append(Part(entry.guid(), "trust", entry.text("trustPartner"), sort, details=way))
        return found

    # -- group policies --

    def group_policies(self) -> list[Observed]:
        filters = {
            entry.text("msWMI-ID").lower(): entry.text("msWMI-Name")
            for entry in self._some(
                "wmi",
                "WMI filters",
                f"CN=SOM,CN=WMIPolicy,CN=System,{self.dn}",
                "(objectClass=msWMI-Som)",
                ("msWMI-ID", "msWMI-Name"),
            )
        }
        states = {1: "User settings disabled", 2: "Computer settings disabled", 3: "Disabled"}
        found, unreadable, damaged = [], [], []
        lost = ""
        self.settings_read = self.hidden_policies = 0
        for entry in self.policies:
            guid = self.policy_id(entry)
            if guid not in self.policy_names:
                self.hidden.add(guid)
                self.hidden_policies += 1
                continue
            name = entry.text("displayName") or guid
            allowed, denied = _may_apply(entry.raw("nTSecurityDescriptor"))
            whom = sorted(map(self.name_of, allowed), key=str.lower)
            whom += [f"not {who}" for who in sorted(map(self.name_of, denied), key=str.lower)]
            version = entry.number("versionNumber") or 0
            wmi = re.search(r";(\{[0-9a-f-]+\});", entry.text("gPCWQLFilter"), re.IGNORECASE)
            fields = {
                "name": name,
                "policy_status": states.get((entry.number("flags") or 0) & 3, "Enabled"),
                "applies_to": ", ".join(whom) or "Nobody",
                "wmi_filter": filters.get(wmi[1].lower(), wmi[1]) if wmi else "",
            }
            facts = [
                ("Policy ID", f"{{{guid.upper()}}}"),
                ("Version", f"computer {version & 0xFFFF}, user {version >> 16}"),
            ]
            one = self._observed("ad_gpo", entry, fields, facts=facts)
            one.external_id = guid
            one.links = {("policy_on", place) for policy, place in self.uses if policy == guid}
            if not entry.raw("nTSecurityDescriptor"):
                one.fields.pop("applies_to")
                one.keep_fields.add("applies_to")
            try:
                if lost:
                    raise CollectorError(lost)
                files = self.client.files.policy(self.name, guid)
                extensions = {
                    "Computer": entry.text("gPCMachineExtensionNames"),
                    "User": entry.text("gPCUserExtensionNames"),
                }
                parts, broken = ad_policy.settings(files, extensions, self.name_of)
                one.fields["description"] = ad_policy.comment(files)
                one.parts = [
                    Part(f"{s.area}|{s.name}", "setting", s.name, s.area, details=s.value)
                    for s in parts
                ]
                self.settings_read += 1
                if broken:
                    damaged.append(name)
                    one.keep_parts = {"setting"}
            except CollectorError as exc:
                one.keep_parts, one.keep_fields = {"setting"}, one.keep_fields | {"description"}
                unreadable.append(name)
                self.why = str(exc)
                if "file share" in self.why:
                    lost = self.why  # not again for each of them
            found.append(one)
        if unreadable:
            self.unread.add("settings")
            self.problems.append(f"Settings of {_some_names(unreadable)}: {self.why}")
        if damaged:
            self.problems.append(f"Not everything in {_some_names(damaged)} could be understood.")
        return found

    # -- DNS --

    def zones(self) -> tuple[list[Observed], dict[str, list[str]]]:
        """The zones, and the addresses of every name in them."""
        places = {
            f"CN=MicrosoftDNS,DC=DomainDnsZones,{self.dn}": "DNS servers in the domain",
            f"CN=MicrosoftDNS,DC=ForestDnsZones,{self.forest}": "DNS servers in the forest",
            f"CN=MicrosoftDNS,CN=System,{self.dn}": "Domain controllers in the domain",
        }
        found: list[Observed] = []
        addresses: dict[str, list[str]] = defaultdict(list)
        self.records = self.hidden_records = 0
        for base, kept_by in places.items():
            for entry in self._some(
                "dns", "DNS zones", base, "(objectClass=dnsZone)", (*_COMMON, "dNSProperty")
            ):
                name = entry.text("name")
                if not entry.guid() or name.startswith("..") or name == "RootDNSServers":
                    continue
                found.append(self._zone(entry, name, kept_by, addresses))
        return found, addresses

    def _zone(
        self, entry: Entry, name: str, kept_by: str, addresses: dict[str, list[str]]
    ) -> Observed:
        zone = ad_dns.parse_zone(entry.values.get("dnsproperty", []))
        reverse = name.lower().endswith((".in-addr.arpa", ".ip6.arpa"))
        fields = {
            "name": name,
            "zone_type": zone.type + (", reverse" if reverse else ""),
            "updates": zone.updates,
            "old_records": zone.ageing,
            "kept_by": kept_by,
            "forwards_to": ", ".join(zone.servers) if zone.type != "Primary" else "",
        }
        one = self._observed("dns_zone", entry, fields)
        one.links = {("part_of", self.head.guid())}
        # Everything, also what only shows its name.
        nodes = self._some(
            f"zone {name}",
            f"DNS records of {name}",
            entry.dn,
            "(objectClass=*)",
            ("name", "dnsRecord", "dNSTombstoned"),
            scope=SearchScope.ONE_LEVEL,
        )
        if f"zone {name}" in self.unread:
            one.keep_parts = {"record"}
        by_itself: list[tuple[str, ...]] = []
        hidden = 0
        for node in nodes:
            label = split_dn(node.dn)[0][1]
            if "dnsrecord" not in node.values:
                hidden += 1
                continue
            if node.text("dNSTombstoned").upper() == "TRUE":
                continue
            for raw in node.values["dnsrecord"]:
                record = ad_dns.parse_record(raw)
                if record is None or record.type in ad_dns.MADE_BY_SIGNING:
                    continue
                self.records += 1
                if record.type in ("A", "AAAA") and not reverse:
                    full = name if label == "@" else f"{label}.{name}"
                    if _tells(record.value):
                        addresses[full.lower()].append(record.value)
                if record.type == "SOA":
                    one.facts.append(("Primary server and contact", record.value))
                elif record.renewed:
                    day = record.renewed.isoformat()
                    by_itself.append((label, record.type, record.value, day))
                else:
                    key = f"{label.lower()}|{record.type}|{record.value}"
                    one.parts.append(Part(key, "record", label, record.type, details=record.value))
        one.facts.append(("Records that may not be read", str(hidden or "")))
        self.hidden_records += hidden
        if by_itself:
            titles = ("Name", "Type", "Value", "Last renewed")
            rows = sorted(by_itself, key=lambda row: tuple(cell.lower() for cell in row))
            one.tables.append(Table("Records that devices registered by themselves", titles, rows))
        return one

    # -- all of it --

    def observe(self) -> Listing:
        self.uses: set[tuple[str, str]] = set()
        # What is there and is not listed.
        self.hidden: set[str] = set()
        self.why = ""
        zones, addresses = self.zones()
        found = [
            *self.sites(),
            self.domain(),
            *self.places(),
            *self.group_policies(),
            *self.groups(),
            *self.users(),
            *self.computers(addresses),
            *zones,
        ]
        listing = Listing(scopes={self.name})
        listing.objects = [one for one in found if one.external_id]
        listing.also_present = self.hidden
        nameless = len(found) - len(listing.objects)
        if nameless:
            self.problems.append(f"{nameless} objects do not show their ID to this account.")
        # Without one of these lists, what is on it must not seem to be gone.
        listing.complete = not nameless and not self.unread & {"policies", "sites", "dns"}
        listing.problems = self.problems
        listing.status = {
            "domain": self.name,
            "forest": _domain_name(self.forest),
            "controller": self.root.text("dnsHostName").lower(),
            "hidden_policies": self.hidden_policies,
            "hidden_records": self.hidden_records,
            "hidden_rules": self.hidden_rules,
        }
        return listing


def _some_names(names: list[str]) -> str:
    shown, more = ", ".join(names[:3]), len(names) - 3
    if more <= 0:
        return shown
    return f"{shown} and {more} other {'policy' if more == 1 else 'policies'}"


def _tells(address: str) -> bool:
    """Whether an address can say which machine this is."""
    one = ipaddress.ip_address(address)
    return not (one.is_loopback or one.is_link_local or one.is_unspecified or one.is_multicast)


def read(client: Client) -> Listing:
    return _Domain(client).observe()


# ---- what the button "Test connection" shows ----


def check(client: Client) -> tuple[list[tuple[str, int | str | None, str]], dt.datetime | None]:
    domain = _Domain(client)
    listing = domain.observe()
    counts: dict[str, int] = defaultdict(int)
    for one in listing.objects:
        counts[one.kind] += 1

    def row(what: str, number: int, *keys: str, problem: str = "") -> tuple[str, int | None, str]:
        refused = any(key in domain.unread for key in keys)
        return what, None if refused else number, "may not be read" if refused else problem

    some = f"{domain.hidden_policies} more may not be read" if domain.hidden_policies else ""
    names = f"{domain.hidden_records} more show only their name" if domain.hidden_records else ""
    files = domain.why if "settings" in domain.unread else ""
    return [
        row("Users", counts["ad_user"]),
        row("Groups", counts["ad_group"]),
        row("Computers", counts["ad_computer"]),
        row("Organisational units and folders", counts["ad_ou"]),
        row("Sites", counts["ad_site"], "sites"),
        row("Group policies", counts["ad_gpo"], "policies", problem=some),
        ("Policies whose settings can be read", domain.settings_read, files),
        row("DNS zones", counts["dns_zone"], "dns"),
        row("DNS records", domain.records, "dns", problem=names),
        *client.sign_ins(),
    ], None
