"""Active Directory: what the collector makes of a domain, and its decoders."""

from __future__ import annotations

import logging
import struct
import uuid

import pytest
from smbprotocol.connection import Connection

from app.collectors import ad, ad_dns, ad_policy
from app.collectors.base import CollectorError
from app.collectors.ldap import Entry, filetime, parent, split_dn
from app.logging_conf import configure_logging
from tests.fake_ad import (
    CONFIG,
    DN,
    DOMAIN_SID,
    address,
    allows,
    dns_name,
    dns_record,
    example,
    registry,
    sid,
    zone_property,
)


@pytest.fixture
def domain():
    return example()


def read(domain):
    listing = ad.read(domain)
    return listing, {(one.kind, one.name): one for one in listing.objects}


# ---- the whole domain ----


def test_everything_is_listed_once_and_nothing_that_is_no_account(domain):
    listing, found = read(domain)
    assert listing.complete and listing.problems == [] and listing.scopes == {"ad.example.test"}
    assert sorted(name for kind, name in found if kind == "ad_user") == ["Alice", "Bob"]
    assert sorted(name for kind, name in found if kind == "ad_ou") == [
        "Computers",
        "Servers",
        "Staff",
    ]
    assert {name for kind, name in found if kind == "ad_computer"} == {"DC1", "DESK07", "FILES01"}
    assert len({one.external_id for one in listing.objects}) == len(listing.objects)
    assert listing.status["controller"] == "dc1.ad.example.test"


def test_an_account_with_its_groups_options_and_place(domain):
    _, found = read(domain)
    alice, bob = found["ad_user", "Alice"], found["ad_user", "Bob"]
    assert alice.fields | {"name": "Alice"} == {
        "name": "Alice",
        "login": "alice",
        "account": "Enabled",
        "display_name": "Alice Jansen",
        "mail": "alice@example.test",
        "title": "Engineer",
        "department": "IT",
    }
    assert bob.fields["account"] == "Disabled"
    assert bob.fields["account_options"] == "Password never expires"
    groups = {found["ad_group", name].external_id for name in ("Engineers", "Domain Users")}
    assert {other for kind, other in alice.links if kind == "member_of"} == groups
    assert ("part_of", found["ad_ou", "Staff"].external_id) in alice.links
    assert dict(alice.facts)["Place"] == "ad.example.test/Staff"
    engineers = found["ad_group", "Engineers"]
    assert ("managed_by", alice.external_id) in engineers.links
    assert ("member_of", found["ad_group", "Remote"].external_id) in engineers.links
    assert dict(found["ad_group", "Remote"].facts)["Members from outside"] == "Authenticated Users"
    assert dict(found["ad_group", "Remote"].facts)["Security ID"].startswith("S-1-5-")
    assert engineers.fields["group_type"] == "Global, security"


def test_a_computer_carries_what_joins_it_to_its_machine(domain):
    _, found = read(domain)
    files, controller = found["ad_computer", "FILES01"], found["ad_computer", "DC1"]
    assert files.fields["os"] == "Windows Server 2022 Standard 10.0 (20348)"
    assert {("host", "files01"), ("ip", "192.0.2.20"), ("ip", "2001:db8::20")} < files.identifiers
    assert controller.fields["role"] == "Domain controller"
    assert ("part_of", found["ad_site", "Main"].external_id) in controller.links


def test_policies_and_where_they_apply(domain):
    listing, found = read(domain)
    desktop, sales = found["ad_gpo", "Desktop"], found["ad_gpo", "Sales"]
    staff = found["ad_ou", "Staff"]
    assert staff.fields["policies"] == "1. Desktop (enforced)\n2. Sales (link disabled)"
    assert ("policy_on", staff.external_id) in desktop.links
    assert desktop.fields["applies_to"] == "Authenticated Users"
    assert sales.fields["applies_to"] == "Domain Users"
    assert sales.fields["policy_status"] == "User settings disabled"
    (setting,) = desktop.parts
    assert (setting.model, setting.name, setting.details) == (
        "Computer, registry",
        "Soft\\Example\\Lock",
        "1",
    )


def test_the_domains_own_rules(domain):
    _, found = read(domain)
    one = found["ad_domain", "ad.example.test"]
    assert one.fields["short_name"] == "EXAMPLE" and one.fields["level"] == "Windows Server 2016"
    values = {part.name: part.details for part in one.parts}
    assert values["Minimum length"] == "7" and values["Longest use"] == "42 days"
    assert values["Shortest use"] == "1 day" and values["Lockout lasts"] == "30 minutes"
    assert values["PDC emulator"] == values["Schema master"] == "DC1"


def test_password_rules_for_some_and_the_ones_that_may_not_be_read(domain):
    folder = f"CN=Password Settings Container,CN=System,{DN}"
    names = {
        "msDS-MinimumPasswordLength": 16,
        "msDS-PasswordComplexityEnabled": "TRUE",
        "msDS-LockoutThreshold": 0,
        "msDS-PSOAppliesTo": f"CN=Engineers,OU=Staff,{DN}",
    }
    domain.add(f"CN=Strict,{folder}", "top msDS-PasswordSettings", **names)
    domain.add(f"CN=Secret,{folder}", "top msDS-PasswordSettings")
    listing, found = read(domain)
    one = found["ad_domain", "ad.example.test"]
    values = {part.name: part.details for part in one.parts}
    assert values["Strict: minimum length"] == "16" and values["Strict: for"] == "Engineers"
    assert listing.status["hidden_rules"] == 1 and listing.complete


def test_trusts(domain):
    domain.add(
        f"CN=other.test,CN=System,{DN}",
        "top trustedDomain",
        trustPartner="other.test",
        trustDirection=3,
        trustAttributes=8,
        trustType=2,
    )
    one = read(domain)[1]["ad_domain", "ad.example.test"]
    (trust,) = [part for part in one.parts if part.kind == "trust"]
    assert (trust.name, trust.model, trust.details) == ("other.test", "Forest", "Both ways")


def test_dns_made_by_hand_has_a_history_and_what_devices_register_does_not(domain):
    _, found = read(domain)
    zone = found["dns_zone", "ad.example.test"]
    assert zone.fields["updates"] == "Secure only" and zone.fields["zone_type"] == "Primary"
    assert [(part.name, part.model, part.details) for part in zone.parts] == [
        ("files01", "A", "192.0.2.20"),
        ("files01", "AAAA", "2001:db8::20"),
        ("www", "CNAME", "files01.ad.example.test."),
    ]
    (table,) = zone.tables
    assert table.rows == [("desk07", "A", "192.0.2.107", "2026-12-22")]


# ---- what may not be read ----


def test_what_is_there_but_may_not_be_read_is_not_missing(domain):
    known = {one.external_id for one in read(domain)[0].objects}
    (policy,) = [dn for dn, one in domain.entries.items() if one.get("displayname") == [b"Sales"]]
    guid = split_dn(policy)[0][1].strip("{}").lower()
    domain.entries[policy] = {}
    domain.set(f"DC=www,DC=ad.example.test,CN=MicrosoftDNS,DC=DomainDnsZones,{DN}", dnsRecord=None)
    # The last of its accounts goes, and the folder stays.
    domain.drop(f"CN=DESK07,CN=Computers,{DN}")
    folder = domain.guid(f"CN=Computers,{DN}")
    listing, found = read(domain)
    assert listing.complete
    assert {guid, folder} <= listing.also_present and {guid, folder} < known
    assert listing.status["hidden_policies"] == listing.status["hidden_records"] == 1
    assert f"A policy that may not be read ({guid})" in found["ad_ou", "Staff"].fields["policies"]


@pytest.mark.parametrize(
    ("base", "key"),
    [
        (f"CN=Policies,CN=System,{DN}", "Group policies"),
        (f"CN=MicrosoftDNS,DC=DomainDnsZones,{DN}", "DNS zones"),
        (f"CN=Sites,{CONFIG}", "Sites"),
    ],
)
def test_a_list_that_is_refused_retires_nothing(domain, base, key):
    domain.refused.add(base)
    listing, _ = read(domain)
    assert not listing.complete and any(key in problem for problem in listing.problems)


def test_settings_that_cannot_be_read_stay_as_they_were(domain):
    domain.shared = dict.fromkeys(domain.shared, "the file share (port 445) does not answer")
    listing, found = read(domain)
    assert listing.complete and "Desktop, Sales" in listing.problems[0]
    assert found["ad_gpo", "Desktop"].keep_parts == {"setting"}


def test_another_ldap_server_is_refused(domain):
    domain.set("", supportedCapabilities="1.2.3")
    with pytest.raises(CollectorError, match="not of an Active Directory"):
        ad.read(domain)


def test_the_connection_test_counts_and_names_what_is_refused(domain):
    domain.refused.add(f"CN=Policies,CN=System,{DN}")
    rows = {what: (number, problem) for what, number, problem in ad.check(domain)[0]}
    assert rows["Users"] == (2, "") and rows["Computers"] == (3, "")
    assert rows["Group policies"] == (None, "may not be read")


# ---- small pieces ----


def test_names_of_places():
    dn = r"CN=Smith\, Jo\C3\A9,OU=A\+B,DC=ad,DC=example"
    assert split_dn(dn)[:2] == [("CN", "Smith, Joé"), ("OU", "A+B")]
    assert parent(dn) == r"OU=A\+B,DC=ad,DC=example" and parent("DC=example") == ""


def test_times_and_ids():
    assert filetime(0) is None and filetime(0x7FFFFFFFFFFFFFFF) is None and filetime(2**62) is None
    assert filetime(134_000_000_000_000_000).year == 2025
    assert Entry("", {"objectsid": [sid("S-1-5-32-544")]}).sid() == "S-1-5-32-544"
    assert Entry("", {"objectsid": [b"\x01\x05"]}).sid() == ""


def test_who_a_policy_applies_to():
    allowed, denied = ad._may_apply(allows("S-1-5-11", denied=(f"{DOMAIN_SID}-513",)))
    assert (allowed, denied) == (["S-1-5-11"], [f"{DOMAIN_SID}-513"])
    for damaged in (b"", b"\1" * 20, allows("S-1-5-11")[:40]):
        assert ad._may_apply(damaged) == ([], [])


@pytest.mark.parametrize(
    ("kind", "data", "shown"),
    [
        (15, struct.pack(">H", 10) + dns_name("mail.example.test"), "10 mail.example.test."),
        (33, struct.pack(">3H", 5, 10, 389) + dns_name("dc1.example.test"), "5 10 389 dc1."),
        (16, b"\x05hello\x05there", '"hello" "there"'),
        (6, bytes(20) + dns_name("dc1.test") + dns_name("host.test"), "dc1.test. host.test."),
        (999, b"\1\2", "0102"),
    ],
)
def test_dns_records(kind, data, shown):
    assert ad_dns.parse_record(dns_record(kind, data)).value.startswith(shown)


@pytest.mark.parametrize("raw", [b"", b"\1", address("192.0.2.1")[:-2], dns_record(0, b"12345678")])
def test_damaged_and_deleted_dns_records_are_left_out(raw):
    assert ad_dns.parse_record(raw) is None


def test_a_zone_that_asks_other_servers():
    zone = ad_dns.parse_zone(
        [
            zone_property(1, struct.pack("<I", 4)),
            zone_property(0x81, struct.pack("<I", 1) + bytes([192, 0, 2, 53])),
            b"damaged",
        ]
    )
    assert (zone.type, zone.servers, zone.updates) == ("Conditional forwarder", ("192.0.2.53",), "")


# ---- group policies ----


def settings(files, extensions=None):
    found, damaged = ad_policy.settings(files, extensions or {}, {"S-1-5-32-544": "Admins"}.get)
    return {(one.area, one.name): one.value for one in found}, damaged


def test_security_settings():
    text = """[Unicode]
Unicode=yes
[System Access]
MinimumPasswordLength = 12
PasswordComplexity = 1
[Event Audit]
AuditLogonEvents = 3
[Privilege Rights]
SeBackupPrivilege = *S-1-5-32-544
[Registry Values]
MACHINE\\Software\\Example\\Level=4,2
[Group Membership]
*S-1-5-32-544__Members = *S-1-5-32-544
[Service General Setting]
"Spooler",4,""
[File Security]
"%SystemRoot%",0,"D:"
"""
    name = "machine/microsoft/windows nt/secedit/gpttmpl.inf"
    found, damaged = settings({name: text.encode("utf-16")})
    area = "Computer, security"
    assert damaged == [] and found == {
        (area, "Minimum password length"): "12",
        (area, "Password must meet complexity requirements"): "Enabled",
        (area, "Audit logon events"): "Success and failure",
        (area, "Back up files and directories"): "Admins",
        (area, "MACHINE\\Software\\Example\\Level"): "2",
        (area, "Members of Admins"): "Admins",
        (area, "Service Spooler"): "Disabled",
        (area, "Permissions on files"): ad_policy.NOT_DECODED,
    }


def test_registry_settings_and_the_ones_that_may_be_passwords():
    raw = registry(
        ("Soft\\A", "Banner", "Hello"),
        ("Soft\\A", "DefaultPassword", "hunter2"),
        ("Soft\\A", "PasswordLength", 14),
        ("Soft\\A", "**del.Old", " "),
    )
    found, _ = settings({"user/registry.pol": raw})
    area = "User, registry"
    assert found[area, "Soft\\A\\Banner"] == "Hello" and found[area, "Soft\\A\\Old"].startswith(
        "Rem"
    )
    assert found[area, "Soft\\A\\PasswordLength"] == "14"
    assert "hunter2" not in str(found) and "password" in found[area, "Soft\\A\\DefaultPassword"]


def test_text_of_digits_and_communities_of_snmp_are_not_shown():
    snmp = "Services\\SNMP\\Parameters"
    raw = registry(
        ("Soft\\A", "DefaultPassword", "48151623"),
        ("Policies\\SNMP\\Parameters\\ValidCommunities", "1", "Geheim"),
        (f"{snmp}\\ValidCommunities", "Geheim", 4),
        (f"{snmp}\\TrapConfiguration\\Geheim", "1", "192.0.2.9"),
        (f"{snmp}\\ValidCommunities", "Geheim2", 8),
        (f"{snmp}\\ValidCommunities", "**del.Geheim", " "),
        (f"{snmp}\\ValidCommunities", "**DeleteValues", "Geheim;Geheim2"),
        (f"{snmp}\\TrapConfiguration", "**DeleteKeys", "Geheim"),
        (f"{snmp}\\TrapConfiguration\\Geheim", "**delvals.", " "),
    )
    found, damaged = settings({"machine/registry.pol": raw})
    assert damaged == [] and "48151623" not in str(found) and "Geheim" not in str(found)
    area = "Computer, registry"
    assert found[area, "Policies\\SNMP\\Parameters\\ValidCommunities\\1"] == ad_policy.HIDDEN
    assert found[area, f"{snmp}\\TrapConfiguration\\(not shown)\\1"] == "192.0.2.9"
    # Each keeps a line of its own.
    hidden = f"{snmp}\\ValidCommunities\\(not shown)"
    assert (found[area, hidden], found[area, f"{hidden} (2)"]) == ("4", "8")
    assert len(found) == 9

    text = """[Registry Values]
MACHINE\\Soft\\DefaultPassword=1,"48151623"
MACHINE\\Soft\\Secret=3,48,15,16,23
MACHINE\\Soft\\PasswordExpiryWarning=4,14
"""
    name = "machine/microsoft/windows nt/secedit/gpttmpl.inf"
    found, _ = settings({name: text.encode("utf-16")})
    area = "Computer, security"
    assert found == {
        (area, "MACHINE\\Soft\\DefaultPassword"): ad_policy.HIDDEN,
        (area, "MACHINE\\Soft\\Secret"): ad_policy.HIDDEN,
        (area, "MACHINE\\Soft\\PasswordExpiryWarning"): "14",
    }

    text = f"""<RegistrySettings><Registry name="Geheim"><Properties action="U"
    hive="HKEY_LOCAL_MACHINE" key="{snmp}\\ValidCommunities" name="Geheim" type="REG_DWORD"
    value="00000004"/></Registry></RegistrySettings>"""
    found, _ = settings({"machine/preferences/registry/registry.xml": text.encode()})
    assert len(found) == 1 and "Geheim" not in str(found)


def test_scripts_do_not_show_their_parameters():
    text = "[Startup]\r\n0CmdLine=map.cmd\r\n0Parameters=/user:x hunter2\r\n1CmdLine=b.cmd\r\n"
    found, _ = settings({"machine/scripts/scripts.ini": text.encode("utf-16")})
    assert found == {
        ("Computer, scripts", "Startup script 1"): "map.cmd, with parameters",
        ("Computer, scripts", "Startup script 2"): "b.cmd",
    }


DRIVES = """<?xml version="1.0" encoding="utf-8"?>
<Drives clsid="{8FDDCC1A}"><Drive clsid="{935D1B74}" name="H:" status="H:" image="2"
 changed="2026-12-24 04:40:00" uid="{A}" bypassErrors="1"><Properties action="U"
 thisDrive="NOCHANGE" allDrives="NOCHANGE"
 userName="" path="\\\\files01\\home" label="Home" persistent="1"
 useLetter="1" letter="H"/></Drive>
<Drive name="H:" disabled="1" uid="{B}"><Properties action="R" path="\\\\files01\\sales" label=""
 persistent="0" useLetter="0" letter="H" userName="EXAMPLE\\map" cpassword="j1Uyj3Vx8TY9"/>
<Filters><FilterGroup bool="AND" not="0" name="EXAMPLE\\Sales" sid="S-1-5-21-1"/>
<FilterComputer bool="OR" not="1" type="NETBIOS" name="DESK07"/></Filters></Drive></Drives>"""


def test_drive_mappings_are_decoded_without_their_passwords():
    found, damaged = settings({"user/preferences/drives/drives.xml": DRIVES.encode("utf-8-sig")})
    area = "User, preferences"
    assert damaged == [] and found == {
        (area, "Drive H"): "Update; path: \\\\files01\\home; label: Home; reconnect: yes",
        (area, "Drive H (2)"): "Turned off; Replace; the first free letter from there; only for "
        "group EXAMPLE\\Sales or not computer DESK07 (type: NETBIOS); path: \\\\files01\\sales; "
        "reconnect: no; user name: EXAMPLE\\map; password: " + ad_policy.HIDDEN,
    }


def test_other_preferences():
    def one(kind, text):
        name = f"machine/preferences/{kind}/{kind}.xml"
        found, damaged = settings({name: text.encode()})
        assert damaged == []
        return {name: value for (_, name), value in found.items()}

    key = 'hive="HKEY_LOCAL_MACHINE" key="Soft\\A"'
    assert one(
        "registry",
        f"""<RegistrySettings><Collection name="Folder" disabled="1"><Registry name="Level">
        <Properties action="U" {key} name="Level" type="REG_DWORD" value="0000000A"/></Registry>
        </Collection><Registry name="AdminPassword"><Properties action="C" {key}
        name="AdminPassword" type="REG_SZ" value="1234"/></Registry><Registry name="Old">
        <Properties action="D" {key} name="Old" type="REG_SZ" value=""/></Registry>
        </RegistrySettings>""",
    ) == {
        "Registry HKEY_LOCAL_MACHINE\\Soft\\A\\Level": "Turned off; Update; value: 10",
        "Registry HKEY_LOCAL_MACHINE\\Soft\\A\\AdminPassword": f"Create; value: {ad_policy.HIDDEN}",
        "Registry HKEY_LOCAL_MACHINE\\Soft\\A\\Old": "Delete",
    }
    assert one(
        "groups",
        """<Groups><Group name="Administrators (built-in)"><Properties action="U"
        groupName="Administrators (built-in)" groupSid="S-1-5-32-544" deleteAllUsers="0"><Members>
        <Member name="EXAMPLE\\Helpdesk" action="ADD" sid="S-1"/><Member name="EXAMPLE\\Old"
        action="REMOVE" sid="S-2"/></Members></Properties></Group></Groups>""",
    ) == {
        "Local group Administrators (built-in)": "Update; adds EXAMPLE\\Helpdesk; "
        "removes EXAMPLE\\Old"
    }
    (value,) = one(
        "scheduledtasks",
        """<ScheduledTasks><TaskV2 name="Clean"><Properties action="C" name="Clean"
        runAs="SYSTEM"><Task version="1.2"><Settings><Enabled>true</Enabled></Settings>
        <Actions><Exec><Command>clean.exe</Command><Arguments>/p hunter2</Arguments></Exec>
        </Actions></Task></Properties></TaskV2></ScheduledTasks>""",
    ).values()
    assert "command: clean.exe; enabled: true; with parameters" in value
    assert "runs as: SYSTEM" in value and "hunter2" not in value
    found = one(
        "internetsettings",
        """<InternetSettings><IE10 name="Internet Explorer 10"><Properties><Reg id="Home"
        disabled="0" type="REG_SZ" hive="HKCU" key="Main" name="Start Page" value="https://a.test"/>
        <Reg id="Other" disabled="1" type="REG_SZ" value="x"/></Properties></IE10>
        </InternetSettings>""",
    )
    assert found["Internet Explorer 10: Home"] == "https://a.test" and len(found) == 2


def test_damaged_preferences_are_told():
    name = "user/preferences/drives/drives.xml"
    for text in ("<Drives><Drive>", '<!DOCTYPE a [<!ENTITY b "c">]><Drives/>', ""):
        assert settings({name: text.encode()}) == ({}, [name])


def test_what_is_not_decoded_is_named_and_damage_is_told():
    found, damaged = settings(
        {
            "user/applications/{1}.aas": None,
            "gpt.ini": None,
            "machine/registry.pol": registry(("Soft", "A", 1))[:-9],
        },
        {"Computer": "[{B587E2B1-4D59-4E7E-AED9-22B9DF11D053}{}]"},
    )
    assert found == {
        ("User, other", "Software installation"): ad_policy.NOT_DECODED,
        ("Computer, other", "Wired networks"): ad_policy.NOT_DECODED,
    }
    assert damaged == ["machine/registry.pol"]


def test_a_file_server_that_falls_silent_is_given_up_after_a_minute():
    """The library would wait 20 minutes, and the source would stay busy as long. It asks
    once more after this time, so the wait is twice as long."""
    connection = Connection(uuid.uuid4(), "192.0.2.1")
    assert connection._receive_timeout * 2 <= 60


def test_reading_the_files_of_policies_does_not_fill_the_log():
    configure_logging("INFO")
    assert not logging.getLogger("smbprotocol.open").isEnabledFor(logging.INFO)
    assert logging.getLogger("smbprotocol.connection").isEnabledFor(logging.WARNING)
