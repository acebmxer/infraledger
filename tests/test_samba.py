"""Against a real directory: the Samba domain in tests/samba.

Needs its address in INFRALEDGER_TEST_SAMBA; CONTRIBUTING.md says how to start it.
"""

from __future__ import annotations

import os

import pytest

from app.collectors import ad, ldap, tls
from app.collectors.base import CollectorError

HOST = os.environ.get("INFRALEDGER_TEST_SAMBA", "")
pytestmark = pytest.mark.skipif(not HOST, reason="INFRALEDGER_TEST_SAMBA is not set")

LOGIN = {"username": "infraledger@ad.example.test", "password": "Rd-Example-2026x"}


def settings(way: str) -> dict:
    return {"host": HOST, "port": ldap.PORTS[way], "secure": way}


def certificate() -> str:
    return tls.fetch(f"ldaps://{HOST}:636").pem


@pytest.fixture(scope="module", params=["signed", "ldaps"])
def found(request):
    given = settings(request.param)
    if request.param == "ldaps":
        given["certificate"] = certificate()
    with ad.connect(given, LOGIN) as client:
        listing = ad.read(client)
    assert listing.complete and listing.problems == []
    return {(one.kind, one.name): one for one in listing.objects}


def test_accounts_groups_and_places(found):
    alice, bob = found["ad_user", "Alice Jansen"], found["ad_user", "Bob Müller"]
    assert alice.fields["mail"] == "alice@example.test" and alice.fields["title"] == "Engineer"
    assert ("member_of", found["ad_group", "Domain Admins"].external_id) in alice.links
    assert dict(bob.facts)["Place"] == "ad.example.test/Staff/Sales, North"
    assert found["ad_user", "old"].fields["account"] == "Disabled"
    engineers = found["ad_group", "Engineers"]
    assert ("managed_by", alice.external_id) in engineers.links
    assert found["ad_group", "Newsletter"].fields["group_type"] == "Universal, distribution"
    assert dict(found["ad_group", "IIS_IUSRS"].facts)["Members from outside"] == "IUSR"
    assert found["ad_ou", "Sales, North"].fields["inheritance"] == "Blocked"
    # What tells an export which groups are of administrators.
    for name, number in (("Domain Admins", "-512"), ("Administrators", "S-1-5-32-544")):
        assert dict(found["ad_group", name].facts)["Security ID"].endswith(number)


def test_computers_with_their_addresses_and_site(found):
    files = found["ad_computer", "FILES01"]
    assert ("ip", "192.0.2.20") in files.identifiers and ("ip", "2001:db8::20") in files.identifiers
    assert files.fields["os"] == "Windows Server 2022 Standard 10.0 (20348)"
    assert found["ad_computer", "DC1"].fields["role"] == "Domain controller"
    assert found["ad_site", "Branch"].fields["subnets"] == "192.0.2.0/24"


def test_policies_from_the_encrypted_share(found):
    staff, desktop = found["ad_ou", "Staff"], found["ad_gpo", "Desktop settings"]
    assert "Desktop settings (enforced)" in staff.fields["policies"]
    assert "Sales only (link disabled)" in staff.fields["policies"]
    values = {(part.model, part.name): part.details for part in desktop.parts}
    windows = "Software\\Policies\\Microsoft\\Windows\\Personalization\\NoLockScreen"
    assert values["Computer, registry", windows] == "1"
    assert values["User, registry", "Software\\Policies\\Example\\Banner"] == "Welcome"
    assert values["Computer, security", "Minimum password length"] == "12"
    assert desktop.fields["applies_to"] == "Authenticated Users"


def test_dns(found):
    parts = found["dns_zone", "ad.example.test"].parts
    records = {(part.name, part.model): part.details for part in parts}
    assert records["intranet", "CNAME"] == "files01.ad.example.test."
    assert records["@", "MX"] == "10 mail.example.test."
    assert records["@", "TXT"] == '"v=spf1 -all"'
    assert records["_sip._tcp", "SRV"] == "5 10 5060 files01.ad.example.test."
    assert "reverse" in found["dns_zone", "2.0.192.in-addr.arpa"].fields["zone_type"]


def test_long_lists_come_in_pages(monkeypatch):
    with ad.connect(settings("signed"), LOGIN) as client:
        whole = client.search("DC=ad,DC=example,DC=test", "(objectClass=group)", ("name",))
        monkeypatch.setattr(ldap, "_PAGE", 7)
        paged = client.search("DC=ad,DC=example,DC=test", "(objectClass=group)", ("name",))
    assert len(whole) > 30 and sorted(one.dn for one in paged) == sorted(one.dn for one in whole)


@pytest.mark.parametrize("way", ["signed", "ldaps"])
def test_a_wrong_password_is_named(way):
    given = settings(way) | ({"certificate": certificate()} if way == "ldaps" else {})
    with pytest.raises(CollectorError, match="does not accept the login"):
        ad.connect(given, LOGIN | {"password": "wrong"})


def test_an_unknown_certificate_gets_no_password():
    with pytest.raises(tls.NotTrusted, match="not trusted"):
        ad.connect(settings("ldaps"), LOGIN)


def test_a_place_that_is_not_there():
    with (
        ad.connect(settings("signed"), LOGIN) as client,
        pytest.raises(ldap.Missing),
    ):
        client.search("OU=Nowhere,DC=ad,DC=example,DC=test", "(objectClass=*)", ("name",))
