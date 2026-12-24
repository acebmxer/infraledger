"""The files in which DHCP servers keep the addresses that they gave out."""

from __future__ import annotations

import datetime as dt

from app.collectors import leases

NOW = dt.datetime(2026, 3, 1, 12, tzinfo=dt.UTC)
LATER, BEFORE = str(int(NOW.timestamp()) + 600), str(int(NOW.timestamp()) - 600)


def read(name: str, text: str) -> list[tuple[str, str, str]]:
    return leases.read(f"== {name}\n{text}", NOW)


def test_dnsmasq():
    text = f"""{LATER} 3c:ec:ef:30:00:01 192.0.2.77 phone 01:3c:ec:ef:30:00:01
{BEFORE} 3c:ec:ef:30:00:02 192.0.2.78 gone *
0 3C:EC:EF:30:00:03 192.0.2.9 * *
duid 00:01:00:01
{LATER} 12345 2001:db8::7 phone 00:01
"""
    assert read("/var/lib/misc/dnsmasq.leases", text) == [
        ("192.0.2.9", "3c:ec:ef:30:00:03", ""),
        ("192.0.2.77", "3c:ec:ef:30:00:01", "phone"),
    ]


def _isc(address: str, state: str, ends: str, card: str = "3c:ec:ef:30:00:01") -> str:
    return f"""lease {address} {{
  starts 0 2026/03/01 11:00:00;
  ends {ends};
  binding state {state};
  next binding state free;
  hardware ethernet {card};
  client-hostname "phone";
}}
"""


def test_isc():
    text = (
        "# The format of this file is documented in the dhcpd.leases(5) manual page.\n"
        + _isc("192.0.2.77", "active", "0 2026/03/01 13:00:00")
        + _isc("192.0.2.78", "active", "0 2026/03/01 11:30:00")
        + _isc("192.0.2.79", "active", "never")
        + _isc("192.0.2.80", "active", "0 2026/03/01 13:00:00")
        # Given back after all.
        + _isc("192.0.2.80", "free", "0 2026/03/01 13:00:00")
        + _isc("192.0.2.81", "active", "0 2026/99/99 13:00:00")
    )
    found = [("192.0.2.77", "3c:ec:ef:30:00:01", "phone")]
    found.append(("192.0.2.79", "3c:ec:ef:30:00:01", "phone"))
    assert read("/var/lib/dhcp/dhcpd.leases", text) == found


def test_kea():
    head = (
        "address,hwaddr,client_id,valid_lifetime,expire,subnet_id,fqdn_fwd,fqdn_rev,hostname,state"
    )
    text = f"""{head},user_context,pool_id
192.0.2.77,3c:ec:ef:30:00:01,01:3c,4000,{LATER},1,0,0,phone.,0,,0
192.0.2.78,3c:ec:ef:30:00:02,01:3c,4000,{BEFORE},1,0,0,old,0,,0
192.0.2.79,3c:ec:ef:30:00:03,01:3c,4000,{LATER},1,0,0,back,0,,0
192.0.2.79,3c:ec:ef:30:00:03,01:3c,0,{LATER},1,0,0,back,0,,0
192.0.2.80,,01:3c,4000,{LATER},1,0,0,declined,1,,0
"""
    assert read("/var/lib/kea/kea-leases4.csv", text) == [
        ("192.0.2.77", "3c:ec:ef:30:00:01", "phone")
    ]


def test_several_files_and_none():
    both = (
        f"== /etc/pihole/dhcp.leases\n{LATER} 3c:ec:ef:30:00:01 192.0.2.77 phone *\n"
        "== /var/lib/dhcp/dhcpd.leases\n" + _isc("192.0.2.9", "active", "never")
    )
    assert [one[0] for one in leases.read(both, NOW)] == ["192.0.2.9", "192.0.2.77"]
    assert leases.read("", NOW) == []
    # Cut off in the middle, or of another kind.
    assert read("/var/lib/kea/kea-leases4.csv", "address\n192.0.2.9\n") == []
    assert read("/var/lib/dhcp/dhcpd.leases", "lease 192.0.2.9 {\n") == []
