"""What is understood of the files that say how a Linux computer is protected."""

from __future__ import annotations

import pytest

from app.collectors import security


def rows(kind: str, text: str, file: str) -> list[tuple[str, str]]:
    """(name, value) of each part, from one file."""
    out = "".join(f"{file}:{line}\n" for line in text.splitlines() if line)
    found = security.read(out, True)
    assert not any(parts for other, parts in found.items() if other != kind)
    parts = found[kind]
    assert parts is not None and len({part.key for part in parts}) == len(parts)
    assert {part.details for part in parts} <= {file}
    return [(part.name, part.model) for part in parts]


def test_ssh():
    text = (
        "# PermitRootLogin yes\nPort 22\nPort=2222\n\tX11Forwarding  no\n"
        "Match User eva Address 192.0.2.0/24\n  PasswordAuthentication yes\n"
        "Match all\nPrintMotd no\n"
    )
    assert rows("ssh", text, "/etc/ssh/sshd_config") == [
        ("Port", "22"),
        ("Port", "2222"),
        ("X11Forwarding", "no"),
        ("PasswordAuthentication (User eva Address 192.0.2.0/24)", "yes"),
        ("PrintMotd", "no"),
    ]


def test_sudo():
    text = (
        "# marieke ALL=ALL\nDefaults:eva !authenticate\nCmnd_Alias DISKS = /sbin/fdisk, \\\n"
        "  /sbin/parted\n#1005 ALL=ALL\n%domain\\ admins ALL=(ALL) ALL\n"
        '"eva jansen", jan ALL = /bin/ls\n#includedir /etc/sudoers.d\n@include /etc/x\n'
    )
    assert rows("sudo", text, "/etc/sudoers") == [
        ("Defaults:eva", "!authenticate"),
        ("Cmnd_Alias DISKS", "/sbin/fdisk, /sbin/parted"),
        ("#1005", "ALL=ALL"),
        ("%domain\\ admins", "ALL=(ALL) ALL"),
        ('"eva jansen", jan', "ALL = /bin/ls"),
    ]


@pytest.mark.parametrize("name", ["eva.off", "eva~", "eva.rpmsave"])
def test_a_file_that_sudo_skips(name):
    assert rows("sudo", "eva ALL=ALL\n", f"/etc/sudoers.d/{name}") == []


def test_ufw():
    text = (
        "*filter\n:ufw-user-input - [0:0]\n"
        "### tuple ### allow tcp 22 0.0.0.0/0 any 0.0.0.0/0 OpenSSH - in\n"
        "-A ufw-user-input -p tcp --dport 22 -j ACCEPT\n"
        "### tuple ### deny any 25 0.0.0.0/0 any 0.0.0.0/0 out\n"
        "### tuple ### route:allow any any 198.51.100.7 53 192.0.2.7 in_eth0!out_eth1 comment=61\n"
        "### tuple ### allow tcp any 0.0.0.0/0 any 192.0.2.7 in_eth0 comment=61\n### broken\n"
    )
    assert rows("firewall", text, "/etc/ufw/user.rules") == [
        ("allow tcp port 22 (OpenSSH)", "ufw in"),
        ("deny port 25", "ufw out"),
        ("route:allow from 192.0.2.7 to 198.51.100.7 from port 53", "ufw in on eth0, out on eth1"),
        ("allow tcp from 192.0.2.7", "ufw in on eth0"),
    ]
    assert rows("firewall", "ENABLED=yes\n#X=1\n", "/etc/ufw/ufw.conf") == [
        ("ENABLED = yes", "ufw")
    ]
    assert rows("firewall", "net/ipv4/ip_forward=1\n", "/etc/ufw/sysctl.conf") == []


def test_iptables():
    text = "*filter\n:INPUT DROP [12:3456]\n-A INPUT -p tcp  -j ACCEPT\nCOMMIT\n*nat\n-A X -j Y\n"
    assert rows("firewall", text, "/etc/iptables/rules.v4") == [
        ("INPUT: DROP by default", "filter"),
        ("-A INPUT -p tcp -j ACCEPT", "filter"),
        ("-A X -j Y", "nat"),
    ]


def test_nftables():
    text = (
        '#!/usr/sbin/nft -f\nflush ruleset\ninclude "/etc/nftables/*.nft"\n'
        "table inet filter {\n  set good {\n    type ipv4_addr\n    elements = { 192.0.2.1,\n"
        "      192.0.2.2 }\n  }\n  chain input { # what comes in\n"
        "    type filter hook input priority filter; policy drop;\n"
        "    tcp dport { 22, 80 } accept\n  }\n}\n"
    )
    chain = ("table inet filter", "chain input")
    assert rows("firewall", text, "/etc/nftables.conf") == [
        ("flush ruleset", ""),
        ('include "/etc/nftables/*.nft"', ""),
        ("type ipv4_addr", "table inet filter, set good"),
        ("elements = { 192.0.2.1,", "table inet filter, set good"),
        ("192.0.2.2 }", "table inet filter, set good, elements = { 192.0.2.1,"),
        ("type filter hook input priority filter; policy drop", ", ".join(chain)),
        ("tcp dport { 22, 80 } accept", ", ".join(chain)),
    ]


def test_an_example_of_nftables_is_no_rule_unless_it_is_included():
    example = "/etc/nftables/nat.nft:masquerade\n"
    assert security.read(example, True)["firewall"] == []
    out = example + '/etc/sysconfig/nftables.conf:include "/etc/nftables/nat.nft"\n'
    (_, rule) = sorted(security.read(out, True)["firewall"], key=lambda part: part.name)
    assert (rule.name, rule.details) == ("masquerade", "/etc/nftables/nat.nft")


def test_firewalld():
    text = (
        '<?xml version="1.0" encoding="utf-8"?>\n<zone target="DROP">\n  <short>Public</short>\n'
        '  <service name="ssh"/>\n  <port port="8080" protocol="tcp"/>\n  <rule family="ipv4">\n'
        '    <source address="192.0.2.7"/>\n    <accept/>\n  </rule>\n</zone>\n'
    )
    assert rows("firewall", text, "/etc/firewalld/zones/public.xml") == [
        ("target DROP", "zone public"),
        ("service ssh", "zone public"),
        ("port 8080 tcp", "zone public"),
        ("rule ipv4 source 192.0.2.7 accept", "zone public"),
    ]
    assert rows("firewall", "<zone>\n", "/etc/firewalld/zones/a.xml") == [
        ("cannot be read: the file is damaged", "zone a")
    ]
    assert rows("firewall", text, "/etc/firewalld/zones/public.xml.old") == []
    # A link to it is in the folder beside the examples it can be made from.
    assert rows("firewall", "DefaultZone=home\n", "/etc/firewalld/firewalld.conf") == [
        ("DefaultZone = home", "firewalld")
    ]
    assert rows("firewall", "DefaultZone=x\n", "/etc/firewalld/firewalld-server.conf") == []


def test_without_the_rule_for_sudo():
    out = (
        "grep: /etc/sudoers: Permission denied\ngrep: /etc/firewalld: No such file or directory\n"
        "/etc/ssh/sshd_config:Port 22\n/etc/default/ufw:IPV6=yes\n"
        "grep: /etc/ufw/user.rules: Permission denied\n"
    )
    found = security.read(out, False)
    assert found["sudo"] is None and found["firewall"] is None
    assert [part.name for part in found["ssh"]] == ["Port"]
    # Nothing at all is no answer.
    assert security.read("", False) == dict.fromkeys(security.KINDS)
    assert security.read("", True) == {kind: [] for kind in security.KINDS}
