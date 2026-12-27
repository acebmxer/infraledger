"""The ways in which a device can be read.

Another way is a module and an entry here. The module has:

- ``connect(settings, login)``: a client for ``with``. Nothing is asked of the device yet.
- ``read(client)``: a Listing. The device itself has the external ID ``SELF``; anything
  else that belongs to it, such as its storage, has another.
- ``check(client)``: what the connection test lists.

A read is one connection and one sign-in. A module raises ``Refused`` when the login was
not accepted, so that it is not tried without end, which devices take for an attack.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field
from types import ModuleType

from app.collectors import (
    api,
    cli,
    docker,
    ipmi,
    ipp,
    netconf,
    onvif,
    redfish,
    restconf,
    snmp,
    ssh,
    synology,
    truenas,
    unraid,
    windows_docker,
    winrm,
)
from app.collectors.api_systems import SYSTEMS, System

SELF = "self"


@dataclass(frozen=True)
class Way:
    label: str
    module: ModuleType
    # The kinds of stored login it can sign in with.
    logins: tuple[str, ...]
    port: int
    # The page in docs/ that explains it.
    guide: str
    # When ways disagree, the lowest rank wins.
    rank: int
    hint: str
    # Which details of app/collectors/device.py it can tell, and what each takes besides
    # the login, if anything.
    tells: Mapping[str, str] = field(default_factory=dict)
    # What proves that it is the right device: a host_key or certificate an admin trusts, or
    # nothing.
    proof: str = ""
    # Only for devices with this system: how its name starts. It is suggested for no others.
    system: str = ""
    # Only for these types of device, where the type is known.
    types: tuple[str, ...] = ()
    # Only for these makers, as maker_key() writes them, where the maker is known.
    makers: tuple[str, ...] = ()
    # The systems an admin chooses from, where each is asked in its own way. The choice is in
    # the settings of the way, as "system".
    choices: Mapping[str, System] = field(default_factory=dict)
    # Only for what runs a system of its own choice, such as a server, and no closed box.
    computers: bool = False
    # Can be read without a login.
    open: bool = False
    # Signs in with Kerberos where that works. An admin can allow nothing else.
    kerberos: bool = False
    # Asked of the management board of a server, which mostly has an address of its own.
    board: bool = False
    # What an admin has to know before storing such a login, when it can do more than read.
    warning: str = ""

    def usual_port(self, choice: str = "") -> int:
        return self.choices[choice].port if choice in self.choices else self.port


_NETWORK = ("Switch", "Router", "Firewall", "Access point", "Other")
_MODELS = {
    "model": "",
    "serial": "",
    "os": "",
    "ports": "",
    "addresses": "",
    "neighbours": "",
}

_BOARD = ("Server", "NAS", "Computer", "Firewall", "Other")

_ROOT = "with the rights from step 3 of its guide"

WAYS = {
    "ssh": Way(
        "SSH",
        ssh,
        ("ssh_key", "password"),
        22,
        "ssh.md",
        200,
        "For computers, servers and NAS units. A user of its own, with an SSH key and no "
        "other rights.",
        {
            "model": "",
            "serial": _ROOT,
            "os": "",
            "processors": "",
            "memory": "",
            "modules": _ROOT,
            "disks": "",
            "health": _ROOT,
            "ports": "",
            "addresses": "",
            "packages": "",
            "accounts": "",
            "services": "",
            "mounts": "",
            "jobs": "",
            "network": "",
            "security": _ROOT,
        },
        proof="host_key",
    ),
    "winrm": Way(
        "WinRM",
        winrm,
        ("password",),
        5985,
        "windows.md",
        210,
        "For Windows computers and servers, with the virtual machines of Hyper-V. A user that may "
        "only read; administrator rights tell a little more. Use port 5986 for HTTPS.",
        {
            "model": "",
            "serial": "",
            "os": "",
            "processors": "",
            "memory": "",
            "modules": "",
            "disks": "",
            "health": "with administrator rights",
            "ports": "",
            "addresses": "",
            "packages": "with administrator rights",
            "accounts": "",
            "services": "with administrator rights",
            "jobs": "with administrator rights",
        },
        proof="certificate",
        system="Windows",
        kerberos=True,
    ),
    "truenas": Way(
        "TrueNAS API",
        truenas,
        ("token",),
        443,
        "truenas.md",
        250,
        "For a TrueNAS of version 25.04 or newer, over its own API. The key of a user that may "
        "only read.",
        {
            "model": "",
            "serial": "",
            "os": "",
            "processors": "",
            "memory": "",
            "disks": "",
            "ports": "",
            "addresses": "",
        },
        proof="certificate",
        system="TrueNAS",
    ),
    "synology": Way(
        "Synology API",
        synology,
        ("password",),
        5001,
        "synology.md",
        255,
        "For a Synology with DSM 6 or newer, over the API of its own pages. DSM shows most of it "
        "only to a user in the group administrators, without a second step to sign in.",
        {
            "model": "",
            "serial": "",
            "os": "",
            "processors": "",
            "memory": "",
            "disks": "",
            "health": "",
            "ports": "",
            "addresses": "",
            "temperatures": "",
            "packages": "",
        },
        proof="certificate",
        system="DSM",
        makers=("synology",),
    ),
    "unraid": Way(
        "Unraid API",
        unraid,
        ("token",),
        443,
        "unraid.md",
        258,
        "For an Unraid server, with its containers, over its own API and HTTPS. A key with the "
        "role Viewer.",
        {
            "model": "",
            "serial": "",
            "os": "",
            "processors": "",
            "memory": "",
            "ports": "",
            "addresses": "",
        },
        proof="certificate",
        system="Unraid",
    ),
    "redfish": Way(
        "Redfish",
        redfish,
        ("password",),
        443,
        "management-boards.md",
        260,
        "For the management board of a server, such as an iDRAC, iLO or XClarity Controller. It "
        "answers also while the server is off. A user that may only read.",
        {
            "model": "",
            "serial": "",
            "processors": "",
            "memory": "",
            "modules": "",
            "disks": "",
            "health": "",
            "power": "",
            "ports": "",
            "temperatures": "",
        },
        proof="certificate",
        types=_BOARD,
        board=True,
    ),
    "ipmi": Way(
        "IPMI",
        ipmi,
        ("password",),
        623,
        "management-boards.md",
        270,
        "For a management board without Redfish. It tells less, and its sign-in is weaker: use a "
        "password that is used nowhere else.",
        {"model": "", "serial": "", "power": "", "temperatures": ""},
        types=_BOARD,
        board=True,
    ),
    "snmp": Way(
        "SNMP",
        snmp,
        ("snmp_v3", "snmp_v2c"),
        161,
        "snmp.md",
        300,
        "For switches, access points, printers, power units and most other network devices. A "
        "user that may only read. SNMPv2c sends everything unencrypted.",
        {
            "model": "",
            "serial": "",
            "os": "",
            "processors": "",
            "memory": "",
            "ports": "",
            "addresses": "",
            "neighbours": "",
        },
    ),
    "ipp": Way(
        "IPP",
        ipp,
        (),
        631,
        "printers.md",
        310,
        "For printers: maker, model, state and what is left of the ink or toner. No login.",
        {"model": "", "serial": ""},
        types=("Printer", "Other"),
        open=True,
    ),
    "onvif": Way(
        "ONVIF",
        onvif,
        ("password",),
        80,
        "cameras.md",
        315,
        "For cameras and video recorders of any maker. Often a user of its own, made on the "
        "camera's page for ONVIF. Use port 443 for HTTPS.",
        {"model": "", "serial": "", "ports": "", "addresses": ""},
        proof="certificate",
        types=("Camera", "Other"),
    ),
    "api": Way(
        "Web API",
        api,
        ("password", "token"),
        443,
        "api.md",
        320,
        "For firewalls, switches and routers with a web API of their own. Choose the system it "
        "runs, and a user or key that may only read.",
        dict.fromkeys(sorted(set().union(*(one.tells for one in SYSTEMS.values()))), ""),
        proof="certificate",
        choices=SYSTEMS,
    ),
    "netconf": Way(
        "NETCONF",
        netconf,
        ("password", "ssh_key"),
        830,
        "netconf.md",
        330,
        "For switches and routers that have it turned on. A user that may only read.",
        _MODELS,
        proof="host_key",
        types=_NETWORK,
        makers=(
            "arista",
            "ciena",
            "cisco",
            "dell",
            "extreme",
            "h3c",
            "hp",
            "juniper",
            "nokia",
        ),
    ),
    "restconf": Way(
        "RESTCONF",
        restconf,
        ("password",),
        443,
        "netconf.md",
        340,
        "The same as NETCONF, over HTTPS. For switches and routers that have it turned on.",
        _MODELS,
        proof="certificate",
        types=_NETWORK,
        makers=("arista", "ciena", "cisco", "dell", "nokia"),
    ),
    "cli": Way(
        "SSH command line",
        cli,
        ("password", "ssh_key"),
        22,
        "cli.md",
        350,
        "For switches, routers and firewalls, with the commands of their own system. A user that "
        "may only look. For computers, servers and NAS units, use SSH instead.",
        {
            "model": "",
            "serial": "",
            "os": "",
            "ports": "",
            "addresses": "",
            "neighbours": "",
        },
        proof="host_key",
        types=_NETWORK,
        makers=cli.MAKERS,
    ),
    "docker": Way(
        "Docker API",
        docker,
        ("password",),
        2375,
        "docker.md",
        360,
        "For the containers of a computer with Docker or Podman, through a proxy that lets only "
        "questions through. Never open the API of Docker itself to the network.",
        proof="certificate",
        computers=True,
        open=True,
    ),
    "windows_docker": Way(
        "Docker over WinRM",
        windows_docker,
        ("password",),
        5985,
        "windows.md",
        365,
        "For the containers of Windows with Docker. It is the only way that starts a program "
        "there: docker, to list them. Use port 5986 for HTTPS.",
        proof="certificate",
        system="Windows",
        kerberos=True,
        warning="Windows lets only an administrator do this. InfraLedger only reads, but whoever "
        "steals this login can do anything on that computer.",
    ),
}
