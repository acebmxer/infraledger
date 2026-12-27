# InfraLedger

[![CI](https://github.com/acebmxer/infraledger/actions/workflows/ci.yml/badge.svg)](https://github.com/acebmxer/infraledger/actions/workflows/ci.yml)
[![License: AGPL-3.0](https://img.shields.io/badge/license-AGPL--3.0-blue.svg)](LICENSE)
[![Release](https://img.shields.io/github/v/release/acebmxer/infraledger)](https://github.com/acebmxer/infraledger/releases)
[![Last commit](https://img.shields.io/github/last-commit/acebmxer/infraledger)](https://github.com/acebmxer/infraledger/commits)
[![Issues](https://img.shields.io/github/issues/acebmxer/infraledger)](https://github.com/acebmxer/infraledger/issues)
[![Stars](https://img.shields.io/github/stars/acebmxer/infraledger)](https://github.com/acebmxer/infraledger/stargazers)
[![Forks](https://img.shields.io/github/forks/acebmxer/infraledger)](https://github.com/acebmxer/infraledger/forks)
[![Python](https://img.shields.io/badge/python-3.12%2B-3776AB?logo=python&logoColor=white)](pyproject.toml)
[![Docker](https://img.shields.io/badge/docker-compose-2496ED?logo=docker&logoColor=white)](docker-compose.yml.example)
[![Platform: Linux](https://img.shields.io/badge/platform-linux-333333?logo=linux&logoColor=white)](#try-it)
[![Tests](https://img.shields.io/badge/tests-2245%20unit-informational)](https://github.com/acebmxer/infraledger/actions/workflows/ci.yml)
[![Ruff](https://img.shields.io/badge/ruff-clean-brightgreen)](https://github.com/acebmxer/infraledger/actions/workflows/ci.yml)
[![Trivy](https://img.shields.io/badge/trivy-scanned-brightgreen)](https://github.com/acebmxer/infraledger/actions/workflows/ci.yml)

**Website:** [infraledger.pozzatech.com](https://infraledger.pozzatech.com/)

A self-hosted app that documents IT infrastructure by itself and records what
changes in it, for home labs and small or medium businesses.

It reads Xen Orchestra, Proxmox VE, VMware, Hyper-V, Kubernetes, the containers of Docker, Podman and
Incus, Active Directory, Linux, FreeBSD and Windows machines, the management boards of servers, SNMP
devices, network equipment, printers, UPS units, cameras, UniFi, TrueNAS, Synology and Unraid. Some of
these have not been tried on a real device yet: the [guide](docs) of each says what it was tested with.

![The overview in the dark theme: how many devices, virtual machines, containers, networks and Active Directory objects are recorded, above the latest changes](docs/images/overview-dark.png)

## What works now

- Read hosts, virtual machines, storage, networks, templates and backup jobs from Xen
  Orchestra, and follow changes as they happen. See
  [how to set it up](docs/xen-orchestra.md).
- Read the hosts, virtual machines, storage and networks of [Proxmox VE](docs/proxmox.md) and
  [VMware](docs/vmware.md), and the virtual machines of [Hyper-V](docs/windows.md).
- Record when a virtual machine or host was
  [switched on or off](docs/xen-orchestra.md#in-the-history), when a snapshot was made or removed
  by hand, and when a template or backup job was added, changed or deleted.
- Read the nodes of a [Kubernetes](docs/kubernetes.md) cluster and what runs on it.
- List all [containers](docs/containers.md) in one place, by computer and Compose project, and record
  when one is added, removed, updated to another image or opens other ports. They are read over
  [SSH](docs/ssh.md#containers), the [API of Docker](docs/docker.md), from TrueNAS and Kubernetes, or
  from [Portainer, Komodo, Dockhand or Arcane](docs/container-managers.md).
- Read the hardware and system of servers, NAS units, switches, printers, access
  points and other [devices](docs/devices.md) over [SSH](docs/ssh.md),
  [SNMP](docs/snmp.md) and the APIs of [TrueNAS](docs/truenas.md),
  [Synology](docs/synology.md) and [Unraid](docs/unraid.md), and switches, routers and
  firewalls also with [the commands of their own system](docs/cli.md), their
  [web API](docs/api.md), or [NETCONF and RESTCONF](docs/netconf.md). One device can be read
  in several ways, and what they tell is combined.
- Read [Windows](docs/windows.md) computers and servers over WinRM, without installing anything
  on them. With Kerberos where that works, as for Active Directory.
- Read [printers](docs/printers.md) with what is left of their ink or toner,
  [UPS units](docs/ups.md) with their battery, and [cameras](docs/cameras.md) of any maker that
  follows ONVIF.
- Read servers from their [management board](docs/management-boards.md), such as an iDRAC or
  iLO, over Redfish or IPMI, also while they are off.
- Read all devices, networks, Wi-Fi networks and clients of a [UniFi](docs/unifi.md)
  console with one API key.
- List the VLANs and subnets of every device that has them, such as switches, gateways
  and NAS units, apart for each device.
- List the storage of hypervisors, and the ZFS pools and volumes of NAS units and servers,
  each with the device that it is on.
- List the [local accounts](docs/ssh.md#local-accounts) of Linux, FreeBSD and
  [Windows](docs/windows.md#accounts-services-and-scheduled-tasks) computers, and record when one
  is added, removed or gets other rights.
- Record changes to the
  [services, startup disks, scheduled jobs and network settings](docs/ssh.md#services-startup-disks-jobs-and-network-settings)
  of those computers, to see what was changed before a problem. Of Windows, the services and
  scheduled tasks.
- Record changes to the [SSH, firewall and sudo settings](docs/ssh.md#security-settings) of
  Linux computers.
- Record which [software](docs/ssh.md#software-and-restarts) was installed, updated or removed on
  a computer, when it was restarted, and when it got another kernel.
- Look up what changed on one computer, of one kind, or between two times.
- Read the users, groups, computers, organisational units, group policies and DNS
  of an [Active Directory](docs/active-directory.md) domain.
- Find devices that are not recorded yet, by searching address ranges or only from what
  the other sources know, and suggest every way each can be read. SNMP logins and SSH keys that
  you choose can be tried on them, to add what accepts one with one click. See
  [network discovery](docs/discovery.md).
- Tell admins when a [new version](docs/updating.md) of InfraLedger is out, with its release
  notes and how to update.
- Save a [sample](docs/devices.md#send-a-sample) of what a device answers, with names, addresses
  and serial numbers replaced, to report what is missing or wrong.
- Keep one record for a device that several sources report, and ask when that is
  not certain. See [duplicates](docs/duplicates.md).
- [Remove a source](docs/devices.md#remove-a-source) that is not needed any more, and keep what it
  recorded. The same system can be added again later without duplicates.
- Record physical devices, virtual machines, networks, storage and racks by
  hand, with a device's parts and the links between things.
- Draw a [map of the network](docs/network-map.md) from the cables that switches
  report, with the clients of a UniFi console if you want them, and show what is in
  each [rack](docs/racks.md), from the front and the back.
- See who changed what and when, for one asset or for everything in a range of
  dates.
- Export everything to Excel, however much it is, or make a PDF report to print and keep, with what
  you need after a disaster or for an insurer. See [exports](docs/exports.md).
- Retire something with a removal date, and put it back later. Nothing recorded
  is deleted, except what is kept about people when an admin sets a time for it.
- See in the activity log who signed in, exported something or changed a user, login or source,
  and choose after how many days its lines are deleted.
- Three roles: viewer, editor and admin.
- Sign in with [multi-factor authentication](docs/mfa.md), which each person can turn on: codes
  from an app on a phone, security keys, and passkeys, also those in a password manager.
- Store the logins the syncs use, encrypted.

## Screenshots

Taken with a made-up company: none of the names, addresses and serial numbers are
real.

![A slide show of ten pages in the dark theme, in the order of the menu: the overview, the racks, the network map, a network discovery, the export, a server, a switch, the containers, the storage and a group policy](docs/images/slideshow.gif)

<details>
<summary>All screenshots</summary>

| | |
| --- | --- |
| ![A server's page in the light theme, with the source of every value beside it](docs/images/asset-light.png) | ![The parts of a server, with a disk that was replaced greyed out at the bottom](docs/images/parts-history-dark.png) |
| A server that two sources report, with where each value comes from | Its parts, with the replaced disk and the date it was removed |
| ![A group policy's page, listing its settings with their values](docs/images/group-policy-light.png) | ![A switch's page with the state, speed and description of its ports](docs/images/switch-dark.png) |
| A group policy with its settings and history | A switch read over SNMP, with its ports |
| ![A network discovery's page, with two devices that are ready to add, and a list of others with what each can be read by](docs/images/discovery-light.png) | ![The Duplicates page, comparing a virtual machine with a computer account](docs/images/duplicates-dark.png) |
| What network discovery found: devices that accept a stored login, and every way that fits the others | Two records that look like the same thing, for someone to decide |
| ![The Export page, with choices for what goes in, buttons for an Excel file and a PDF, and two files that are ready](docs/images/export-light.png) | ![Two pages of an exported PDF: its front page with the contents, and a server with its parts](docs/images/export-pdf-light.png) |
| Choosing what goes in an export, with the files of the last 24 hours | Two pages of the PDF report it makes |
| ![The network map, with two switches in the middle, the devices around them and the port at each end of a cable](docs/images/network-map-light.png) | ![The network map as a tree, from a switch at the top down to the devices and clients that are connected to it](docs/images/network-map-tree-dark.png) |
| The network map, with a dashed line where a connection is only suggested | The same map as a tree, with the clients shown. It can also follow the order of the racks |
| ![A rack with its front and its back beside each other, and the devices and panels in their units](docs/images/racks-dark.png) | ![The Updates page, with the new version, the commands to update and the release notes](docs/images/updates-dark.png) |
| What is on the front and the back of each rack | A new version is out, and how to update to it |
| ![The account page, with a passkey and an authenticator app that were added, and when each was last used](docs/images/mfa-light.png) | ![The page after the password, asking for a code from an authenticator app](docs/images/mfa-sign-in-dark.png) |
| The apps and keys of an account | Signing in with a code from an app, after the password |
| ![The page of a NAS that is read over SSH and SNMP, with the way each detail comes from](docs/images/device-ways-light.png) | ![The form of a device, with a place for a stored login for each way, such as SSH, Redfish and SNMP](docs/images/device-form-dark.png) |
| A NAS read in two ways, with where each detail comes from and what would give the rest | Choosing the ways in which a device is read |
| ![The page of a UniFi console, with its sites, connected clients and Wi-Fi networks](docs/images/unifi-light.png) | ![A TrueNAS that is read over its own API, with its storage pools and disks](docs/images/truenas-dark.png) |
| What a UniFi console reports, with clients ready to be recorded | A TrueNAS read with an API key |
| ![The Storage page, with a section for each source that reports storage](docs/images/storage-light.png) | ![The Networks page, with a section for each switch, NAS and other source](docs/images/networks-dark.png) |
| Storage, apart for each source, with the device it is on | The networks of each device, apart from those of another |
| ![The page of a firewall, with its maker, model, serial number, addresses and ports](docs/images/firewall-light.png) | ![The source of that firewall, with the SSH command line as the way each detail comes from](docs/images/firewall-source-dark.png) |
| A firewall read with the commands of its own system | How it is read, and where each detail comes from |
| ![The page of an OPNsense firewall, with its version, processor, addresses and ports](docs/images/web-api-light.png) | ![The connection test of a switch over NETCONF, with how much of each kind it told](docs/images/netconf-dark.png) |
| An OPNsense firewall read over its web API | Testing a switch that is read over NETCONF |
| ![The page of a server read over Redfish, with its maker, model, serial number, memory and power use](docs/images/management-board-light.png) | ![The connection test of a server over Redfish, with how much of each kind its management board told](docs/images/management-board-test-dark.png) |
| A server read from its management board | Testing a server that is read over Redfish |
| ![The page of a Windows server, with its model, serial number, version and tables of ports, disks and roles](docs/images/windows-light.png) | ![The page of a virtual machine of Hyper-V, with its system, address, disk, network card and the server it runs on](docs/images/hyper-v-dark.png) |
| A Windows server read over WinRM | A virtual machine that runs on it in Hyper-V |
| ![The source of a Proxmox VE cluster, with its version, backup jobs and templates](docs/images/proxmox-light.png) | ![The page of a web server that runs on Kubernetes, with its namespace, image and address](docs/images/kubernetes-dark.png) |
| A Proxmox VE cluster with its backup jobs and templates | Something that runs on a Kubernetes cluster |
| ![The page of a virtual machine, with a snapshot and a history that tells when it was switched off and on](docs/images/snapshots-light.png) | ![The source of a Xen Orchestra, with its backup job, three templates and a folded list of those that come with the system](docs/images/templates-dark.png) |
| A virtual machine with its snapshot, and when it was switched off and on | The backup jobs and templates of a Xen Orchestra |
| ![The page of a container, with its project, image and open port, and a history that shows two updates](docs/images/container-light.png) | ![The Containers page, with a section for each computer that lists the project, image and open ports of its containers](docs/images/containers-dark.png) |
| A container whose image was updated twice, under the same name | All containers, by the computer they run on |
| ![The page of a printer, with its state, pages printed and what is left in each cartridge](docs/images/printer-light.png) | ![The page of a UPS, with its battery, load and time left on battery](docs/images/ups-dark.png) |
| A printer read over IPP | A UPS read from Network UPS Tools |
| ![The form of a network discovery, with its address ranges, three ways to look and the stored logins to try](docs/images/discovery-form-light.png) | ![The form of a new device, with the ways that fit what was found marked as suggested](docs/images/suggested-ways-dark.png) |
| A network discovery, which can also look without trying any address, and tries only the logins that are ticked | A device that was found, with the ways that fit it first |
| ![The page of a Synology NAS, with its model, serial number, DSM version, and how its disks are now](docs/images/synology-light.png) | ![The end of a connection test, with the button that saves a sample of what the device answers](docs/images/sample-dark.png) |
| A Synology NAS read over its own API | Saving a sample of what a device answers, to report what is missing |
| ![The form of a Xen Orchestra source, with the number of days after which what is missing is retired](docs/images/retire-days-light.png) | ![The source of a Xen Orchestra, with a list of two virtual machines that are no longer listed there and the day each is retired](docs/images/missing-dark.png) |
| How long something may be missing before it is retired | What is missing, since when, and the day it is retired |
| ![The page that asks before a source is removed, with what stays and what is not updated any more](docs/images/remove-source-light.png) | ![The page of a virtual machine whose source was removed, with the date and what that source last said](docs/images/removed-source-dark.png) |
| What happens when a source is removed, before it is | What a removed source recorded stays, and says so |

</details>

## Try it

You need Docker with the Compose plugin, on a 64-bit Intel or AMD computer. The
image is not built for ARM, such as a Raspberry Pi.

1. Get the Compose file and start it:

   ```bash
   mkdir infraledger
   cd infraledger
   curl -fL -o docker-compose.yml https://raw.githubusercontent.com/acebmxer/infraledger/main/docker-compose.yml.example
   docker compose up -d --wait
   ```

2. Read the setup code from the log:

   ```bash
   docker compose logs web
   ```

3. Open `https://localhost:8443`, or the server's own name or address with
   `:8443`. The browser warns about the certificate, because InfraLedger made it
   itself. Continue, and make the first account with the setup code. Your time zone is filled in
   on that page; an admin can change it later, with **Times in …** at the top of every page.

4. Let it read something. Under **Stored logins**, add a login that may only read, and under
   **Sources**, add what to read with it, such as a [server, switch or NAS](docs/devices.md) or
   [Xen Orchestra](docs/xen-orchestra.md). Each guide says how to make such a login. The next
   page tries the connection and asks you to trust the device's key or certificate. Then choose
   **Sync now**: what was found is under **Assets**.

The other settings are in `docker-compose.yml`, each with an explanation: the name in
the certificate, your own certificate, and how long a sign-in lasts. To open InfraLedger at a name
of its own without the browser's warning, put it [behind a reverse proxy](docs/reverse-proxy.md).

**Updating** to the newest version, from the same folder. Make a [backup](docs/backup.md) first: an
update can change the database, and an older version cannot use it after that.

```bash
docker compose pull
docker compose up -d --wait
```

Admins see a badge at the top of the page when a new version is out, and **Updates** in the menu
shows its release notes. For that, InfraLedger asks GitHub for the list of releases once a day,
which can be turned off there. See [the guide](docs/updating.md).

To stay on one version instead, put it in a file `.env` beside `docker-compose.yml`, such as
`INFRALEDGER_TAG=0.2.2`. With `INFRALEDGER_TAG=beta` you always get the newest version:
a beta when there is one to try, and the full release when that comes out.

**Building it yourself** from the newest code, instead of step 1:

```bash
git clone -b dev https://github.com/acebmxer/infraledger.git
cd infraledger
cp docker-compose.yml.example docker-compose.yml
docker compose -f docker-compose.yml -f docker-compose.dev.yml up -d --build
```

**Locked out?** This sets a new password for an account:

```bash
docker compose exec web python -m app.resetpw USERNAME
```

And this turns off multi-factor authentication for it, for when the phone or key and the
[recovery codes](docs/mfa.md#recovery-codes) are lost:

```bash
docker compose exec web python -m app.resetmfa USERNAME
```

**Backups** are two files: a copy of the database, and the key for the stored
logins. [Backup and restore](docs/backup.md) has the commands for both, also for
moving to another server.

## What it will not do

- Change anything on the systems it reads.
- Monitor systems or send alerts.
- Cover cloud services.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) and the
[Code of Conduct](CODE_OF_CONDUCT.md). Pull requests target `dev`. Bugs and
ideas go in the [issues](https://github.com/acebmxer/infraledger/issues); to
report a security problem, see [SECURITY.md](SECURITY.md).

## License

[AGPL-3.0](LICENSE). If you offer a changed version to others, including over a
network, you must make its source available to them.
