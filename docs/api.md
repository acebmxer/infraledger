# Firewalls, switches and routers over their web API

Many firewalls, switches and routers can be asked over HTTPS for what they know about
themselves. InfraLedger asks a fixed list of questions for each system. It changes nothing.

It knows the web API of:

| System | Stored login | Usual port |
| --- | --- | --- |
| Aruba AOS-CX, 10.04 or newer | Username and password | 443 |
| Arista EOS | Username and password | 443 |
| Cisco NX-OS | Username and password | 443 |
| Fortinet FortiOS | API token or key | 443 |
| Juniper Junos | Username and password | 3443 |
| MikroTik RouterOS, 7.1 or newer | Username and password | 443 |
| OPNsense | Username and password, for its key and secret | 443 |
| Palo Alto PAN-OS | Either of the two | 443 |
| pfSense, with the package REST API (version 2) | API token or key | 443 |

Tested with a Cisco Nexus switch (NX-OS 9.3). **The others have not been tried on a real
device yet.** They were made from the makers' own descriptions and from recordings of real
answers that others published. If something is missing or wrong on yours, [send a sample](devices.md#send-a-sample).

This is one of the ways to read a [device](devices.md). It can be combined with
[SNMP](snmp.md) and the [SSH command line](cli.md). UniFi, TrueNAS and Synology have guides of
their own: [UniFi](unifi.md), [TrueNAS](truenas.md) and [Synology](synology.md). For the standard data models of network
equipment, see [NETCONF and RESTCONF](netconf.md).

## 1. Turn it on, and make a login that may only read

Do not use your own account. Make a user named, for example, `infraledger`, with a long
password that is used nowhere else. The names can differ between versions, so check them in
the maker's own guide. Where the device lets you name the addresses that may use its API,
enter that of the server that InfraLedger runs on.

- **Aruba AOS-CX**: `https-server rest access-mode read-only`, and `https-server vrf` with
  the VRF that InfraLedger comes in by. A user in the group `operators`.
- **Arista EOS**: `management api http-commands`, and there `no shutdown`. A user with the
  role `network-operator`.
- **Cisco NX-OS**: `feature nxapi`. A user with the role `network-operator`.
- **Fortinet FortiOS**: **System > Administrators > Create new > REST API Admin**, with a
  profile that has only **Read** access. It shows the key once.
- **Juniper Junos**: `set system services rest https server-certificate` with the name of a
  certificate on the device. A user with the class `read-only`.
- **MikroTik RouterOS**: turn on the service `www-ssl` with a certificate. A group with only
  the policies `read`, `api` and `rest-api`, and a user in it.
- **OPNsense**: under **System > Access > Users**, a user with the privileges
  **Lobby: Dashboard**, **Status: Interfaces** and **Diagnostics: ARP Table**, and a key for
  it. In InfraLedger, the key is the username and the secret is the password.
  Neighbours need the plugin `os-lldpd` and the privilege **Services: Lldpd**, which may
  change the settings of that plugin too. Leave it out if you do not need them.
  The addresses it gave out need one more, for the DHCP server that is in use: **Services:
  ISC DHCPv4: Leases**, **Services: DHCP: Kea(v4)** or **Services: Dnsmasq DNS/DHCP:
  Settings**. The last two may change settings too.
- **Palo Alto PAN-OS**: an administrator with the role **Superuser (read-only)**, or with a
  role of your own that has only **Operational requests** under **XML API**. Store its
  password, or a key made with it.
- **pfSense**: install the package from [pfrest.org](https://pfrest.org), and make a key under
  **System > REST API > Keys** for a user that may only read. The package has a read-only
  mode in its settings.

## 2. Add it to InfraLedger

As an admin:

1. **Stored logins > Add a login**, of the kind in the list above.
2. **Sources > Add a source > Device**, with the address. Under **Web API**, choose the
   system that the device runs, and that login. For a device that is a source already,
   choose **Edit** on its page and add the login there.
3. The next page tries it. Most devices have a certificate that they made themselves:
   compare its fingerprint with the one your browser shows, then trust it. The login is not
   sent before that.
4. The page then says how much of each kind the device told.

## What it shows

What a device tells differs for each system. It can be:

- **The device**: maker, model, serial number, system and version, and its addresses. An
  OPNsense does not tell the maker, model and serial number of the computer it runs on.
- **Parts**: network ports, and power supplies, modules and transceivers with their serial
  numbers. For OPNsense and pfSense also the processor, and for OPNsense the memory.
- **Networks**: its VLANs, and the subnets it has an address in. See
  [devices](devices.md#networks).
- **Links** to the neighbours that it reports, also on the [network map](network-map.md).
- **Tables**: neighbours, port status, VLANs, the MAC and IP addresses that it has seen
  lately, and from FortiOS, OPNsense, pfSense and RouterOS the addresses that it gave out as a
  DHCP server. These show the last reading and have no history.

## Good to know

- Only HTTPS is used, and there is no choice to do otherwise.
- The login goes only to the kind of system that an admin chose. After another system or
  address is chosen, the certificate has to be trusted again.
- A certificate that you trusted stays trusted after its end date, for as long as the device
  shows that same one. A Cisco Nexus makes one that is valid for 24 hours and keeps using it.
  When a device makes a new one, you are asked to trust that.
- A login that was refused is not tried over and over: see
  [locks and alarms](devices.md#locks-and-alarms).
- Most of these APIs have no sign-in of their own: the login goes along with each question.
  A device that writes down every sign-in can list several for one reading. When the first is
  refused, no other question follows.
- What the login may not read is skipped, and the source says what that was. What was
  recorded of it before stays.
