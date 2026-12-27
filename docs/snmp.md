# Devices over SNMP

Switches, access points, routers, printers, NAS units, power strips and most other
network devices can answer questions over SNMP. InfraLedger asks for the maker,
model, serial number, firmware, network ports, built-in parts and neighbours. It
only reads.

Tested with a Cisco Nexus switch, UniFi switches, access points, gateways and power
strips, TrueNAS and an HP printer. What others tell depends on the device: the
standard tables are read from all. Many makers keep the model, serial number or version
in a place of their own, and a device is asked only for those of its own maker. Known are
Cisco, MikroTik, Juniper, Fortinet, Palo Alto, SonicWall, Check Point, Aruba, HP, H3C,
Huawei, Extreme, Dell, Zyxel, TP-Link, Netgear, Ubiquiti, OPNsense, pfSense, TrueNAS and
Synology. Those that are not in the list of tested devices were made with published
recordings of real answers, and not yet tried on a real one. If yours lacks something,
[send a sample](devices.md#send-a-sample).

SNMP is one of the ways to read a [device](devices.md). It can be combined with others,
such as [SSH](ssh.md), the [SSH command line](cli.md) or [web API](api.md) of a switch, or the
[API of a TrueNAS](truenas.md) or [Synology](synology.md). A UniFi console tells about all its
devices at once: see [UniFi](unifi.md).

## 1. Let the device answer

Look for SNMP in the settings of the device. Choose **SNMPv3** if it is there, and
make a user that may **only read**, with:

- a sign-in method, SHA-256 or better if there is a choice, and a password;
- an encryption method, AES if there is a choice, and another password.

If a device only has **SNMPv2c**, it uses a word called the community instead of a
user. That word and all answers travel unencrypted, so anyone on that network can
read them. Set another word than `public`, and allow read-only.

Some devices let you name the addresses that may ask. Enter the address of the
server that InfraLedger runs on.

## 2. Add it to InfraLedger

As an admin:

1. **Stored logins > Add a login**, kind **SNMPv3 user** or **SNMPv2c community**.
   Devices with the same user can share one stored login.
2. **Sources > Add a source > Device**, with the address, and that login under **SNMP**.
3. The next page asks the device at once, and shows how much of each table it
   answered. An empty table is normal: a printer has no VLANs.

## What it shows

- **Parts**: power supplies, fans, modules, transceivers and network ports, with
  serial numbers where the device tells them. A part that is replaced shows in the
  history.
- **Networks**: its VLANs, and the subnets it has an address in. See
  [devices](devices.md#networks).
- **Links**: a neighbour that a switch reports, and that is known here by its
  network card or serial number, is linked. A name alone is not enough. If the
  device at the other end is off, the link stays. The [network map](network-map.md)
  draws them, with their ports.
- **Tables** on the device's page: neighbours, port status, VLANs, temperatures,
  and the MAC and IP addresses that it has seen lately. Addresses of something
  known are linked to it. These show the last reading and have no history.

The disks of a NAS are not read over SNMP. Give the device a login for
[SSH](ssh.md) as well to have them, or for the API of a [TrueNAS](truenas.md) or
[Synology](synology.md).

## Good to know

- On a computer that is read over [SSH](ssh.md) too, SNMP adds little: mostly the IP
  addresses that it has seen, the descriptions of its ports, and its location and contact.
- Many devices stay silent when the login is wrong, just as when they are off.
- A device that Xen Orchestra or another source already reports becomes one asset
  with it. See [duplicates](duplicates.md).
- When a device does not answer, nothing about it changes.
- When another device answers at the same address, it is recorded as a new one.
  The old one waits on the source's page until someone says whether it is gone.
