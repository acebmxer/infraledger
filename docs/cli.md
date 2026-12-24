# Switches, routers and firewalls over SSH

Most network equipment has a command line of its own that can be reached over SSH.
InfraLedger signs in, finds out which system the device runs, and gives a fixed list of
commands that only show something. It changes nothing, not even for its own session.

It knows the commands of:

- Cisco IOS, IOS XE, NX-OS, IOS XR and ASA
- Arista EOS
- Aruba AOS-CX, and HP and Aruba switches with ArubaOS-Switch (ProCurve)
- HP and H3C switches with Comware
- Juniper Junos
- Fortinet FortiOS
- Palo Alto PAN-OS
- MikroTik RouterOS
- Extreme ExtremeXOS
- Huawei VRP

Tested with a Cisco Nexus switch (NX-OS 9.3). **The others have not been tried on a real
device yet.** They were made with recordings of real answers that others published. If
something is missing or wrong on yours, [send a sample](devices.md#send-a-sample).

This is one of the ways to read a [device](devices.md). It can be combined with
[SNMP](snmp.md), which reaches many more makers, with the [web API](api.md) that some of
these systems have, and with [NETCONF or RESTCONF](netconf.md). For computers, servers and NAS units, use
[SSH](ssh.md) instead.

## 1. Make a user that may only look

Do not use your own account. Make a user named, for example, `infraledger`, with a long
password that is used nowhere else, and the least rights that still show everything:

- **Cisco IOS and IOS XE**: `username infraledger privilege 1 secret <password>`
- **Cisco NX-OS**: `username infraledger password <password> role network-operator`
- **Cisco IOS XR**: a user in the group `operator`.
- **Cisco ASA**: a user without extra rights sees only a part. InfraLedger does not use the
  `enable` password.
- **Arista**: `username infraledger privilege 1 role network-operator secret <password>`
- **Aruba AOS-CX**: a user in the group `operators`.
- **ArubaOS-Switch**: the `operator` account.
- **Comware**: a user for SSH with the role `network-operator`.
- **Juniper**: a user with the class `read-only`.
- **Fortinet**: an administrator whose profile has only **Read** access.
- **Palo Alto**: an administrator with the role **Superuser (read-only)**.
- **MikroTik**: a group with only the policies `ssh` and `read`, and a user in it.
- **Extreme**: `create account user infraledger`
- **Huawei**: a user for SSH with a low privilege level.

The names can differ between versions, so check them in the maker's own guide. If the
device lets you name the addresses that may sign in, enter that of the server that
InfraLedger runs on.

## 2. Add it to InfraLedger

As an admin:

1. **Stored logins > Add a login**, kind **Username and password**, or **SSH key** where
   the device takes one.
2. **Sources > Add a source > Device**, with the address, and that login under **SSH
   command line**. For a device that is a source already, choose **Edit** on its page and
   add the login there.
3. The next page shows the device's host key. Compare its fingerprint with the one that the
   device itself gives, then trust it. The login is not sent before that.
4. The page then says which system was found, and how much of each kind it told.

## What it shows

What a device tells differs for each system. It can be:

- **The device**: maker, model, serial number, system and version, and its addresses.
- **Parts**: network ports, and power supplies, modules and transceivers with their serial
  numbers.
- **Networks**: its VLANs, and the subnets it has an address in. See
  [devices](devices.md#networks).
- **Links** to the neighbours that it reports, also on the [network map](network-map.md).
- **Tables**: neighbours, port status, VLANs, the MAC and IP addresses that it has seen
  lately, and from Cisco IOS and RouterOS the addresses that it gave out as a DHCP server. These
  show the last reading and have no history.

## Good to know

- Each reading takes one connection and one sign-in. A login that was refused is not tried
  over and over: see [locks and alarms](devices.md#locks-and-alarms).
- A command that the user may not give is skipped, and the rest is still read.
- When a command does not finish within a minute, the reading stops there. What was recorded
  before stays.
- Old devices often prove who they are in a way that is no longer seen as safe (`ssh-rsa`).
  It is accepted here, but only for the exact key that an admin trusted.
