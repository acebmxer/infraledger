# TrueNAS over its own API

TrueNAS can be read with an API key: the system, its disks and the pools they are in, its
network ports, apps, virtual machines and alerts. InfraLedger only reads.

It needs **TrueNAS 25.04 or newer**. Tested with TrueNAS 27.0.1.

This is one of the ways to read a [device](devices.md). [SSH](ssh.md) and [SNMP](snmp.md)
work on a TrueNAS too, and all three can be combined. SSH adds the memory modules,
packages and services.

## 1. Make a key that can only read

A key may do what its user may do, so give it a user that may only read. In TrueNAS:

1. **Credentials > Users > Add**: a user, for example `infraledger`, with access to
   TrueNAS and the role **Readonly Admin**. It needs no SSH and no shell for this.
2. Open the **API keys** and add one for that user. Copy it: it is shown only once.

TrueNAS takes a key back when it is ever sent unencrypted. InfraLedger therefore only
connects over HTTPS, and there is no choice to do otherwise.

## 2. Add it to InfraLedger

As an admin:

1. **Stored logins > Add a login**, kind **API token or key**, and paste the key.
2. **Sources > Add a source > Device**, with the address, and that login under **TrueNAS
   API**. For a TrueNAS that is a source already, choose **Edit** on its page and add the
   login there. Fill in the port only when its web page over HTTPS uses another than 443.
3. The next page tries it. TrueNAS usually has a certificate that it made itself: compare
   its fingerprint with the one your browser shows, then trust it. The key is not sent
   before that.

## What it shows

- **Parts**: the processor, the disks with their serial numbers, and the network ports. A
  disk that is replaced shows in the history.
- **Storage pools**, each under **Storage** with its capacity, state, layout and disks, and
  with a link to the TrueNAS that it is on. For RAIDZ, the capacity counts what is used
  for parity too.
- **Networks** it is in, with the VLAN and subnet of each. See
  [devices](devices.md#networks).
- **Apps**, each under [Containers](containers.md) with its version, images, open ports and a history
  of its own, and with a link to the TrueNAS that it runs on.
- **Tables** on the device's page: alerts that nobody dismissed, storage pools with their
  state and free space, which pool each disk is in and how warm it is, virtual machines and the
  state of the ports. These show the last reading and have no history.

## Good to know

- Each reading takes one connection and one sign-in. TrueNAS refuses more than 20 sign-ins
  a minute, which is far from being reached.
- A key that was refused is not tried over and over: see
  [locks and alarms](devices.md#locks-and-alarms).
- NFS and other shares that Xen Orchestra reports lead to the TrueNAS too, when their
  address is one of its own.
