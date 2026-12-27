# Devices

A server, NAS, switch, access point, printer, camera or other device is added once, with every
way in which it can be read. InfraLedger reads all of them and makes one record of what
they tell. It only reads.

The ways so far:

- **[SSH](ssh.md)**, for computers, servers and NAS units.
- **[WinRM](windows.md)**, for Windows computers and servers, with the virtual machines of
  Hyper-V.
- **[SSH command line](cli.md)**, for switches, routers and firewalls, with the commands of
  their own system.
- **[Web API](api.md)**, for firewalls, switches and routers that have one, such as those
  of Fortinet, Palo Alto, OPNsense, Aruba and MikroTik.
- **[NETCONF and RESTCONF](netconf.md)**, for switches and routers with these standard ways
  to ask for data.
- **[TrueNAS API](truenas.md)**, for a TrueNAS, with an API key.
- **[Synology API](synology.md)**, for a Synology NAS.
- **[Unraid API](unraid.md)**, for an Unraid server.
- **[Redfish and IPMI](management-boards.md)**, for the management board of a server, such as
  an iDRAC or iLO, which answers also while the server is off.
- **[SNMP](snmp.md)**, for switches, access points, printers, power units and most other
  network devices, and for many servers and NAS units too.
- **[IPP](printers.md)**, for printers, with what is left of the ink or toner.
- **[ONVIF](cameras.md)**, for cameras and video recorders.
- **[Docker API](docker.md)**, for the [containers](containers.md) of a computer with Docker or Podman.
- **[Docker over WinRM](windows.md#docker-on-windows)**, for the containers of a Windows computer.

Some systems know many devices at once, and are a source of their own, instead or as well: a
[UniFi](unifi.md) console, [Xen Orchestra](xen-orchestra.md), [Proxmox VE](proxmox.md),
[VMware](vmware.md), [Kubernetes](kubernetes.md), [Portainer, Komodo, Dockhand and
Arcane](container-managers.md), and a server that looks after [UPS units](ups.md).

## Add a device

As an admin:

1. **Stored logins > Add a login**: one for each way that the device offers. The guide of
   each way says how to make a login that may only read.
2. **Sources > Add a source > Device**, with the address. Under **Ways to read it**,
   choose the stored login for each way, or **Without a login** for a printer or a Docker proxy
   that needs none. The others stay on **Not used**. Fill in a port
   only when the device uses an unusual one, and the address of a management board when it
   has one of its own.
3. The next page tries every way at once. For SSH and NETCONF, compare the host key and
   trust it; for the ways over HTTPS, the certificate.
4. The list **Together** shows for every detail which way it comes from. For what is
   missing, it says what would give it: another way, more rights, or typing it in.

A way can be added later, or taken away: open the source and choose **Edit**.

## How it becomes one record

- Each detail comes from the best way that has it, in this order: SSH, WinRM, the TrueNAS API,
  the Synology API, the Unraid API, Redfish, IPMI, SNMP, IPP, ONVIF, the web API, NETCONF, RESTCONF, the
  SSH command line, the Docker API, Docker over WinRM. What the first lacks, such as a serial number
  that only root may read, comes from the next.
- Nothing is there twice. A further way only adds what the ones before it cannot tell, such as
  the description of a port or the pool of a disk. The page of the source lists what comes from
  where.
- Disks that only a management board sees, such as those behind a RAID controller, are added
  to the ones that the system itself sees.
- When a way does not answer, what it told before stays, and the others are still read.
  The source then says what went wrong.
- When reading a source takes longer than 15 minutes, it is stopped and shown as failed. What
  is recorded stays, other sources are read meanwhile, and it is tried again later. A
  connection test is stopped after the same time, and shows what it found until then.
- When a way is taken away, what it told stays too.
- When two ways turn out to reach different devices, such as behind one shared address,
  they are not mixed. Only the first is used, and the source says so.
- Two sources for the same device, one for each way, work as well: they
  [become one asset](duplicates.md). One source with all ways is less to look after.

## When something disappears

What a source no longer lists is not retired at once, because it may come back.

- It is shown as missing, with the date since when, and stays in service for 15 days. **Retire what
  is missing after, in days**, on the source's form, sets another number. It counts for everything
  that this source lists. Then it is retired, with the day it was first missed as the date.
- The source's page lists it under **No longer listed**, with the day it will be retired. An editor
  can retire it there before.
- When more than three things are missing at once, and more than a fifth of everything from that
  source, they wait until someone confirms it. That looks more like lost permissions.
- A device with a source of its own is never retired by itself, because one that does not answer may
  just be off. Its storage, networks, virtual machines and containers are.
- When another device answers at its address, the old one waits until someone says whether it is
  gone.
- Only a reading that was complete counts. What another source still sees stays in service.
- A [container](containers.md#when-one-is-gone) does not wait: it is retired at the first complete
  reading that does not list it, however many go at once.
- If it comes back, it is put back in service with a second period.

## Remove a source

This is the same for every kind of source. An admin chooses **Remove** on the source's page, reads
what will happen, and confirms it. To only pause a source, choose **Turn off** instead.

- It leaves the list of sources and is never read again. The other system is not touched, and the
  stored login stays under **Stored logins**, where it can be deleted.
- What it recorded stays, with its history and the name of the source. Its page can still be opened
  from there, and is marked **Removed**.
- What only this source reads is not updated any more. It stays as it was last seen until someone
  retires it. Its parts and links can now be corrected or removed by hand.
- What another source reads too is still updated by that one. Where the two disagree, the other one
  is shown.
- Lists that are only on the page of a source, such as templates and backup jobs, stay there. They are left out of
  exports, and connected clients are left out of the [network map](network-map.md).
- A source that never recorded anything is deleted completely.

This cannot be undone, but the same system can be added again, also under the same name. After its
first sync, what it lists goes on where the removed source stopped: nothing is recorded twice, and
the dates and the history stay. What it does not list any more stays in service until someone
retires it.

## Storage

The ZFS pools of a device are read over [SSH](ssh.md) or the [TrueNAS API](truenas.md), and the
volumes of a Synology over [its API](synology.md). They are listed under **Storage**. That page has a section of its own for each source, so the
shares that a hypervisor reports are apart from the pools of the NAS they are on. Storage
added by hand is in the last section. **On device** says what a storage is on:

- the device that reports the pool or volume;
- for a share, such as one that a hypervisor reports, the one device with that address;
- for a storage without an address, the host that uses it, if it is only one.

It stays empty when that is not certain. The page of the device lists the same under
**Storage on it**, also apart for each source.

## Networks

Every device that has networks lists them under **Networks**, in a section of its own,
whichever way it is read:

- each VLAN of a switch, by the name it has there;
- each port, VLAN, bridge or bond with an address, with its subnet. It has the
  description that someone gave it on the device, or else the name of the port.

The same VLAN on a switch, a gateway and a NAS is listed once for each of them, because
each has its own name and address for it. Networks that a device uses only inside itself,
such as those of Docker, are left out.

## Locks and alarms

Devices and firewalls may lock out whoever signs in wrongly too often, or connects too
much. InfraLedger keeps away from that:

- Only the logins chosen for a device are used, and only in the ways they were chosen
  for. Nothing is guessed or tried out.
- The ways of a device are read one after the other. Each takes one connection and one
  sign-in for the whole reading. Where a [web API](api.md), RESTCONF or Redfish has no
  sign-in, the login goes along with each question, and the reading stops when the first is refused.
- A login that was refused is tried again a day later, and after a second refusal not
  any more. Changing the stored login starts it again. **Sync now** and **Test
  connection** try it once each time you press them.
- SNMP cannot always tell: many devices stay silent when the login is wrong, just as when
  they are off. Those are asked again after an hour.

A device or firewall with a very strict limit can still object. Then make an exception
there for the server that InfraLedger runs on, or choose a longer time between readings.
Looking for devices in a network is something else: see
[network discovery](discovery.md).

## Send a sample

Many kinds of devices were never tried on a real one: their guides say so. When something is
missing or wrong on yours, a sample of what it answers is what it takes to fix that. As an admin:

1. Open the source of the device and choose **Test connection**.
2. Choose **Save a sample** at the bottom. The device is read once more, and your browser
   saves the file `infraledger-sample.txt`. InfraLedger keeps no copy and sends it nowhere.
3. **Read it through.** Names, addresses, serial numbers and logins were replaced by a
   program, and it cannot recognise everything. Replace what is still yours.
4. Attach it to a [bug report](https://github.com/acebmxer/infraledger/issues/new/choose), with
   what is missing or wrong. That is public: everyone can read it.

The same thing has the same stand-in in the whole file, so that the answers still fit together:

- a name becomes `name-1`, a serial number `SERIAL0001`;
- an address becomes one of a range for tests, such as `198.18.0.1`. The subnets that
  addresses were in are lost;
- of a MAC address the first half stays, which says who made the network card;
- passwords, keys and tokens become `(removed)`, and answers to a sign-in are not in it;
- the model, versions, sizes and states stay as they are, and so do ordinary words such as
  `LAN` or `server`, also where they are a name.
