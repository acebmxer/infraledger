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
- **[Redfish and IPMI](management-boards.md)**, for the management board of a server, such as
  an iDRAC or iLO, which answers also while the server is off.
- **[SNMP](snmp.md)**, for switches, access points, printers, power units and most other
  network devices, and for many servers and NAS units too.
- **[IPP](printers.md)**, for printers, with what is left of the ink or toner.
- **[ONVIF](cameras.md)**, for cameras and video recorders.
- **[Docker API](docker.md)**, for the containers of a computer with Docker or Podman.

Some systems know many devices at once, and are a source of their own, instead or as well: a
[UniFi](unifi.md) console, [Xen Orchestra](xen-orchestra.md), [Proxmox VE](proxmox.md),
[VMware](vmware.md), [Kubernetes](kubernetes.md), and a server that looks after
[UPS units](ups.md).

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
  Redfish, IPMI, SNMP, IPP, ONVIF, the web API, NETCONF, RESTCONF, the SSH command line, the
  Docker API. What the first lacks, such as a serial number that only root may read, comes from
  the next.
- Disks that only a management board sees, such as those behind a RAID controller, are added
  to the ones that the system itself sees.
- When a way does not answer, what it told before stays, and the others are still read.
  The source then says what went wrong.
- When a way is taken away, what it told stays too.
- When two ways turn out to reach different devices, such as behind one shared address,
  they are not mixed. Only the first is used, and the source says so.
- Two sources for the same device, one for each way, work as well: they
  [become one asset](duplicates.md). One source with all ways is less to look after.

## Storage

The ZFS pools of a device are read over [SSH](ssh.md) or the [TrueNAS API](truenas.md) and
listed under **Storage**. That page has a section of its own for each source, so the
shares that a hypervisor reports are apart from the pools of the NAS they are on. Storage
added by hand is in the last section. **On device** says what a storage is on:

- the device that reports the pool;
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
