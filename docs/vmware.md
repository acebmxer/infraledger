# VMware

InfraLedger reads the hosts, virtual machines with their snapshots, templates, storage and
networks of a vCenter Server, or of a single ESXi host. It only reads.

**It has not been tried on a real VMware yet**, only on the simulator that VMware publishes for
this, both as a vCenter Server and as an ESXi host.

## 1. Make a user that may only read

On a **vCenter Server**, in the vSphere Client:

1. **Administration > Single Sign On > Users and Groups > Users > Add**: a user, for example
   `infraledger`, in the domain `vsphere.local`.
2. **Administration > Access Control > Global Permissions > Add**: that user, with the role
   **Read-only** and **Propagate to children**.

On a **single ESXi host**, in its own web page:

1. **Manage > Security & users > Users > Add user**.
2. **Host > Actions > Permissions > Add user**: that user, with the role **Read-only** and
   **Propagate to all children**.

The names of these pages can differ between versions.

## 2. Add it to InfraLedger

As an admin:

1. **Stored logins > Add a login**, kind **Username and password**. For a vCenter Server, the
   username includes the domain: `infraledger@vsphere.local`.
2. **Sources > Add a source > VMware**, with the address, such as `https://vcenter.example.com`,
   and that login. With a vCenter Server, its hosts need no source of their own.
3. The next page shows the certificate, when it is not one that is publicly trusted. Compare its
   fingerprint with the one your browser shows, then trust it. The login is not sent before that.
4. Choose **Sync now**, or wait: the first sync starts by itself.

## What it shows

- **Hosts**: maker, model, serial number, processors, memory, local disks, network ports,
  graphics and storage cards, the version of ESXi, and their cluster.
- **Virtual machines**: processors, memory, disks and the storage they are on, network cards,
  notes, and the host they run on. With **VMware Tools** also the system in it and its addresses.
- **Datastores** with their capacity, and **networks** with their VLAN. A network has a subnet
  when a host has an address in it.

- **Snapshots** of virtual machines, on the page of each.
- **Templates**, on the source's page.

The uplinks of distributed switches are left out. VMware has no backup jobs of its own.

## In the history

- When a virtual machine or host was switched on or off, suspended or put in standby.
- When a snapshot was made or removed. The temporary one of Veeam is left out. VMware does not
  tell who made a snapshot, so that of another backup program is listed when a reading comes just
  while it is there.
- When a template was added, changed or deleted. This is under **Changes** with the name of the
  source.

What was there at the first reading is not written to the history. The time is that of the
reading, so a quick restart between two readings is not seen.

## Good to know

- Each reading signs in once, and signs out at the end.
- A host that vCenter cannot reach stays as it was. The source's page names it.
- A login that was refused is not tried over and over, because VMware locks a user after a few
  wrong passwords: see [locks and alarms](devices.md#locks-and-alarms).

## When something disappears

**Hosts, virtual machines, datastores and networks** that are no longer listed are shown as
missing, and [retired after 15 days](devices.md#when-something-disappears). The source has a
setting for another number of days.

A **template** leaves the list after two readings in a row without it, and the history says that it
was deleted. Many at once wait for those same days. A **snapshot** leaves the page of its virtual
machine at the next reading.
