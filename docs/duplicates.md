# One thing, seen by several sources

A server can be known to a hypervisor, over SSH and over SNMP, and may have been
added by hand before all that. InfraLedger makes one asset of it.

## Joined without asking

- The same ID of the virtual machine, or of the hardware.
- The same maker and serial number. What makers leave in place of a number, such as
  `To Be Filled By O.E.M.`, does not count.
- The same network cards: at least half of them, and none of them seen on a third
  device. Addresses made up by software count for virtual machines only.
- The same ID of a container.

Not when something else speaks against it, such as a different hardware ID, and not
when one source lists both: then it knows them apart. Cloned machines, for example,
stay separate.

## Asked first

The same name, the same IP address, or a match that is not clear only makes a
suggestion. **Duplicates** in the menu lists them, and an editor decides: **The same
thing** or **Two things**. The answer is remembered.

If something is recorded twice and not on the list, open one of the two and choose
**This is the same as…**.

A computer account in Active Directory is always asked about, because its name and its
address in DNS are all it has in common with the machine.

## What happens when two become one

- The one that was there first stays, with the parts, links and history of both.
- What a person typed wins. After that, a hypervisor (Xen Orchestra, Proxmox VE or VMware) goes
  before a device that is read over SSH, that before one that is only read over SNMP, then a
  UniFi console, Kubernetes, and last Active Directory. With several sources, the page shows where
  each value comes from.
- If two sources report the same kind of part, such as network ports, those of the
  first are shown.
- Every join is in the history, and **Undo** on the asset's page takes the two apart
  again. They are not joined by themselves after that.

## When one source loses sight of it

As long as another source still sees something, it stays in service. A computer account
does not count for that: it stays behind when a machine is gone. If a new machine takes
over the name of a retired one, choose **Undo** on the page of the retired one to free its
account.

A source that was [removed](devices.md#remove-a-source) sees nothing any more. What it said is only
shown where no other source says something else.
