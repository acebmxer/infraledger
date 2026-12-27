# Proxmox VE

InfraLedger reads a whole Proxmox VE cluster, or a single server, with one API token: the
nodes, virtual machines, containers, storage, networks, templates and backup jobs. It only
reads.

Tested with Proxmox VE 9.3, on one node that was itself a virtual machine. Not yet tried on
real hardware, on a cluster of several nodes, or with a virtual machine that runs the guest
agent.

## 1. Make a token that may only read

In the shell of any node, as root:

```bash
pveum user add infraledger@pve
pveum acl modify / --users infraledger@pve --roles PVEAuditor
pveum user token add infraledger@pve read --privsep 0
```

The last command shows the secret of the token under **value**, and only once. The user has no
password, so nobody can sign in with it.

Or in the web page, under **Datacenter > Permissions**:

1. **Users > Add**: `infraledger`, realm **Proxmox VE authentication server**.
2. **Add > User Permission**: path `/`, that user, role **PVEAuditor**, with **Propagate**.
3. **API Tokens > Add**: that user, token ID `read`. Turn **Privilege Separation** off. With it
   on, the token needs the same permission too, under **Add > API Token Permission**.

## 2. Add it to InfraLedger

As an admin:

1. **Stored logins > Add a login**, kind **API token or key**. Paste the ID and the secret as
   one word, with `=` between them: `infraledger@pve!read=11111111-2222-3333-4444-555555555555`.
2. **Sources > Add a source > Proxmox VE**, with the address of any node, such as
   `https://192.0.2.1:8006`, and that login.
3. The next page shows the certificate. Compare its fingerprint with the one in the web page of
   Proxmox, under the node's **System > Certificates** (`pve-ssl.pem`, or `pveproxy-ssl.pem`
   when there is one), then trust it. The token is not sent before that.
4. Choose **Sync now**, or wait: the first sync starts by itself.

One node answers for the whole cluster. When that node is off, nothing is read until it is back.

## What it shows

- **Nodes**: processors, memory, disks with their serial numbers and health, network ports,
  graphics and storage cards, the version, and when it was started.
- **Virtual machines and containers**: processors, memory, disks and the storage they are on,
  network cards with their bridge and VLAN, description and tags, and the node they run on.
- **What runs in them**: a container tells its addresses while it runs. A virtual machine tells
  its system and addresses only with the **QEMU Guest Agent** installed and turned on.
  The role PVEAuditor may ask for that from Proxmox VE 9 on. Before that, everything else is
  still read.
- **Storage** with its capacity, and **networks**: one for each bridge and VLAN in use, with the
  subnet when a node has an address in it.
- **Snapshots** of virtual machines and containers, on the page of each.
- **Templates** and **backup jobs**, on the source's page.

## In the history

- When a virtual machine or container was switched on or off, and when the rest of the cluster
  could no longer reach a node, as **Cluster status: Online → Offline**. Proxmox does not tell
  whether such a node is off or only its network is down.
- When a snapshot was made or removed. The one that a backup of a container makes is left out.
- When a template or backup job was added, changed or deleted. These are under **Changes** with
  the name of the source.

What was there at the first reading is not written to the history. The time is that of the
reading, so a quick restart between two readings is not seen. Snapshots, templates and the
cluster status have only been tried with made-up answers, not on a real Proxmox VE.

## Together with SSH

Proxmox does not tell the model and serial number of a node, or its memory modules. Add the
node as a [device](devices.md) too, with [SSH](ssh.md) or its
[management board](management-boards.md): it [stays one asset](duplicates.md).

## When something disappears

- **Nodes, virtual machines, containers, storage and networks** that are no longer listed are
  shown as missing, and [retired after 15 days](devices.md#when-something-disappears). The
  source has a setting for another number of days.
- A **template or backup job** leaves the list after two readings in a row without it, and the
  history says that it was deleted. Many at once wait for those same days. A **snapshot** leaves
  the page of its virtual machine at the next reading.
- What is on a node that is **offline** stays as it was. No network is retired in that time,
  because only the nodes and what runs on them tell which networks there are.
