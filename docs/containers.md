# Containers

**Containers** in the menu lists every container that InfraLedger knows, apart for each computer and
by Compose project: its image, the ports that are open to the outside, and whether it ran at the last
reading. Each has a page of its own, with its history. They are in the search and in
[exports](exports.md) too, and the page of a computer lists the ones on it.

InfraLedger only looks. It never starts, stops, updates, changes or removes a container.

## Ways to read them

Choose the first one that fits:

- **[SSH](ssh.md#containers)**, for Docker, Podman and Incus on a Linux computer. It is the safest: a
  rule on that computer allows a few commands that list, and nothing else. This is also the way for
  the containers of one user in Podman.
- **A program that manages your containers**: [Portainer, Komodo, Dockhand or
  Arcane](container-managers.md). One key reads all computers at once. With Komodo and Arcane that
  key can only read, and with the free editions of Portainer and Dockhand it can do everything.
- **[The API of Docker](docker.md)**, with a small proxy in front of it.
- **[TrueNAS](truenas.md)** and **[Unraid](unraid.md)**, over their own API.
- **[Kubernetes](kubernetes.md)**, for what runs on a cluster.
- **[Docker on Windows](windows.md#docker-on-windows)**, which needs an administrator.

A Synology or QNAP is read over SSH or with the proxy. Neither has an API for this that is described
by its maker. That is made for them, but not yet tried on a real one.

Containers of [Proxmox VE](proxmox.md) are computers of their own, and are under **Virtual machines**.

Not suited are Hawser, which answers only to Dockhand, and the API of Docker opened to the network
with certificates: whoever has such a certificate controls the whole computer.

## What is recorded

- **Image**, by its name and by its ID. Images often keep their name, such as `latest`, while what is
  in them changes. The ID shows that.
- **Open ports**: `8080 to 80/tcp` is port 8080 of the computer, which leads to port 80 in the
  container. An address in front means that it is open on that address only.
- **Project**: the Compose project, the pod in Podman, the project in Incus, or the namespace in
  Kubernetes.
- **What it runs on**, with a link when that computer is read itself. A [program that manages
  containers](container-managers.md) tells only its name.
- **Purpose**, **Owner** and **Notes**, for you to fill in. What you type stays after an update.

Settings, environment variables, commands and labels are not kept, because passwords are often in
them.

## The history

It tells when a container was added or removed, when it got another image, and when other ports were
opened. An update makes a container anew under the same name. That is one line, with the old and the
new image, and not one container that went and one that came.

Starting and stopping is not in the history. The list shows what was running at the last reading.

## When one is gone

A container that is no longer listed is **retired at the next complete reading**, not after 15 days
as [other things](devices.md#when-something-disappears) are. It stays findable, with its history and
the day it was removed. When one of the same name comes back, that is the same container again.

- A computer that does not answer, or that does not let its containers be listed, removes nothing.
- What another source still lists stays until that one does not list it either.
- A computer that is taken out of Portainer, Komodo, Dockhand or Arcane removes nothing: its
  containers can still run. They are shown as missing on the page of the source, where an editor can
  retire them.

A container that nobody gave a name, such as `boring_wozniak`, or that was started for one command, is
only recorded when it is still there at the next reading.

## Read in more than one way

A container that several sources list is there once. Docker, Podman, Incus and Kubernetes give each
one an ID that no other has, and InfraLedger goes by that.

An app of TrueNAS is one line, whatever number of containers it is made of. When the same TrueNAS is
read over the API of Docker too, in the same source, the containers of its apps are left out.
